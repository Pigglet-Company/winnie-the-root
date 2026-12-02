"""Evaluación, artefacto y alias del modelo de priorización (H06), sin red.

El modelo es una regresión logística regularizada (L2) sobre las features del prefijo. Se compara, en el
test futuro bloqueado y en el sensor retenido, con dos baselines: el orden cronológico y la regla visible
(credencial presentada y rechazada, desempate por recepción). La métrica primaria son los positivos
adjudicados entre las K primeras de cada turno. Sólo es apto si el límite inferior del intervalo
del 95 % de la mejora pareada por turno es mayor que cero frente a los dos baselines en las dos
particiones, sin empeorar el recall crítico ni superar el coste acordado. Con muestra insuficiente se
aplaza y se publican los límites; la regla sigue activa.

Un modelo apto entra en sombra; sólo una persona lo activa por tenant, y permiso vencido, cambio de
esquema, drift, coste o dos ventanas revisadas por debajo de la regla lo devuelven a la regla.

    python3 ml/model.py evaluate snapshot/ --pub dataset.pub.pem --config evaluacion.json --out veredicto.json
    python3 ml/model.py shadow alias.json veredicto.json
    python3 ml/model.py approve alias.json MODEL_ID --by "SOC" --date 2027-01-10 --channel acta
    python3 ml/model.py watch alias.json ventana.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dataset  # noqa: E402

MODEL_FORMAT = "winnie-ml-model/1"
LAMBDAS = (0.01, 0.1, 1.0, 10.0)
STEPS, RATE = 400, 0.5
MIN_SHIFTS = 10                 # turnos pareados mínimos por partición evaluada (valor inicial)
BOOTSTRAP = 2000
MIN_SHADOW_WINDOWS = 2
TOLERANCE = 1e-9
RULE, SHADOW, CANDIDATE, DEFERRED, REJECTED = "regla", "sombra", "apto", "aplazado", "no_promover"
EVALUATED = ("test", "sensor_retenido")


class ModelError(ValueError):
    """Operación rechazada con su motivo."""


# ---------------------------------------------------------------- modelo

def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def train(rows: list[dict[str, Any]], features: list[str], lam: float, seed: int) -> dict[str, Any]:
    """Logística L2 por descenso de gradiente determinista. La normalización se ajusta sólo con train."""
    xs = [[float(r[f]) for f in features] for r in rows]
    ys = [1.0 if r["label"] == "positivo" else 0.0 for r in rows]
    n = len(xs)
    mean = [sum(c) / n for c in zip(*xs)]
    scale = [math.sqrt(sum((v - m) ** 2 for v in c) / n) or 1.0 for c, m in zip(zip(*xs), mean)]
    zs = [[(v - m) / s for v, m, s in zip(x, mean, scale)] for x in xs]
    w, b = [0.0] * len(features), 0.0
    for _ in range(STEPS):
        grad_w, grad_b = [lam * wi / n for wi in w], 0.0
        for z, y in zip(zs, ys):
            err = _sigmoid(sum(wi * zi for wi, zi in zip(w, z)) + b) - y
            grad_w = [g + err * zi / n for g, zi in zip(grad_w, z)]
            grad_b += err / n
        w = [wi - RATE * g for wi, g in zip(w, grad_w)]
        b -= RATE * grad_b
    return {"format": MODEL_FORMAT, "kind": "logistic_l2", "features": list(features), "mean": mean, "scale": scale,
            "coef": w, "intercept": b, "lambda": lam, "seed": seed}


def score(model: dict[str, Any], row: dict[str, Any]) -> float:
    z = sum(c * (float(row[f]) - m) / s for f, c, m, s in
            zip(model["features"], model["coef"], model["mean"], model["scale"]))
    return _sigmoid(z + model["intercept"])


def load_model(doc: Any) -> dict[str, Any]:
    """Artefacto declarativo (coeficientes en JSON, sin deserialización ejecutable): sólo se acepta si
    reproduce sus vectores de prueba dentro de la tolerancia."""
    if not isinstance(doc, dict) or doc.get("format") != MODEL_FORMAT or doc.get("kind") != "logistic_l2":
        raise ModelError("model_format")
    for v in doc.get("test_vectors") or []:
        if abs(score(doc, dict(zip(doc["features"], v["x"]))) - v["score"]) > doc.get("tolerance", TOLERANCE):
            raise ModelError("test_vector_mismatch")
    if not doc.get("test_vectors"):
        raise ModelError("test_vectors_missing")
    return doc


# ---------------------------------------------------------------- orden y métricas

def _rule_key(r: dict[str, Any]) -> tuple[int, str]:
    return (0 if dataset.rule_fires(r) else 1, r["t"])


def rank(rows: list[dict[str, Any]], how: str, model: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Cola de un turno. Cronológico: por instante. Regla: las que disparan primero, desempate por
    recepción. Modelo: por score; las abstenciones van detrás, en el orden de la regla."""
    if how == "cronologico":
        return sorted(rows, key=lambda r: r["t"])
    if how == RULE:
        return sorted(rows, key=_rule_key)
    scored = sorted((r for r in rows if not r["abstain"]), key=lambda r: (-score(model, r), r["t"]))
    return scored + sorted((r for r in rows if r["abstain"]), key=_rule_key)


def _shifts(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(r["shift"], []).append(r)
    return dict(sorted(out.items()))


def positives_at_k(rows: list[dict[str, Any]], how: str, k: int, model: dict[str, Any] | None = None) -> list[int]:
    return [sum(1 for r in rank(rs, how, model)[:k] if r["label"] == "positivo") for rs in _shifts(rows).values()]


def lower_bound(diffs: list[int], seed: int) -> float:
    """Límite inferior del 95 % de la mejora media por turno: bootstrap por bloques (cada turno es un
    bloque), percentil 2,5, con semilla fija."""
    rng = random.Random(seed)
    n = len(diffs)
    means = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(BOOTSTRAP))
    return means[int(0.025 * BOOTSTRAP)]


def _top(rows: list[dict[str, Any]], how: str, k: int, model: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [r for rs in _shifts(rows).values() for r in rank(rs, how, model)[:k]]


def _report(rows: list[dict[str, Any]], k: int, model: dict[str, Any], seed: int, cfg: dict[str, Any]) -> dict[str, Any]:
    labels = [r["label"] for r in rows]
    pk = {h: positives_at_k(rows, h, k, model) for h in ("cronologico", RULE, "modelo")}
    n_shifts = len(pk["modelo"])
    critical = [r for r in rows if r["critical"]]
    out: dict[str, Any] = {
        "shifts": n_shifts, "sessions": len(rows),
        "labels": {lab: labels.count(lab) for lab in ("positivo", "negativo", dataset.UNKNOWN)},
        "abstentions": sum(1 for r in rows if r["abstain"]),
        "coverage": round(sum(1 for r in rows if not r["abstain"]) / len(rows), 4) if rows else 0.0,
        "review_minutes": sum(r["review_minutes"] for r in rows),
        "positives_at_k": {h: (sum(v) / n_shifts if n_shifts else 0.0) for h, v in pk.items()},
        "critical_recall": {}, "minutes_per_confirmed": {}, "lower_bound": {}}
    for h in (RULE, "modelo"):
        top = _top(rows, h, k, model)
        found = sum(1 for r in top if r["label"] == "positivo")
        out["critical_recall"][h] = (sum(1 for r in top if r["critical"]) / len(critical)) if critical else None
        out["minutes_per_confirmed"][h] = (sum(r["review_minutes"] for r in top) / found) if found else None
    if n_shifts >= MIN_SHIFTS and out["labels"]["positivo"]:
        for base in ("cronologico", RULE):
            out["lower_bound"][base] = lower_bound([m - b for m, b in zip(pk["modelo"], pk[base])], seed)
    if cfg.get("show_probabilities"):
        scored = [r for r in rows if not r["abstain"] and r["label"] != dataset.UNKNOWN]
        out["calibration"] = {"brier": (sum((score(model, r) - (r["label"] == "positivo")) ** 2 for r in scored)
                                        / len(scored)) if scored else None, "n": len(scored)}
    return out


def evaluate(manifest: dict[str, Any], rows: list[dict[str, Any]], cfg: dict[str, Any],
             environment: dict[str, Any] | None = None) -> dict[str, Any]:
    """Entrena con train, elige λ con validación, evalúa una vez en test y sensor retenido y dicta:
    apto, no_promover o aplazado (muestra insuficiente). Nunca activa nada."""
    k, seed = manifest["k"], int(cfg.get("seed", 0))
    features = manifest["features"]
    labeled = [r for r in rows if r["split"] == "train" and r["label"] in dataset.LABELS and not r["abstain"]]
    if len({r["label"] for r in labeled}) < 2:
        return {"status": DEFERRED, "reasons": ["train sin positivos y negativos adjudicados"], "keep": RULE}
    validation = [r for r in rows if r["split"] == "validacion"]
    best = None
    for lam in LAMBDAS:
        m = train(labeled, features, lam, seed)
        v = sum(positives_at_k(validation, "modelo", k, m))
        if best is None or v > best[0] or (v == best[0] and lam > best[1]["lambda"]):
            best = (v, m)
    model = best[1]
    model["dataset"] = manifest["parquet_sha256"]
    model["environment"] = {"python": platform.python_version(), "machine": platform.machine(), **(environment or {})}
    model["tolerance"] = TOLERANCE
    # Vectores de prueba: filas reales de cada etiqueta y uno a una desviación de la media en cada feature,
    # para que cualquier coeficiente alterado cambie algún score.
    probes = [[float(r[f]) for f in features] for r in
              ({r["label"]: r for r in labeled}.values())] + [[m + s for m, s in zip(model["mean"], model["scale"])]]
    model["test_vectors"] = [{"x": x, "score": score(model, dict(zip(features, x)))} for x in probes]
    model["id"] = hashlib.sha256(json.dumps({k2: model[k2] for k2 in ("features", "coef", "intercept", "mean", "scale")},
                                            sort_keys=True).encode()).hexdigest()[:16]
    reports = {s: _report([r for r in rows if r["split"] == s], k, model, seed, cfg) for s in EVALUATED}
    limit = cfg.get("cost_limit_min_per_case")
    reasons, insufficient = [], []
    for s, rep in reports.items():
        if rep["shifts"] < MIN_SHIFTS or not rep["labels"]["positivo"]:
            insufficient.append(f"{s}: {rep['shifts']} turnos de {MIN_SHIFTS}, {rep['labels']['positivo']} positivos")
            continue
        for base, lb in rep["lower_bound"].items():
            if lb <= 0:
                reasons.append(f"{s}: límite inferior de la mejora frente a {base} = {lb:.3f} (no > 0)")
        cr = rep["critical_recall"]
        if cr[RULE] is not None and cr["modelo"] < cr[RULE]:
            reasons.append(f"{s}: empeora el recall crítico ({cr['modelo']:.3f} < {cr[RULE]:.3f})")
        cost = rep["minutes_per_confirmed"]["modelo"]
        if not isinstance(limit, (int, float)):
            reasons.append("coste acordado sin fijar (cost_limit_min_per_case)")
        elif cost is not None and cost > limit:
            reasons.append(f"{s}: {cost:.1f} min por caso confirmado > {limit}")
    status = DEFERRED if insufficient else REJECTED if reasons else CANDIDATE
    sensors = sorted({r["sensor_id"] for r in rows})
    return {"format": "winnie-ml-verdict/1", "tenant_id": manifest["tenant_id"], "dataset": manifest["parquet_sha256"],
            "model": model, "k": k, "status": status, "reasons": insufficient + reasons, "reports": reports,
            "keep": RULE if status != CANDIDATE else SHADOW,
            "claims": {"scope": f"sesiones de los sensores {', '.join(sensors)} del tenant {manifest['tenant_id']}",
                       "transfer": "no evaluada: exige cliente retenido completo y permiso previo",
                       "prediction": "ordena sesiones para revisión; no predice ataques a activos reales (ML-PRED-001)"}}


# ---------------------------------------------------------------- alias por tenant

def new_alias(tenant: str) -> dict[str, Any]:
    return {"tenant_id": tenant, "active": RULE, "shadow": None, "evaluated": {}, "windows": [], "log": []}


def shadow(alias: dict[str, Any], verdict: dict[str, Any]) -> dict[str, Any]:
    """Registra el veredicto (cada test congelado se evalúa una sola vez) y pone en sombra sólo a un modelo
    apto; uno peor o aplazado deja la regla."""
    if verdict.get("tenant_id") != alias["tenant_id"]:
        raise ModelError("other_tenant")
    if verdict["dataset"] in alias["evaluated"]:
        raise ModelError("test_already_used")
    model = load_model(verdict["model"])
    alias["evaluated"][verdict["dataset"]] = model["id"]
    alias["log"].append({"event": "veredicto", "model": model["id"], "status": verdict["status"]})
    if verdict["status"] == CANDIDATE:
        alias["shadow"], alias["shadow_model"], alias["windows"] = model["id"], model, []
    return alias


def approve(alias: dict[str, Any], model_id: str, approval: dict[str, Any]) -> dict[str, Any]:
    """Una persona activa el modelo del tenant, sólo tras ventanas revisadas en sombra sin quedar por
    debajo de la regla."""
    if alias["shadow"] != model_id:
        raise ModelError("not_in_shadow")
    if not all(approval.get(x) for x in ("by", "date", "channel")):
        raise ModelError("approval_incomplete")
    ok = [w for w in alias["windows"] if w["model"] == model_id and w["reviewed"] and w["model_pos"] >= w["rule_pos"]]
    if len(ok) < MIN_SHADOW_WINDOWS or any(w["back_to_rule"] for w in alias["windows"]):
        raise ModelError("shadow_windows_insufficient")
    alias["active"], alias["active_model"] = model_id, alias.pop("shadow_model")
    alias["shadow"] = None
    alias["log"].append({"event": "activado", "model": model_id, **approval})
    return alias


def watch(alias: dict[str, Any], window: dict[str, Any]) -> dict[str, Any]:
    """Comparación de una ventana (turno) del modelo en sombra o activo con la regla. Permiso vencido,
    cambio de esquema, drift o coste por encima del umbral, o dos ventanas revisadas seguidas por
    debajo de la regla: desactiva el alias y vuelve a la regla, con lo que queda por hacer."""
    model_id = alias["active"] if alias["active"] != RULE else alias["shadow"]
    if model_id is None:
        return alias
    causes = []
    if date.fromisoformat(window["at"][:10]) >= date.fromisoformat(window["permission_expires"]):
        causes.append("permiso vencido")
    if window.get("schema_version") != window.get("expected_schema"):
        causes.append("cambio de esquema")
    if window.get("drift", 0) > window.get("drift_limit", float("inf")):
        causes.append("drift")
    if window.get("cost", 0) > window.get("cost_limit", float("inf")):
        causes.append("coste por encima del umbral")
    below = window["reviewed"] and window["model_pos"] < window["rule_pos"]
    prev = [w for w in alias["windows"] if w["model"] == model_id and w["reviewed"]]
    if below and prev and prev[-1]["model_pos"] < prev[-1]["rule_pos"]:
        causes.append("por debajo de la regla en dos ventanas revisadas")
    alias["windows"].append({"model": model_id, "at": window["at"], "reviewed": bool(window["reviewed"]),
                             "model_pos": window["model_pos"], "rule_pos": window["rule_pos"], "back_to_rule": bool(causes)})
    if causes:
        alias.update(active=RULE, shadow=None)
        alias.pop("active_model", None)
        alias.pop("shadow_model", None)
        alias["log"].append({"event": "vuelta a la regla", "model": model_id, "at": window["at"], "causes": causes,
                             "pending": ["registrar el incidente", "revocar la descarga del modelo",
                                         "revisar copias y reentrenamiento según contrato"]})
    return alias


def can_distribute_weights(manifest: dict[str, Any], rights: dict[str, Any]) -> list[str]:
    """Lo que falta para entregar los pesos fuera del tenant: uso de redistribución de pesos en el
    permiso del dataset, formato aprobado, revisión de memorización y derechos específicos."""
    missing = [] if "redistribucion_pesos" in manifest.get("uses", []) else ["uso redistribucion_pesos"]
    review = rights.get("memorization_review") if isinstance(rights.get("memorization_review"), dict) else {}
    if not rights.get("format_approved"):
        missing.append("formato aprobado")
    if not (review.get("by") and review.get("date")):
        missing.append("revisión de memorización")
    if not rights.get("contract"):
        missing.append("derechos específicos (contrato)")
    return missing


def _commit() -> str:
    try:
        out = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10)
    except OSError:
        return "desconocido"
    return out.stdout.strip() if out.returncode == 0 else "desconocido"


def model_card(verdict: dict[str, Any]) -> str:
    """Ficha del modelo: qué es, con qué se evaluó, qué afirma y qué no."""
    m = verdict.get("model", {})
    lines = [f"# Ficha del modelo {m.get('id', '(sin modelo)')}", "",
             f"- Tenant: {verdict.get('tenant_id')}; dataset (sha256 del Parquet): {verdict.get('dataset')}",
             f"- Tipo: {m.get('kind')}, λ = {m.get('lambda')}, features: {', '.join(m.get('features', []))}",
             f"- Entorno: {json.dumps(m.get('environment', {}), ensure_ascii=False)}",
             f"- K por turno: {verdict.get('k')}; veredicto: **{verdict['status']}**; la cola la ordena: {verdict['keep']}",
             "", "## Motivos", ""] + ([f"- {r}" for r in verdict.get("reasons", [])] or ["- ninguno"])
    for split, rep in verdict.get("reports", {}).items():
        lines += ["", f"## {split}", "", "```json", json.dumps(rep, ensure_ascii=False, indent=2), "```"]
    lines += ["", "## Alcance de lo afirmado", ""] + [f"- {k}: {v}" for k, v in verdict.get("claims", {}).items()]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    from cryptography.hazmat.primitives import serialization
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("dir")
    e.add_argument("--pub", required=True)
    e.add_argument("--config", required=True)
    e.add_argument("--out", required=True)
    s = sub.add_parser("shadow")
    s.add_argument("alias")
    s.add_argument("verdict")
    p = sub.add_parser("approve")
    p.add_argument("alias")
    p.add_argument("model")
    for f in ("--by", "--date", "--channel"):
        p.add_argument(f, required=True)
    w = sub.add_parser("watch")
    w.add_argument("alias")
    w.add_argument("window")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "evaluate":
            pub = serialization.load_pem_public_key(Path(a.pub).read_bytes())
            manifest = dataset.verify(Path(a.dir), pub, datetime.now(timezone.utc).date())
            verdict = evaluate(manifest, dataset.load_rows(Path(a.dir)), json.loads(Path(a.config).read_text()),
                               {"commit": _commit()})
            Path(a.out).write_text(json.dumps(verdict, ensure_ascii=False, indent=2))
            Path(a.out).with_suffix(".md").write_text(model_card(verdict))
            print(json.dumps({k: verdict[k] for k in ("status", "reasons", "keep", "claims")}, ensure_ascii=False, indent=2))
            return 0 if verdict["status"] == CANDIDATE else 1
        path = Path(a.alias)
        alias = json.loads(path.read_text())
        if a.cmd == "shadow":
            alias = shadow(alias, json.loads(Path(a.verdict).read_text()))
        elif a.cmd == "approve":
            alias = approve(alias, a.model, {"by": a.by, "date": a.date, "channel": a.channel})
        else:
            alias = watch(alias, json.loads(Path(a.window).read_text()))
        path.write_text(json.dumps(alias, ensure_ascii=False, indent=2))
        print(json.dumps({"active": alias["active"], "shadow": alias["shadow"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"rechazado: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
