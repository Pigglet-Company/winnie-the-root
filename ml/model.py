"""Evaluación, artefacto y alias del modelo de priorización (H06), sin red.

El modelo es una regresión logística regularizada (L2) sobre las features del prefijo. Se compara, en el
test futuro bloqueado y en el sensor retenido, con dos baselines: el orden cronológico y la regla visible
(credencial presentada y rechazada, desempate por recepción). La métrica primaria son los positivos
adjudicados entre las K primeras de cada turno. Sólo es apto si el límite inferior del intervalo
del 95 % de la mejora pareada por turno es mayor que cero frente a los dos baselines en las dos
particiones, sin empeorar el recall crítico ni superar el coste acordado. Con muestra insuficiente se
aplaza y se publican los límites; la regla sigue activa.

Un modelo apto entra en sombra; sólo una persona lo activa por tenant, y permiso vencido, cambio de
esquema, drift, coste o dos turnos revisados por debajo de la regla lo devuelven a la regla.

    python3 ml/model.py evaluate snapshot/ alias.json --pub dataset.pub.pem --key evaluador.pem --out veredicto.json
    python3 ml/model.py shadow alias.json veredicto.json --pub evaluador.pub.pem
    python3 ml/model.py watch alias.json turno.json
    python3 ml/model.py approve alias.json MODEL_ID --by "SOC" --date 2027-01-10 --channel acta
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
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
MIN_SHADOW_SHIFTS = 2          # turnos revisados en sombra antes de que una persona pueda activar (valor inicial)
MIN_BELOW_RULE = 2             # turnos revisados por debajo de la regla que devuelven a ella
TOLERANCE = 1e-9
POSITIVE = dataset.LABELS[0]
RULE, CHRONO, MODEL = "regla", "cronologico", "modelo"
SHADOW, APT, DEFERRED, NOT_APT = "sombra", "apto", "aplazado", "no_apto"
TRAINING_PURPOSE = "entrenamiento_cliente"
REQUIREMENTS = Path(__file__).with_name("requirements.txt")
EVALUATED = ("test", "sensor_retenido")


class ModelError(ValueError):
    """Operación rechazada con su motivo."""


# ---------------------------------------------------------------- modelo

def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def train(rows: list[dict[str, Any]], features: list[str], lam: float, seed: int) -> dict[str, Any]:
    """Logística L2 por descenso de gradiente determinista. La normalización se ajusta sólo con train."""
    xs = [[float(r[f]) for f in features] for r in rows]
    ys = [1.0 if r["label"] == POSITIVE else 0.0 for r in rows]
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
    if not doc.get("test_vectors"):
        raise ModelError("test_vectors_missing")
    for v in doc["test_vectors"]:
        if abs(score(doc, dict(zip(doc["features"], v["x"]))) - v["score"]) > doc.get("tolerance", TOLERANCE):
            raise ModelError("test_vector_mismatch")
    return doc


# ---------------------------------------------------------------- orden y métricas

def _rule_key(r: dict[str, Any]) -> tuple[int, str]:
    return (0 if dataset.rule_fires(r) else 1, r["t"])


def _model_order(rows: list[dict[str, Any]], model: dict[str, Any]) -> list[dict[str, Any]]:
    scored = sorted((r for r in rows if not r["abstain"]), key=lambda r: (-score(model, r), r["t"]))
    return scored + sorted((r for r in rows if r["abstain"]), key=_rule_key)


def rank(rows: list[dict[str, Any]], how: str, model: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Cola de un turno. Cronológico: por instante. Regla: las que disparan primero, desempate por
    recepción. Modelo: por score; las abstenciones van detrás, en el orden de la regla."""
    orders = {CHRONO: lambda rs: sorted(rs, key=lambda r: r["t"]), RULE: lambda rs: sorted(rs, key=_rule_key)}
    if model is not None:
        orders[MODEL] = lambda rs: _model_order(rs, model)
    if how not in orders:
        raise ModelError(f"ranker:{how}")
    return orders[how](rows)


def _shifts(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(r["shift"], []).append(r)
    return dict(sorted(out.items()))


def positives_at_k(rows: list[dict[str, Any]], how: str, k: int, model: dict[str, Any] | None = None) -> list[int]:
    return [sum(1 for r in rank(rs, how, model)[:k] if r["label"] == POSITIVE) for rs in _shifts(rows).values()]


def blocks(rows: list[dict[str, Any]]) -> list[list[int]]:
    """Bloques para el intervalo: turnos unidos si comparten una campaña (índices en el orden de _shifts)."""
    keys = list(_shifts(rows))
    parent = list(range(len(keys)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    first: dict[str, int] = {}
    index = {key: i for i, key in enumerate(keys)}
    for r in rows:
        i = index[r["shift"]]
        j = first.setdefault(r["campaign"], i)
        parent[find(i)] = find(j)
    out: dict[int, list[int]] = {}
    for i in range(len(keys)):
        out.setdefault(find(i), []).append(i)
    return list(out.values())


def lower_bound(diffs: list[int], groups: list[list[int]], seed: int) -> float:
    """Límite inferior del 95 % de la mejora media por turno: bootstrap por bloques temporales y de
    campaña (se remuestrean bloques enteros), percentil 2,5, con semilla fija."""
    rng = random.Random(seed)
    sums = [(sum(diffs[i] for i in g), len(g)) for g in groups]
    stats = []
    for _ in range(BOOTSTRAP):
        pick = [sums[rng.randrange(len(sums))] for _ in sums]
        stats.append(sum(d for d, _ in pick) / sum(n for _, n in pick))
    return sorted(stats)[int(0.025 * BOOTSTRAP)]


def _top(rows: list[dict[str, Any]], how: str, k: int, model: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [r for rs in _shifts(rows).values() for r in rank(rs, how, model)[:k]]


def _report(rows: list[dict[str, Any]], k: int, model: dict[str, Any], seed: int, pre: dict[str, Any],
            show_probabilities: bool) -> dict[str, Any]:
    labels = [r["label"] for r in rows]
    at_k = {h: positives_at_k(rows, h, k, model) for h in (CHRONO, RULE, MODEL)}
    n_shifts = len(at_k[MODEL])
    critical = [r for r in rows if r["critical"]]
    positives = labels.count(POSITIVE)
    fn_cost = pre.get("cost_per_false_negative_min")
    out: dict[str, Any] = {
        "shifts": n_shifts, "sessions": len(rows),
        "labels": {lab: labels.count(lab) for lab in (*dataset.LABELS, dataset.UNKNOWN)},
        "label_sources": {src: sum(1 for r in rows if r.get("label_source") == src) for src in ("acuerdo", "adjudicacion")},
        "abstentions": sum(1 for r in rows if r["abstain"]),
        "coverage": round(sum(1 for r in rows if not r["abstain"]) / len(rows), 4) if rows else 0.0,
        "review_minutes": sum(r["review_minutes"] for r in rows),
        "positives_at_k": {h: (sum(v) / n_shifts if n_shifts else 0.0) for h, v in at_k.items()},
        "recall": {}, "critical_recall": {}, "false_negatives": {}, "false_negative_cost_min": {},
        "minutes_per_confirmed": {}, "lower_bound": {}}
    for h in (RULE, MODEL):
        top = _top(rows, h, k, model)
        found = sum(1 for r in top if r["label"] == POSITIVE)
        out["recall"][h] = found / positives if positives else None
        out["critical_recall"][h] = (sum(1 for r in top if r["critical"]) / len(critical)) if critical else None
        out["false_negatives"][h] = positives - found
        out["false_negative_cost_min"][h] = (positives - found) * fn_cost if isinstance(fn_cost, (int, float)) else None
        out["minutes_per_confirmed"][h] = (sum(r["review_minutes"] for r in top) / found) if found else None
    if n_shifts >= MIN_SHIFTS and positives:
        groups = blocks(rows)
        for base in (CHRONO, RULE):
            out["lower_bound"][base] = lower_bound([m - b for m, b in zip(at_k[MODEL], at_k[base])], groups, seed)
    if show_probabilities:
        scored = [r for r in rows if not r["abstain"] and r["label"] != dataset.UNKNOWN]
        out["calibration"] = {"brier": (sum((score(model, r) - (r["label"] == POSITIVE)) ** 2 for r in scored)
                                        / len(scored)) if scored else None, "n": len(scored)}
    return out


def environment(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Entorno reproducible: intérprete, CPU, versiones de dependencias, hash del lockfile y la imagen por
    digest si se ejecuta en una (WINNIE_IMAGE_DIGEST)."""
    from importlib import metadata
    versions = {}
    for pkg in ("pyarrow", "cryptography"):
        try:
            versions[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            versions[pkg] = None
    lock = hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest() if REQUIREMENTS.exists() else None
    return {"python": platform.python_version(), "machine": platform.machine(), "cpus": os.cpu_count(),
            "packages": versions, "requirements_sha256": lock,
            "image": os.environ.get("WINNIE_IMAGE_DIGEST") or "no declarada", **(extra or {})}


def evaluate(manifest: dict[str, Any], rows: list[dict[str, Any]], show_probabilities: bool = False,
             env: dict[str, Any] | None = None) -> dict[str, Any]:
    """Entrena con train, elige λ con validación y evalúa en test y sensor retenido con lo pre-registrado en
    el manifiesto firmado (K, coste aceptable, semilla). Dicta apto, no_apto o aplazado (muestra
    insuficiente). Nunca activa nada."""
    if manifest.get("purpose") != TRAINING_PURPOSE:
        raise ModelError(f"purpose:{manifest.get('purpose')} no permite entrenar un modelo del tenant")
    pre = manifest["preregistered"]
    k, seed, limit = manifest["k"], int(pre.get("seed", 0)), pre["cost_limit_min_per_case"]
    features = manifest["features"]
    base = {"format": "winnie-ml-verdict/1", "tenant_id": manifest["tenant_id"], "dataset": manifest["parquet_sha256"],
            "purpose": manifest["purpose"], "permission_expires": manifest["expires"], "k": k, "preregistered": pre}
    labeled = [r for r in rows if r["split"] == "train" and r["label"] in dataset.LABELS and not r["abstain"]]
    if len({r["label"] for r in labeled}) < 2:
        return {**base, "status": DEFERRED, "reasons": ["train sin positivos y negativos adjudicados"], "keep": RULE,
                "reports": {}, "claims": {}}
    validation = [r for r in rows if r["split"] == "validacion"]
    best = None
    for lam in LAMBDAS:
        m = train(labeled, features, lam, seed)
        v = sum(positives_at_k(validation, MODEL, k, m))
        if best is None or v > best[0] or (v == best[0] and lam > best[1]["lambda"]):
            best = (v, m)
    model = best[1]
    model["dataset"] = manifest["parquet_sha256"]
    model["environment"] = env if env is not None else environment()
    model["tolerance"] = TOLERANCE
    # Vectores de prueba: filas reales de cada etiqueta y uno a una desviación de la media en cada feature,
    # para que cualquier coeficiente alterado cambie algún score.
    probes = [[float(r[f]) for f in features] for r in
              ({r["label"]: r for r in labeled}.values())] + [[m + s for m, s in zip(model["mean"], model["scale"])]]
    model["test_vectors"] = [{"x": x, "score": score(model, dict(zip(features, x)))} for x in probes]
    model["id"] = hashlib.sha256(json.dumps({key: model[key] for key in ("features", "coef", "intercept", "mean", "scale")},
                                            sort_keys=True).encode()).hexdigest()[:16]
    reports = {s: _report([r for r in rows if r["split"] == s], k, model, seed, pre, show_probabilities)
               for s in EVALUATED}
    reasons, insufficient = [], []
    for split, rep in reports.items():
        if rep["shifts"] < MIN_SHIFTS or not rep["labels"][POSITIVE]:
            insufficient.append(f"{split}: {rep['shifts']} turnos de {MIN_SHIFTS}, {rep['labels'][POSITIVE]} positivos")
            continue
        for baseline, bound in rep["lower_bound"].items():
            if bound <= 0:
                reasons.append(f"{split}: límite inferior de la mejora frente a {baseline} = {bound:.3f} (no > 0)")
        recall = rep["critical_recall"]
        if recall[RULE] is not None and recall[MODEL] < recall[RULE]:
            reasons.append(f"{split}: empeora el recall crítico ({recall[MODEL]:.3f} < {recall[RULE]:.3f})")
        cost = rep["minutes_per_confirmed"][MODEL]
        if cost is not None and cost > limit:
            reasons.append(f"{split}: {cost:.1f} min por caso confirmado > {limit}")
    status = DEFERRED if insufficient else NOT_APT if reasons else APT
    sensors = sorted({r["sensor_id"] for r in rows})
    return {**base, "model": model, "status": status, "reasons": insufficient + reasons, "reports": reports,
            "keep": SHADOW if status == APT else RULE,
            "claims": {"scope": f"sesiones de los sensores {', '.join(sensors)} del tenant {manifest['tenant_id']}",
                       "transfer": "no evaluada: exige cliente retenido completo y permiso previo",
                       "prediction": "ordena sesiones para revisión; no predice ataques a activos reales (ML-PRED-001)"}}


def sign_verdict(verdict: dict[str, Any], key: Any) -> dict[str, str]:
    body = json.dumps(verdict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"document": body, "signature": base64.b64encode(key.sign(body.encode())).decode()}


def open_verdict(signed: Any, pub: Any) -> dict[str, Any]:
    """Dictamen firmado por quien evaluó; alterado o de otra clave se rechaza."""
    from cryptography.exceptions import InvalidSignature
    try:
        pub.verify(base64.b64decode(signed["signature"], validate=True), signed["document"].encode())
        return json.loads(signed["document"])
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise ModelError("bad_verdict_signature") from None


# ---------------------------------------------------------------- alias por tenant

def new_alias(tenant: str) -> dict[str, Any]:
    return {"tenant_id": tenant, "active": RULE, "shadow": None, "evaluated": {}, "shifts": [], "log": []}


def register(alias: dict[str, Any], dataset_sha256: str, tenant: str) -> dict[str, Any]:
    """Abre la única evaluación de un test congelado: un segundo intento sobre el mismo snapshot se rechaza
    aunque cambie la semilla o la configuración."""
    if tenant != alias["tenant_id"]:
        raise ModelError("other_tenant")
    if dataset_sha256 in alias["evaluated"]:
        raise ModelError("test_already_used")
    alias["evaluated"][dataset_sha256] = None
    return alias


def shadow(alias: dict[str, Any], verdict: dict[str, Any]) -> dict[str, Any]:
    """Cierra la evaluación registrada con su veredicto y pone en sombra sólo a un modelo apto; uno peor
    o aplazado deja la regla."""
    if verdict.get("tenant_id") != alias["tenant_id"]:
        raise ModelError("other_tenant")
    if verdict.get("dataset") not in alias["evaluated"]:
        raise ModelError("evaluation_not_registered")
    if alias["evaluated"][verdict["dataset"]] is not None:
        raise ModelError("test_already_used")
    model = load_model(verdict["model"]) if verdict.get("model") else {"id": None}
    alias["evaluated"][verdict["dataset"]] = model["id"] or verdict["status"]
    alias["log"].append({"event": "veredicto", "model": model["id"], "status": verdict["status"]})
    if verdict["status"] == APT:
        alias.update(shadow=model["id"], shadow_model=model, shifts=[],
                     permission_expires=verdict["permission_expires"])
    return alias


def approve(alias: dict[str, Any], model_id: str, approval: dict[str, Any]) -> dict[str, Any]:
    """Una persona activa el modelo del tenant, sólo tras turnos revisados en sombra sin quedar por
    debajo de la regla."""
    if alias["shadow"] != model_id:
        raise ModelError("not_in_shadow")
    if not all(approval.get(x) for x in ("by", "date", "channel")):
        raise ModelError("approval_incomplete")
    mine = [w for w in alias["shifts"] if w["model"] == model_id and w["reviewed"]]
    if len(mine) < MIN_SHADOW_SHIFTS or any(w["model_pos"] < w["rule_pos"] for w in mine):
        raise ModelError("shadow_shifts_insufficient")
    alias["active"], alias["active_model"] = model_id, alias.pop("shadow_model")
    alias["shadow"] = None
    alias["log"].append({"event": "activado", "model": model_id, **approval})
    return alias


def watch(alias: dict[str, Any], shift: dict[str, Any]) -> dict[str, Any]:
    """Comparación de un turno del modelo en sombra o activo con la regla. Permiso del dataset vencido,
    cambio de esquema, drift o coste por encima del umbral, o dos turnos revisados por debajo de la regla:
    desactiva el alias y vuelve a la regla, con lo que queda por hacer."""
    model_id = alias["active"] if alias["active"] != RULE else alias["shadow"]
    if model_id is None:
        return alias
    at = shift["at"]
    if not isinstance(at, str):
        raise ModelError("shift_at")
    causes = []
    if date.fromisoformat(at[:10]) >= date.fromisoformat(alias["permission_expires"]):
        causes.append("permiso vencido")
    if shift.get("schema_version") != shift.get("expected_schema"):
        causes.append("cambio de esquema")
    if shift.get("drift", 0) > shift.get("drift_limit", float("inf")):
        causes.append("drift")
    if shift.get("cost", 0) > shift.get("cost_limit", float("inf")):
        causes.append("coste por encima del umbral")
    record = {"model": model_id, "at": at, "reviewed": bool(shift["reviewed"]), "model_pos": shift["model_pos"],
              "rule_pos": shift["rule_pos"]}
    below = [w for w in alias["shifts"] + [record] if w["model"] == model_id and w["reviewed"]
             and w["model_pos"] < w["rule_pos"]]
    if len(below) >= MIN_BELOW_RULE:
        causes.append(f"por debajo de la regla en {len(below)} turnos revisados")
    alias["shifts"].append({**record, "back_to_rule": bool(causes)})
    if causes:
        alias.update(active=RULE, shadow=None)
        alias.pop("active_model", None)
        alias.pop("shadow_model", None)
        alias["log"].append({"event": "vuelta a la regla", "model": model_id, "at": at, "causes": causes,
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
    except (OSError, subprocess.SubprocessError):
        return "desconocido"
    return out.stdout.strip() if out.returncode == 0 else "desconocido"


def model_card(verdict: dict[str, Any]) -> str:
    """Ficha del modelo: qué es, con qué se evaluó, qué afirma y qué no."""
    m = verdict.get("model", {})
    pre = verdict.get("preregistered", {})
    lines = [f"# Ficha del modelo {m.get('id', '(sin modelo)')}", "",
             f"- Tenant: {verdict.get('tenant_id')}; dataset (sha256 del Parquet): {verdict.get('dataset')}",
             f"- Tipo: {m.get('kind')}, λ = {m.get('lambda')}, features: {', '.join(m.get('features', []))}",
             f"- Entorno: {json.dumps(m.get('environment', {}), ensure_ascii=False)}",
             f"- Pre-registrado por {pre.get('agreed_by')} el {pre.get('agreed_at')}: K = {verdict.get('k')} por turno, "
             f"coste aceptable {pre.get('cost_limit_min_per_case')} min por caso confirmado",
             f"- Veredicto: **{verdict['status']}**; la cola la ordena: {verdict['keep']}",
             "", "## Motivos", ""] + ([f"- {r}" for r in verdict.get("reasons", [])] or ["- ninguno"])
    for split, rep in verdict.get("reports", {}).items():
        lines += ["", f"## {split}", "", "```json", json.dumps(rep, ensure_ascii=False, indent=2), "```"]
    lines += ["", "## Alcance de lo afirmado", ""] + [f"- {k}: {v}" for k, v in verdict.get("claims", {}).items()]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    from cryptography.hazmat.primitives import serialization
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate", help="evalúa una sola vez y firma el dictamen (0 sólo si es apto)")
    e.add_argument("dir")
    e.add_argument("alias")
    e.add_argument("--pub", required=True, help="clave pública del snapshot")
    e.add_argument("--key", required=True, help="clave privada de quien evalúa")
    e.add_argument("--out", required=True)
    e.add_argument("--show-probabilities", action="store_true")
    s = sub.add_parser("shadow")
    s.add_argument("alias")
    s.add_argument("verdict")
    s.add_argument("--pub", required=True, help="clave pública de quien evaluó")
    p = sub.add_parser("approve")
    p.add_argument("alias")
    p.add_argument("model")
    for f in ("--by", "--date", "--channel"):
        p.add_argument(f, required=True)
    w = sub.add_parser("watch")
    w.add_argument("alias")
    w.add_argument("shift", help="comparación de un turno (JSON)")
    a = ap.parse_args(argv)
    try:
        path = Path(a.alias)
        alias = json.loads(path.read_text())
        if not isinstance(alias, dict):
            raise ModelError("alias")
        if a.cmd == "evaluate":
            pub = serialization.load_pem_public_key(Path(a.pub).read_bytes())
            key = serialization.load_pem_private_key(Path(a.key).read_bytes(), None)
            manifest = dataset.verify(Path(a.dir), pub, datetime.now(timezone.utc).date())
            register(alias, manifest["parquet_sha256"], manifest["tenant_id"])
            path.write_text(json.dumps(alias, ensure_ascii=False, indent=2))       # antes de mirar el test
            verdict = evaluate(manifest, dataset.load_rows(Path(a.dir)), a.show_probabilities,
                               environment({"commit": _commit()}))
            Path(a.out).write_text(json.dumps(sign_verdict(verdict, key), ensure_ascii=False, indent=2))
            Path(a.out).with_suffix(".md").write_text(model_card(verdict))
            print(json.dumps({k: verdict[k] for k in ("status", "reasons", "keep", "claims")}, ensure_ascii=False, indent=2))
            return 0 if verdict["status"] == APT else 1
        if a.cmd == "shadow":
            pub = serialization.load_pem_public_key(Path(a.pub).read_bytes())
            alias = shadow(alias, open_verdict(json.loads(Path(a.verdict).read_text()), pub))
        elif a.cmd == "approve":
            alias = approve(alias, a.model, {"by": a.by, "date": a.date, "channel": a.channel})
        else:
            alias = watch(alias, json.loads(Path(a.shift).read_text()))
        path.write_text(json.dumps(alias, ensure_ascii=False, indent=2))
        print(json.dumps({"active": alias["active"], "shadow": alias["shadow"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError) as e:
        print(f"rechazado: {e}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, AttributeError) as e:
        print(f"rechazado: entrada_malformada ({e!r})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
