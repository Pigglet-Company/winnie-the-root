"""Dataset de priorización de sesiones por tenant (H06), sin red.

Construye, para cada sesión técnica, el vector del prefijo recibido hasta el instante de decisión
(t = primera recepción en el colector + 30 s), su etiqueta adjudicada del turno de revisión y su
partición; audita que ninguna feature sea posterior a t ni identifique al tenant, la IP o el caso, y
aborta si una campaña cruza particiones. Guarda el resultado como snapshot Parquet inmutable con
diccionario y manifiesto firmado (Ed25519).

Sin habilitación (finalidad, usos, licencia, vencimiento y aprobación) no construye nada: dice qué
falta y la regla sigue siendo la única priorización.

    python3 ml/dataset.py build especificacion.json eventos.jsonl etiquetas.jsonl --key dataset.pem --out dir/
    python3 ml/dataset.py verify dir/ --pub dataset.pub.pem
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

FORMAT = "winnie-ml-dataset/1"
CUTOFF = timedelta(seconds=30)                  # t = primera recepción + 30 s
SHIFT = timedelta(hours=8)                      # turno de revisión del SOC (valor inicial, se fija con el SOC)
# Embargo: horizonte de la etiqueta (el turno siguiente completo) más la ventana de historia usada.
EMBARGO = 2 * SHIFT + CUTOFF
PURPOSES = ("servicio", "investigacion", "entrenamiento_cliente", "entrenamiento_global",
            "redistribucion_dataset", "redistribucion_pesos")
# Sólo estas finalidades construyen un dataset de entrenamiento/evaluación local; servicio, entrenamiento global
# (exige cliente retenido) y redistribución no.
BUILD_PURPOSES = ("investigacion", "entrenamiento_cliente")
CLASSES = ("vivo", "historico", "sintetico")
LABELS = ("positivo", "negativo")
UNKNOWN = "desconocida"
SPLITS = ("train", "validacion", "test", "sensor_retenido")
KNOWN_KINDS = frozenset({"network.connection.start", "network.connection.end", "protocol.request",
                         "protocol.response", "auth.result"})
# Features del prefijo: el constructor sólo calcula éstas, todas con hechos recibidos hasta t.
FEATURES = ("connections", "requests", "credential_presented", "auth_failed", "responses", "events",
            "span_s", "mean_gap_s")
# Nunca son features (ML-LEAK-001): identifican, codifican el cierre futuro o el escenario.
FORBIDDEN = ("id", "ip", "src", "dst", "tenant", "sensor", "session", "case", "verdict", "dictamen",
             "credential_value", "closure", "cierre", "label", "etiqueta", "scenario", "escenario", "exercise",
             "ejercicio", "campaign", "campana")
COLUMNS = {
    "session_id": "clave de la fila (nunca feature)",
    "sensor_id": "sensor (nunca feature; agrupa el sensor retenido)",
    "t": "instante de decisión, RFC 3339 UTC",
    "shift": "inicio del turno de revisión que recibe la sesión",
    "split": "partición: " + ", ".join(SPLITS),
    "class": "clase de procedencia: " + ", ".join(CLASSES),
    "label": "etiqueta adjudicada del turno: positivo, negativo o desconocida",
    "label_source": "acuerdo de dos revisores ciegos al score, adjudicación o vacío",
    "label_at": "cuándo quedó disponible la etiqueta, RFC 3339 UTC o vacío",
    "label_reason": "motivo registrado por quien etiqueta",
    "label_version": "versión de la guía de etiquetado",
    "critical": "positivo crítico (recall crítico)",
    "review_minutes": "minutos de revisión registrados",
    "campaign": "campaña o familia deduplicada (nunca feature)",
    "abstain": "motivo de abstención o vacío",
    "available_at": "recepción más tardía usada por las features de la fila",
    "sources": "identificadores de los eventos fuente de las features",
    **{f: "feature del prefijo hasta t" for f in FEATURES},
}


class DatasetError(ValueError):
    """Entrada o construcción rechazada, con su motivo."""


class LeakageError(DatasetError):
    """La construcción no puede garantizar que el test no vea el futuro: falla en vez de seguir."""


def _ts(s: Any) -> datetime:
    if not isinstance(s, str) or not s.endswith("Z"):
        raise DatasetError(f"bad_time:{s}")
    try:
        return datetime.fromisoformat(s[:-1] + "+00:00").astimezone(timezone.utc)
    except ValueError:
        raise DatasetError(f"bad_time:{s}") from None


def _rfc(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def enablement(spec: Any, today: date) -> list[str]:
    """Lo que falta para poder construir: finalidad entre los usos permitidos y que permita construir,
    licencia, vencimiento futuro, quién lo aprobó y cuándo, y el pre-registro (K, coste aceptable, quién y
    cuándo lo acordó) fijado antes del test. Vacío = habilitado."""
    if not isinstance(spec, dict):
        return ["especificacion"]
    auth = spec.get("authorization") if isinstance(spec.get("authorization"), dict) else {}
    uses = auth.get("uses") if isinstance(auth.get("uses"), list) else []
    missing = [f"authorization.{k}" for k in ("license", "approved_by", "approved_at") if not auth.get(k)]
    if spec.get("purpose") not in PURPOSES or spec.get("purpose") not in uses:
        missing.append("purpose")
    elif spec["purpose"] not in BUILD_PURPOSES:
        missing.append(f"purpose ({spec['purpose']} no permite construir un dataset de entrenamiento)")
    if [u for u in uses if u not in PURPOSES]:
        missing.append("authorization.uses")
    try:
        if date.fromisoformat(auth.get("expires")) <= today:
            missing.append("authorization.expires (vencida)")
    except (TypeError, ValueError):
        missing.append("authorization.expires")
    pre = spec.get("preregistered") if isinstance(spec.get("preregistered"), dict) else {}
    if not isinstance(pre.get("k"), int) or isinstance(pre.get("k"), bool) or pre["k"] < 1:
        missing.append("preregistered.k")
    limit = pre.get("cost_limit_min_per_case")
    if not isinstance(limit, (int, float)) or isinstance(limit, bool) or limit <= 0:
        missing.append("preregistered.cost_limit_min_per_case")
    missing += [f"preregistered.{k}" for k in ("agreed_by", "agreed_at") if not pre.get(k)]
    for key in ("tenant_id", "shift_origin", "train_end", "validation_end", "test_end"):
        if not spec.get(key):
            missing.append(key)
    return missing


def _data(ev: dict[str, Any]) -> dict[str, Any]:
    return ev["data"] if isinstance(ev.get("data"), dict) else ev


def prefix(events: list[dict[str, Any]], t: datetime) -> tuple[dict[str, float], list[str], datetime | None, str]:
    """Vector del prefijo: sólo eventos *recibidos* hasta t, sea cual sea su observed_at. Devuelve
    features, filas fuente, recepción más tardía usada y motivo de abstención ('' si puntúa)."""
    seen = sorted((e for e in events if _ts(e.get("received_at")) <= t), key=lambda e: _ts(e.get("received_at")))
    kinds = [e.get("kind") for e in seen]
    obs = sorted(_ts(e["observed_at"]) for e in seen if e.get("observed_at"))
    gaps = [(b - a).total_seconds() for a, b in zip(obs, obs[1:])]
    data = [_data(e) for e in seen]
    vector = {
        "connections": float(kinds.count("network.connection.start")),
        "requests": float(kinds.count("protocol.request")),
        "credential_presented": float(sum(1 for k, d in zip(kinds, data)
                                          if k == "protocol.request" and d.get("credential") == "present")),
        "auth_failed": float(sum(1 for k, d in zip(kinds, data) if k == "auth.result" and d.get("outcome") == "failed")),
        "responses": float(kinds.count("protocol.response")),
        "events": float(len(seen)),
        "span_s": (obs[-1] - obs[0]).total_seconds() if len(obs) > 1 else 0.0,
        "mean_gap_s": sum(gaps) / len(gaps) if gaps else 0.0,
    }
    abstain = "esquema desconocido" if any(k not in KNOWN_KINDS for k in kinds) else ""
    last = max((_ts(e.get("received_at")) for e in seen), default=None)
    return vector, [str(e.get("event_id")) for e in seen], last, abstain


def rule_fires(vector: dict[str, float]) -> bool:
    """Regla visible del piloto (it.credential_presented): una presentación de credencial rechazada
    abre revisión; un sondeo sin credencial no."""
    return vector["auth_failed"] > 0


def audit_extra(extra: Any, rows: dict[str, dict[str, Any]]) -> None:
    """Una feature aportada desde fuera sólo entra si no identifica y si cada valor estaba disponible en
    el instante de decisión de su fila; si no, la construcción falla (prueba negativa del anexo)."""
    if not isinstance(extra or {}, dict):
        raise DatasetError("extra_features")
    for name, values in (extra or {}).items():
        low = name.lower()
        if any(f == low or low.startswith(f + "_") or low.endswith("_" + f) for f in FORBIDDEN):
            raise LeakageError(f"forbidden_feature:{name}")
        if not isinstance(values or {}, dict):
            raise DatasetError(f"extra_feature:{name}")
        for sid, v in (values or {}).items():
            row = rows.get(sid)
            if row is None:
                continue
            if not isinstance(v, dict) or not isinstance(v.get("value"), (int, float)):
                raise DatasetError(f"extra_feature:{name}")
            if _ts(v.get("available_at")) > _ts(row["t"]):
                raise LeakageError(f"future_feature:{name}")
            row[name] = float(v["value"])


def _label(rec: dict[str, Any] | None, review_end: datetime) -> tuple[str, str, datetime | None]:
    """Dos revisores ciegos al score; si discrepan, decide la adjudicación. Una revisión que vio el score
    no cuenta. Una etiqueta disponible después del turno de revisión, o sin resolver, queda desconocida.
    Devuelve etiqueta, fuente ('acuerdo', 'adjudicacion' o '') y cuándo quedó disponible."""
    if not rec:
        return UNKNOWN, "", None
    reviews = [r for r in rec.get("reviews") or [] if isinstance(r, dict) and not r.get("saw_score")][:2]
    adj = rec.get("adjudication") if isinstance(rec.get("adjudication"), dict) else {}
    if len(reviews) == 2 and reviews[0].get("label") == reviews[1].get("label") in LABELS:
        label, source, at = reviews[0]["label"], "acuerdo", max(_ts(r.get("at")) for r in reviews)
    elif adj.get("label") in LABELS and not adj.get("saw_score"):
        label, source, at = adj["label"], "adjudicacion", _ts(adj.get("at"))
    else:
        return UNKNOWN, "", None
    return (label, source, at) if at <= review_end else (UNKNOWN, "", None)


def _agreement(rec: dict[str, Any] | None) -> str | None:
    reviews = [r for r in (rec or {}).get("reviews") or [] if isinstance(r, dict) and not r.get("saw_score")][:2]
    if len(reviews) < 2:
        return None
    return "agree" if reviews[0].get("label") == reviews[1].get("label") else "disagree"


def _klass(evs: list[dict[str, Any]]) -> str | None:
    """Clase de procedencia de la sesión: la de todos sus eventos; si alguno no la declara, es desconocida
    (None); si mezcla, cuenta la más restrictiva (sintético antes que histórico antes que vivo)."""
    found = {e.get("class") for e in evs}
    if None in found or not found <= set(CLASSES):
        return None
    return next(c for c in ("sintetico", "historico", "vivo") if c in found)


def _overlaps(intervals: list[Any], sensor: Any, start: datetime, t: datetime) -> bool:
    for c in intervals:
        if not isinstance(c, dict):
            raise DatasetError("interval")
        if c.get("sensor_id") == sensor and _ts(c.get("from")) <= t and start <= _ts(c.get("to")):
            return True
    return False


def build(spec: dict[str, Any], events: list[dict[str, Any]], labels: list[dict[str, Any]],
          today: date) -> dict[str, Any]:
    """Filas por sesión del tenant con features del prefijo, etiqueta y partición. Lanza DatasetError si
    falta habilitación y LeakageError si no puede garantizar la separación del test."""
    missing = enablement(spec, today)
    if missing:
        raise DatasetError("no_habilitado:" + ",".join(missing))
    tenant = spec["tenant_id"]
    origin = _ts(spec["shift_origin"])
    train_end, val_end, test_end = (_ts(spec[k]) for k in ("train_end", "validation_end", "test_end"))
    if not origin <= train_end < val_end < test_end:
        raise DatasetError("splits")
    held = set(spec.get("holdout_sensors") or [])
    contested = spec.get("contested") or []
    gaps = spec.get("gaps") or []            # huecos de captura declarados por la contabilidad del colector
    by_label = {r.get("session_id"): r for r in labels if isinstance(r, dict)}
    sessions: dict[str, list[dict[str, Any]]] = {}
    foreign = 0
    for ev in events:
        if not isinstance(ev, dict) or not ev.get("session_id"):
            continue
        if ev.get("tenant_id") != tenant:
            foreign += 1
            continue
        sessions.setdefault(ev["session_id"], []).append(ev)

    rows: dict[str, dict[str, Any]] = {}
    counts = {"purged_embargo": 0, "dropped_holdout_before_test": 0, "out_of_window": 0, "synthetic_kept_out": 0,
              "class_unknown": 0, "foreign_tenant": foreign, "reviews_agree": 0, "reviews_disagree": 0}
    for sid, evs in sessions.items():
        first = min(_ts(e.get("received_at")) for e in evs)
        t = first + CUTOFF
        sensor = evs[0].get("sensor_id")
        klass = _klass(evs)
        if klass is None:
            counts["class_unknown"] += 1                            # sin clase declarada no se usa
            continue
        vector, sources, last, abstain = prefix(evs, t)
        if _overlaps(gaps, sensor, first, t):
            abstain = abstain or "hueco de captura"
        if _overlaps(contested, sensor, first, t):
            abstain = abstain or "fuente impugnada"
        shift = origin + SHIFT * ((t - origin) // SHIFT + 1)          # cola del turno siguiente
        rec = by_label.get(sid) if isinstance(by_label.get(sid), dict) else None
        label, label_source, label_at = _label(rec, shift + SHIFT)
        if t >= test_end or t < origin:
            counts["out_of_window"] += 1
            continue
        if sensor in held:
            if t < val_end:
                counts["dropped_holdout_before_test"] += 1
                continue
            split = "sensor_retenido"
        elif t < train_end:
            split = "train"
        elif t < val_end:
            split = "validacion"
        else:
            split = "test"
        boundary = {"train": train_end, "validacion": val_end}.get(split)
        if boundary and boundary - EMBARGO <= t:
            counts["purged_embargo"] += 1
            continue
        if klass == "sintetico" and split != "train":
            counts["synthetic_kept_out"] += 1                       # nunca en la evaluación de eficacia
            continue
        agreement = _agreement(rec)
        if agreement:
            counts["reviews_" + agreement] += 1
        campaign = (rec or {}).get("campaign") or next((e["campaign"] for e in evs if e.get("campaign")), None)
        rows[sid] = {"session_id": sid, "sensor_id": sensor, "t": _rfc(t), "shift": _rfc(shift), "split": split,
                     "class": klass, "label": label, "label_source": label_source,
                     "label_at": _rfc(label_at) if label_at else "", "label_reason": str((rec or {}).get("reason") or ""),
                     "label_version": str((rec or {}).get("guide_version") or ""), "critical": bool((rec or {}).get("critical")) and label == "positivo",
                     "review_minutes": float((rec or {}).get("review_minutes") or 0.0),
                     "campaign": str(campaign or f"sesion:{sid}"), "abstain": abstain,
                     "available_at": _rfc(last) if last else "", "sources": sources, **vector}
    audit_extra(spec.get("extra_features"), rows)
    where: dict[str, set[str]] = {}
    for r in rows.values():
        where.setdefault(r["campaign"], set()).add(r["split"])
    crossing = sorted(c for c, s in where.items() if len(s) > 1)
    if crossing:
        raise LeakageError("campaign_across_splits:" + ",".join(crossing))
    extra = sorted({k for r in rows.values() for k in r} - set(COLUMNS))
    return {"tenant_id": tenant, "features": list(FEATURES) + extra, "rows": sorted(rows.values(), key=lambda r: r["t"]),
            "counts": counts}


def _parquet(rows: list[dict[str, Any]], features: list[str]) -> bytes:
    import pyarrow as pa
    import pyarrow.parquet as pq
    cols = list(COLUMNS) + [f for f in features if f not in COLUMNS]
    table = pa.table({c: [r.get(c) for r in rows] for c in cols})
    buf = io.BytesIO()
    pq.write_table(table, buf, compression="zstd")
    return buf.getvalue()


def _canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def snapshot(spec: dict[str, Any], built: dict[str, Any], key: Ed25519PrivateKey, out: Path,
             query: str = "") -> dict[str, Any]:
    """Snapshot inmutable: dataset.parquet, diccionario, ficha y manifiesto firmado con hash de la consulta,
    filas, intervalos y clases por partición, licencia, usos, finalidad, vencimiento y K."""
    out.mkdir(parents=True, exist_ok=False)
    data = _parquet(built["rows"], built["features"])
    (out / "dataset.parquet").write_bytes(data)
    splits = {}
    for s in SPLITS:
        rs = [r for r in built["rows"] if r["split"] == s]
        splits[s] = {"rows": len(rs), "from": rs[0]["t"] if rs else None, "to": rs[-1]["t"] if rs else None,
                     "labels": {lab: sum(1 for r in rs if r["label"] == lab) for lab in (*LABELS, UNKNOWN)},
                     "classes": {c: sum(1 for r in rs if r["class"] == c) for c in CLASSES},
                     "campaigns": len({r["campaign"] for r in rs}),
                     "sensors": sorted({r["sensor_id"] for r in rs})}
    auth = spec["authorization"]
    manifest = {"format": FORMAT, "tenant_id": built["tenant_id"], "purpose": spec["purpose"], "uses": auth["uses"],
                "license": auth["license"], "expires": auth["expires"], "approved_by": auth["approved_by"],
                "approved_at": auth["approved_at"], "k": spec["preregistered"]["k"],
                "preregistered": spec["preregistered"],
                "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
                "parquet_sha256": hashlib.sha256(data).hexdigest(), "rows": len(built["rows"]),
                "features": built["features"], "cutoff_s": CUTOFF.total_seconds(), "shift_h": SHIFT.total_seconds() / 3600,
                "embargo_s": EMBARGO.total_seconds(), "boundaries": {k: spec[k] for k in ("train_end", "validation_end", "test_end")},
                "holdout_sensors": sorted(spec.get("holdout_sensors") or []), "splits": splits, "counts": built["counts"]}
    body = _canonical(manifest)
    (out / "manifest.json").write_text(json.dumps({"document": body.decode(),
                                                   "signature": base64.b64encode(key.sign(body)).decode()}, indent=2))
    (out / "dictionary.json").write_text(json.dumps(COLUMNS, ensure_ascii=False, indent=2))
    (out / "card.md").write_text(card(manifest))
    return manifest


def card(m: dict[str, Any]) -> str:
    """Ficha del dataset: origen, finalidad, usos, vencimiento, particiones y retirada."""
    lines = [f"# Ficha del dataset · tenant {m['tenant_id']}", "",
             f"- Finalidad: {m['purpose']}; usos permitidos: {', '.join(m['uses'])}; licencia: {m['license']}.",
             f"- Aprobado por {m['approved_by']} el {m['approved_at']}; vence el {m['expires']}.",
             f"- Instante de decisión: primera recepción + {int(m['cutoff_s'])} s; turno de {m['shift_h']:g} h; "
             f"embargo de {int(m['embargo_s'])} s antes de cada frontera; K = {m['k']} por turno.",
             f"- Pre-registrado antes del test por {m['preregistered']['agreed_by']} el {m['preregistered']['agreed_at']}: "
             f"K = {m['preregistered']['k']}, coste aceptable {m['preregistered']['cost_limit_min_per_case']} min por "
             "caso confirmado.",
             f"- Revisiones ciegas al score: {m['counts']['reviews_agree']} de acuerdo, "
             f"{m['counts']['reviews_disagree']} en desacuerdo; sesiones sin clase de procedencia descartadas: "
             f"{m['counts']['class_unknown']}.",
             f"- Features: {', '.join(m['features'])}. Ningún ID, IP, tenant, caso, dictamen, credencial, cierre "
             "futuro ni escenario.", "", "| Partición | Filas | Desde | Hasta | Positivos | Negativos | Desconocidas | Campañas | Sensores |",
             "|---|---|---|---|---|---|---|---|---|"]
    for s, v in m["splits"].items():
        lab = v["labels"]
        lines.append(f"| {s} | {v['rows']} | {v['from'] or '—'} | {v['to'] or '—'} | {lab['positivo']} | {lab['negativo']} "
                     f"| {lab[UNKNOWN]} | {v['campaigns']} | {', '.join(v['sensors']) or '—'} |")
    lines += ["", "Retirada: al vencer el permiso o retirarse una fuente, no se usa más este snapshot; se revocan los "
              "accesos futuros, se registra a quién se entregó y se reconstruye sin la fuente retirada. El alias "
              "del modelo entrenado con él vuelve a la regla (`ml/model.py watch`).", ""]
    return "\n".join(lines)


def verify(directory: Path, pub: Ed25519PublicKey, today: date) -> dict[str, Any]:
    """Manifiesto firmado, Parquet íntegro y permiso vigente; si no, DatasetError con el motivo."""
    try:
        signed = json.loads((directory / "manifest.json").read_text())
        pub.verify(base64.b64decode(signed["signature"]), signed["document"].encode())
        manifest = json.loads(signed["document"])
    except (InvalidSignature, OSError, KeyError, TypeError, ValueError):
        raise DatasetError("bad_signature") from None
    if hashlib.sha256((directory / "dataset.parquet").read_bytes()).hexdigest() != manifest["parquet_sha256"]:
        raise DatasetError("parquet_altered")
    if date.fromisoformat(manifest["expires"]) <= today:
        raise DatasetError("permission_expired")
    return manifest


def load_rows(directory: Path) -> list[dict[str, Any]]:
    import pyarrow.parquet as pq
    return pq.read_table(directory / "dataset.parquet").to_pylist()


def _lines(path: str) -> list[Any]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="construye el snapshot (sale con 1 si falta habilitación)")
    b.add_argument("spec")
    b.add_argument("events")
    b.add_argument("labels")
    b.add_argument("--key", required=True)
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify", help="firma, integridad y vigencia del snapshot")
    v.add_argument("dir")
    v.add_argument("--pub", required=True)
    a = ap.parse_args(argv)
    today = datetime.now(timezone.utc).date()
    try:
        if a.cmd == "verify":
            pub = serialization.load_pem_public_key(Path(a.pub).read_bytes())
            print(json.dumps(verify(Path(a.dir), pub, today), ensure_ascii=False, indent=2))
            return 0
        query = Path(a.spec).read_text()
        spec = json.loads(query)
        missing = enablement(spec, today)
        if missing:
            print("no habilitado; la regla sigue activa. Falta: " + ", ".join(missing))
            return 1
        key = serialization.load_pem_private_key(Path(a.key).read_bytes(), None)
        built = build(spec, _lines(a.events), _lines(a.labels), today)
        print(json.dumps(snapshot(spec, built, key, Path(a.out), query), ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"rechazado: {e}" if isinstance(e, (OSError, ValueError)) else f"rechazado: entrada_malformada ({e!r})",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
