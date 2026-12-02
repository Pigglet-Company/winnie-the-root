"""Contrato IT v1.0 (diseño §9, «Fixture de conformidad y contrato de lectura»).

Escritor y lector comparten estas reglas: identidad opaca y acotada, secuencia positiva, tiempos
RFC 3339 UTC, kind del catálogo MVP, hash SHA-256 del original y sesión obligatoria en interacción.
problems() devuelve motivos legibles por máquina; nunca copia el payload.
"""
from __future__ import annotations

import json
import re
from typing import Any

SCHEMA_VERSION = "1.0"
MAX_ID = 128
# Catálogo MVP; el perfil de captura forense añade session.input, file.transfer y artifact.*.
KINDS = frozenset({
    "network.connection.start", "network.connection.end", "protocol.request", "protocol.response",
    "auth.result", "sensor.lifecycle", "sensor.heartbeat", "clock.sync", "config.change",
    "admin.action", "collector.receipt", "evidence.access", "evidence.export", "evidence.seal",
    "collector.visibility",
})
INTERACTION = frozenset({"network.connection.start", "network.connection.end", "protocol.request",
                         "protocol.response", "auth.result"})
# Inventario de campos que escribe el agente. received_at, recibo y política los pone el colector.
WRITER_FIELDS = frozenset({"schema_version", "event_id", "tenant_id", "sensor_id", "boot_id", "sequence",
                           "session_id", "parent_event_id", "kind", "observed_at", "observed_at_reason",
                           "clock", "provenance", "raw", "raw_sha256"})
CLOCK_FIELDS = frozenset({"state", "offset_ms", "uncertainty_ms", "source"})
PROVENANCE_FIELDS = frozenset({"producer", "version", "build", "config_ref"})
# Esquema de payload de cada registro de interacción (diseño §9: tipo aceptado = esquema, productor y política):
# campos permitidos y su tipo; ninguno es obligatorio porque se registra sólo lo que se observa.
_S, _N = (str, type(None)), (int,)
PAYLOAD = {
    "network.connection.start": {"src": _S, "dst": _S, "interface": _S, "transport": _S},
    "network.connection.end": {"reason": _S, "closed_by": _S, "bytes_in": _N, "bytes_out": _N},
    "protocol.request": {"class": _S, "credential": _S, "outcome": _S, "status": _N, "profile": _S},
    "protocol.response": {"status": _N, "outcome": _S, "bytes_out": _N},
    "auth.result": {"method": _S, "outcome": _S, "status": _N},
}
MAX_TEXT = 256
_RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def original(kind: str, data: dict[str, Any]) -> bytes:
    """Bytes exactos del original mínimo: UTF-8, compacto, sin salto final. Se fijan una vez."""
    return json.dumps({"kind": kind, **data}, separators=(",", ":"), ensure_ascii=False).encode()


def payload_problems(kind: str, data: Any) -> list[str]:
    """Campos fuera del esquema del tipo, o de otro tipo; nunca copia el valor."""
    schema = PAYLOAD.get(kind)
    if schema is None or not isinstance(data, dict):
        return ["payload_schema"]
    out = []
    for k, v in data.items():
        types = schema.get(k)
        if types is None:
            out.append(f"payload_field:{k}"[:64])
        elif isinstance(v, bool) or not isinstance(v, types) or (isinstance(v, str) and len(v) > MAX_TEXT):
            out.append(f"payload_type:{k}")
    return out


def _id_ok(v: Any) -> bool:
    return isinstance(v, str) and 0 < len(v) <= MAX_ID


def problems(ev: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if ev.get("schema_version") != SCHEMA_VERSION:
        out.append("schema_version: no reconocida")
    for f in ("event_id", "tenant_id", "sensor_id", "boot_id"):
        if not _id_ok(ev.get(f)):
            out.append(f"{f}: vacío, ausente o demasiado largo")
    seq = ev.get("sequence")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        out.append("sequence: debe ser entero positivo")
    kind = ev.get("kind")
    if not isinstance(kind, str):
        kind = None
    if kind not in KINDS:
        out.append("kind: fuera del catálogo")
    sid = ev.get("session_id")
    if (kind in INTERACTION or sid is not None) and not _id_ok(sid):
        out.append("session_id: obligatorio en interacción; si existe, ID acotado")
    pid = ev.get("parent_event_id")
    if pid is not None and not _id_ok(pid):
        out.append("parent_event_id: ID acotado o null")
    obs = ev.get("observed_at")
    if obs is None:
        if not ev.get("observed_at_reason"):
            out.append("observed_at: nulo sin motivo")
    elif not (isinstance(obs, str) and _RFC3339_UTC.match(obs)):
        out.append("observed_at: no es RFC 3339 UTC")
    rec = ev.get("received_at")
    if rec is not None and not (isinstance(rec, str) and _RFC3339_UTC.match(rec)):
        out.append("received_at: no es RFC 3339 UTC")
    if not (isinstance(ev.get("raw_sha256"), str) and _SHA256.match(ev["raw_sha256"])):
        out.append("raw_sha256: no es SHA-256 hex de 64 dígitos")
    clock = ev.get("clock")
    if not isinstance(clock, dict):
        out.append("clock: debe ser objeto")
    else:
        for f in ("offset_ms", "uncertainty_ms"):
            v = clock.get(f)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool)):
                out.append(f"clock.{f}: entero o null")
        if isinstance(clock.get("uncertainty_ms"), int) and clock["uncertainty_ms"] < 0:
            out.append("clock.uncertainty_ms: negativa")
    return out


def writer_problems(item: Any) -> list[str]:
    """problems() más el inventario cerrado del ítem que envía el agente al colector."""
    if not isinstance(item, dict):
        return ["item: debe ser objeto"]
    out = [f"{k}: campo fuera del inventario" for k in sorted(set(item) - WRITER_FIELDS)]
    for name, allowed in (("clock", CLOCK_FIELDS), ("provenance", PROVENANCE_FIELDS)):
        v = item.get(name)
        if not isinstance(v, dict):
            out.append(f"{name}: debe ser objeto")
            continue
        out += [f"{name}.{k}: campo fuera del inventario" for k in sorted(set(v) - allowed)]
        out += [f"{name}.{k}: texto acotado o null" for k, x in v.items()
                if k in allowed and isinstance(x, str) and len(x) > MAX_ID]
    if not isinstance(item.get("raw"), str):
        out.append("raw: base64 obligatorio")
    return out + [p for p in problems(item) if not p.startswith("received_at")]
