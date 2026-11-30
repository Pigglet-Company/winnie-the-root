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
_RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def original(kind: str, data: dict[str, Any]) -> bytes:
    """Bytes exactos del original mínimo: UTF-8, compacto, sin salto final. Se fijan una vez."""
    return json.dumps({"kind": kind, **data}, separators=(",", ":"), ensure_ascii=False).encode()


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
    if kind not in KINDS:
        out.append("kind: fuera del catálogo")
    if kind in INTERACTION and not _id_ok(ev.get("session_id")):
        out.append("session_id: obligatorio en eventos de interacción")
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
    clock = ev.get("clock") or {}
    unc = clock.get("uncertainty_ms")
    if unc is not None and (not isinstance(unc, int) or unc < 0):
        out.append("clock.uncertainty_ms: negativa")
    return out
