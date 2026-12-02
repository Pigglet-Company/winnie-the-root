#!/usr/bin/env python3
"""H07-G: evaluación de la modalidad híbrida (diseño «Operación sin telemetría al proveedor»; guía en
docs/it-hybrid.md).

Híbrido es el on-prem dedicado más un contrato de salida: qué campos salen, con qué finalidad, hacia qué
destinos y por qué flujos (salud y features incluidas, porque también identifican). La modalidad está
deshabilitada mientras falte algo del expediente; gestionado no se evalúa aquí y queda deshabilitado.

    python3 modalities/hybrid.py enablement expediente.json          # qué falta (sale con 1 si falta algo)
    python3 modalities/hybrid.py monitor contrato.json observado.jsonl  # flujos fuera de contrato (1 si hay)
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import sys
import uuid
from datetime import date
from pathlib import Path
from typing import Any, Callable

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:   # sin dependencias del colector: sólo enablement y monitor
    AESGCM = None

ON_PREM, HYBRID, MANAGED = "on-prem-dedicado", "hibrido", "gestionado"
TEXT = ("scope", "residency", "support", "incidents", "export", "deletion")
DATED = ("independent_review", "decision")


class HybridError(ValueError):
    """Motivo corto y estable; nunca lleva datos del cliente."""


def _date(value: Any) -> date | None:
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _names(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(_text(v) and "*" not in v for v in value)


def contract_gaps(c: Any, today: date) -> list[str]:
    """Lo que falta o sobra en el contrato de salida; vacío si es utilizable hoy."""
    if not isinstance(c, dict) or not c:
        return ["contract"]
    out = [f"contract.{k}" for k in ("tenant_id", "purpose") if not _text(c.get(k))]
    if isinstance(c.get("version"), bool) or not isinstance(c.get("version"), int):
        out.append("contract.version")
    exp = _date(c.get("expires"))
    if exp is None or exp < today:
        out.append("contract.expires")
    if c.get("revoked") is not False:
        out.append("contract.revoked")
    flows = c.get("flows")
    if not isinstance(flows, dict) or not flows:
        return out + ["contract.flows"]
    for name in sorted(flows):
        f = flows[name] if isinstance(flows[name], dict) else {}
        out += [f"contract.flows.{name}.{k}" for k in ("fields", "destinations") if not _names(f.get(k))]
    return out


def enablement(record: Any, today: Any) -> list[str]:
    """Qué falta para habilitar la modalidad híbrida; vacío sólo con el expediente completo."""
    r = record if isinstance(record, dict) else {}
    today = _date(today) if not isinstance(today, date) else today
    if r.get("modality") == MANAGED:
        return ["modality (gestionado no se evalúa en esta entrega)"]
    if r.get("modality") != HYBRID:
        return ["modality"]
    need = r.get("need") if isinstance(r.get("need"), dict) else {}
    need_at = _date(need.get("at"))
    out = [] if need_at and _text(need.get("validated_by")) and _text(need.get("statement")) else ["need"]
    out += [] if _text(r.get("scope")) else ["scope"]
    owner = r.get("owner") if isinstance(r.get("owner"), dict) else {}
    out += [] if _text(owner.get("name")) and _text(owner.get("role")) else ["owner"]
    c = r.get("contract")
    out += ["contract"] if not c else contract_gaps(c, today)
    out += [k for k in TEXT[1:] if not _text(r.get(k))]
    out += [] if _names(r.get("agreements")) else ["agreements"]
    for k in DATED:
        d = r.get(k) if isinstance(r.get(k), dict) else {}
        at = _date(d.get("at"))
        if not (at and _text(d.get("by"))):
            out.append(k)
        elif need_at and at < need_at:
            out.append(f"{k} (anterior a la necesidad)")
    return out


def active(record: Any, today: Any) -> str:
    """Modalidad en vigor: híbrido sólo con el expediente completo; si no, el on-prem dedicado."""
    return HYBRID if not enablement(record, today) else ON_PREM


def _flow(contract: dict[str, Any], flow: str) -> dict[str, Any] | None:
    flows = contract.get("flows") if isinstance(contract.get("flows"), dict) else {}
    f = flows.get(flow)
    return f if isinstance(f, dict) else None


def tcp_send(destination: str, payload: bytes, timeout: float = 5.0) -> None:
    """Envío por defecto: una conexión TCP por mensaje al destino `host:puerto` del contrato."""
    host, _, port = destination.rpartition(":")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)


class Outbox:
    """Bandeja de salida del lado cliente. Cada trabajo queda ligado al tenant y a la versión del contrato con
    que se creó, y sólo guarda los campos permitidos. Al entregarlo se vuelve a leer el contrato: si cambió,
    venció o se revocó, o si se ejecuta en el contexto de otro tenant, no sale nada."""

    def __init__(self, contract_of: Callable[[str], Any], today: Callable[[], date] = date.today):
        self.contract_of, self.today = contract_of, today
        self.jobs: dict[str, dict[str, Any]] = {}

    def _contract(self, tenant_id: str) -> dict[str, Any]:
        c = self.contract_of(tenant_id)
        if not isinstance(c, dict) or c.get("tenant_id") != tenant_id:
            raise HybridError("no_contract")
        return c

    def enqueue(self, tenant_id: str, flow: str, record: Any) -> dict[str, Any]:
        c = self._contract(tenant_id)
        f = _flow(c, flow)
        if f is None:
            raise HybridError(f"flow_not_allowed:{flow}")
        if not isinstance(record, dict):
            raise HybridError("bad_record")
        job = {"job_id": str(uuid.uuid4()), "tenant_id": tenant_id, "flow": flow, "contract_version": c["version"],
               "data": {k: record[k] for k in f["fields"] if k in record}}
        self.jobs[job["job_id"]] = job
        return dict(job)

    def deliver(self, job: dict[str, Any], tenant_context: str, send: Callable[[str, bytes], None]) -> None:
        stored = self.jobs.get(job.get("job_id")) if isinstance(job, dict) else None
        if stored is None:
            raise HybridError("unknown_job")
        if stored["tenant_id"] != tenant_context:
            raise HybridError("tenant_context")
        c = self._contract(stored["tenant_id"])
        if contract_gaps(c, self.today()):
            raise HybridError("contract_revoked")
        f = _flow(c, stored["flow"])
        if c["version"] != stored["contract_version"] or f is None:
            raise HybridError("contract_changed")
        data = {k: v for k, v in stored["data"].items() if k in f["fields"]}
        payload = json.dumps({"tenant_id": stored["tenant_id"], "flow": stored["flow"],
                              "contract_version": stored["contract_version"], "data": data},
                             sort_keys=True, separators=(",", ":")).encode()
        try:
            for destination in f["destinations"]:
                send(destination, payload)
        except Exception:   # el motivo del error puede llevar datos: no sale ni se encadena
            raise HybridError("send_failed") from None
        del self.jobs[stored["job_id"]]

    def pending(self, tenant_id: str) -> list[str]:
        return [j["job_id"] for j in self.jobs.values() if j["tenant_id"] == tenant_id]


class Vault:
    """Lado proveedor: lo recibido de cada tenant, cifrado con una clave propia del tenant que se le entrega al
    abrirlo. El tenant va en los datos asociados: un backup sólo se restaura en su tenant y con su clave. La
    retirada borra datos y clave y no admite más entradas ni restauraciones."""

    def __init__(self) -> None:
        self.keys: dict[str, bytes] = {}
        self.records: dict[str, list[tuple[bytes, bytes]]] = {}
        self.withdrawn: set[str] = set()

    @staticmethod
    def _aad(tenant_id: str) -> bytes:
        return b"winnie-hybrid/1 " + tenant_id.encode()

    def _live(self, tenant_id: str) -> None:
        if tenant_id in self.withdrawn:
            raise HybridError("withdrawn")

    def open_tenant(self, tenant_id: str) -> bytes:
        self._live(tenant_id)
        if tenant_id in self.keys:
            raise HybridError("tenant_exists")
        self.keys[tenant_id], self.records[tenant_id] = AESGCM.generate_key(256), []
        return self.keys[tenant_id]

    def put(self, tenant_id: str, data: dict[str, Any]) -> None:
        self._live(tenant_id)
        if tenant_id not in self.keys:
            raise HybridError("no_tenant")
        nonce = os.urandom(12)
        ct = AESGCM(self.keys[tenant_id]).encrypt(nonce, json.dumps(data, sort_keys=True).encode(),
                                                  self._aad(tenant_id))
        self.records[tenant_id].append((nonce, ct))

    def read(self, tenant_id: str) -> list[dict[str, Any]]:
        if tenant_id not in self.keys:
            return []
        a, aad = AESGCM(self.keys[tenant_id]), self._aad(tenant_id)
        return [json.loads(a.decrypt(n, ct, aad)) for n, ct in self.records[tenant_id]]

    def backup(self, tenant_id: str) -> bytes:
        return json.dumps([[base64.b64encode(n).decode(), base64.b64encode(ct).decode()]
                           for n, ct in self.records.get(tenant_id, [])]).encode()

    def restore(self, tenant_id: str, blob: bytes, key: bytes) -> None:
        self._live(tenant_id)
        try:
            items = [(base64.b64decode(n), base64.b64decode(ct)) for n, ct in json.loads(blob)]
            a = AESGCM(key)
            for n, ct in items:
                a.decrypt(n, ct, self._aad(tenant_id))
        except (InvalidTag, TypeError, ValueError):
            raise HybridError("bad_key") from None
        self.keys[tenant_id], self.records[tenant_id] = key, items

    def withdraw(self, tenant_id: str) -> None:
        self.keys.pop(tenant_id, None)
        self.records.pop(tenant_id, None)
        self.withdrawn.add(tenant_id)


def monitor(contract: dict[str, Any], observed: list[dict[str, Any]]) -> list[str]:
    """Lo que un monitor externo vio salir y el contrato no permite, con su posición en la captura."""
    out = []
    for i, o in enumerate(observed):
        try:
            p = json.loads(o["payload"])
            if not isinstance(p, dict) or not isinstance(p.get("data"), dict):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            out.append(f"{i}: not_json")
            continue
        f = _flow(contract, p.get("flow"))
        if p.get("tenant_id") != contract.get("tenant_id"):
            out.append(f"{i}: tenant {p.get('tenant_id')}")
        elif f is None:
            out.append(f"{i}: flow {p.get('flow')}")
        elif o.get("destination") not in f["destinations"]:
            out.append(f"{i}: destination {o.get('destination')}")
        else:
            out += [f"{i}: field {k}" for k in sorted(p["data"]) if k not in f["fields"]]
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enablement", help="qué falta para habilitar la modalidad híbrida")
    e.add_argument("record")
    m = sub.add_parser("monitor", help="flujos capturados fuera del contrato de salida")
    m.add_argument("contract")
    m.add_argument("observed", help="JSONL con destination y payload por conexión vista")
    a = ap.parse_args()
    try:
        if a.cmd == "enablement":
            missing = enablement(json.loads(Path(a.record).read_text()), date.today())
            if missing:
                print("Modalidad híbrida deshabilitada: sigue el on-prem dedicado. Falta:")
                print("\n".join(f"- {x}" for x in missing))
                sys.exit(1)
            print("Modalidad híbrida habilitada por el expediente.")
            return
        with open(a.observed) as f:
            observed = [json.loads(line) for line in f if line.strip()]
        found = monitor(json.loads(Path(a.contract).read_text()), observed)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"rechazado: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    print("\n".join(found))
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
