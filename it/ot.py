#!/usr/bin/env python3
"""H07-OT: puerta del perfil industrial (diseño OT-ISO-001, SEC-CONT-001; guía en docs/it-ot.md).

El perfil industrial está separado del IT y cerrado por defecto. Un plugin de ese perfil no se lanza ni abre su
puerto sin un expediente de emplazamiento completo, firmado por el responsable OT con su propia clave (no la de
gestión), para este sensor, en laboratorio, con autorización específica y dentro de su ventana de cambio. Ni el
administrador ni un perfil firmado por gestión lo saltan: la clave de gestión no vale como clave del responsable
OT. El trabajo en planta necesita una decisión posterior del cliente y aquí se rechaza.

    python3 it/ot.py check expediente.json                          # qué falta (1 si falta algo)
    python3 it/ot.py sign --key responsable-ot.pem expediente.json > expediente.signed.json
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from profile import canonical

LAB, PLANT = "laboratorio", "planta"
SITE_TEXT = ("sensor_id", "site_id")
RESPONSIBLE_TEXT = ("owner", "ot_owner", "twin", "availability_assessment", "functional_safety_assessment")
CLOSED = "ot_dossier_missing"


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _when(value: Any) -> Optional[datetime]:
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    return t if t.tzinfo else None


def _window(d: dict[str, Any]) -> Optional[tuple[datetime, datetime]]:
    w = d.get("change_window") if isinstance(d.get("change_window"), dict) else {}
    start, end = _when(w.get("from")), _when(w.get("to"))
    return (start, end) if start and end and start < end else None


def gaps(dossier: Any) -> list[str]:
    """Lo que falta en el expediente de emplazamiento, en el orden de la ficha; vacío si está completo."""
    d = dossier if isinstance(dossier, dict) else {}
    out = [k for k in SITE_TEXT if not _text(d.get(k))]
    if d.get("environment") not in (LAB, PLANT):
        out.append("environment")
    out += [k for k in RESPONSIBLE_TEXT if not _text(d.get(k))]
    if _window(d) is None:
        out.append("change_window")
    limits = d.get("network_limits")
    if not (isinstance(limits, list) and limits and all(_text(x) for x in limits)):
        out.append("network_limits")
    if not _text(d.get("independent_stop")):
        out.append("independent_stop")
    auth = d.get("authorization") if isinstance(d.get("authorization"), dict) else {}
    if not all(_text(auth.get(k)) for k in ("by", "at", "scope")):   # autorización específica del laboratorio
        out.append("authorization")
    return out


def sign(key: Ed25519PrivateKey, dossier: dict[str, Any]) -> dict[str, str]:
    data = canonical(dossier)
    return {"document": data.decode(), "signature": base64.b64encode(key.sign(data)).decode()}


class Gate:
    """Decide si el perfil industrial puede abrirse en este sensor ahora. `refusal()` es None o el motivo."""

    def __init__(self, ot_key: Optional[Ed25519PublicKey], signed: Optional[dict[str, str]], sensor_id: str,
                 management_key: Optional[Ed25519PublicKey],
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        """`management_key` es la clave de los perfiles de sensor: obligatoria para no aceptarla como clave OT."""
        self.key, self.signed, self.sensor_id, self.now = ot_key, signed, sensor_id, now
        self.management_key = management_key

    @classmethod
    def closed(cls, sensor_id: str) -> "Gate":
        """Instalación IT: sin clave del responsable OT ni expediente de emplazamiento."""
        return cls(None, None, sensor_id, None)

    def refusal(self) -> Optional[str]:
        if self.key is None or self.signed is None:
            return CLOSED
        if self.management_key is not None and _raw(self.key) == _raw(self.management_key):
            return "management_key_not_ot"
        try:
            data = self.signed["document"].encode()
            self.key.verify(base64.b64decode(self.signed["signature"], validate=True), data)
            d = json.loads(data)
        except (KeyError, TypeError, ValueError, AttributeError, InvalidSignature):
            return "bad_signature"
        missing = gaps(d)
        if missing:
            return f"dossier_incomplete:{missing[0]}"
        if d["sensor_id"] != self.sensor_id:
            return "not_for_this_sensor"
        if d["environment"] == PLANT:
            return "plant_needs_decision"
        start, end = _window(d)
        if not start <= self.now() < end:
            return "outside_change_window"
        return None


def _raw(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def from_args(a: argparse.Namespace, sensor_id: str, management_key: Ed25519PublicKey,
              ap: argparse.ArgumentParser) -> Gate:
    """Puerta del sensor desde `--ot-key`/`--ot-dossier`; sin ellos el perfil industrial queda cerrado."""
    if bool(a.ot_key) != bool(a.ot_dossier):
        ap.error("--ot-key y --ot-dossier van juntos")
    if not a.ot_key:
        return Gate.closed(sensor_id)
    key = serialization.load_pem_public_key(Path(a.ot_key).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        ap.error("la clave del responsable OT no es Ed25519")
    return Gate(key, json.loads(Path(a.ot_dossier).read_text()), sensor_id, management_key)


def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--ot-key", help="clave pública Ed25519 (PEM) del responsable OT, distinta de la de gestión")
    ap.add_argument("--ot-dossier", help="expediente de emplazamiento firmado por el responsable OT")


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="qué falta en un expediente de emplazamiento")
    c.add_argument("dossier")
    s = sub.add_parser("sign", help="firma el expediente de emplazamiento con la clave privada del responsable OT")
    s.add_argument("--key", required=True)
    s.add_argument("dossier")
    a = ap.parse_args(argv)
    try:
        dossier = json.loads(Path(a.dossier).read_text())
        if a.cmd == "sign":
            print(json.dumps(sign(serialization.load_pem_private_key(Path(a.key).read_bytes(), None), dossier)))
            return 0
    except OSError:
        print("rechazado: unreadable", file=sys.stderr)
        return 2
    except (ValueError, TypeError):
        print("rechazado: bad_input", file=sys.stderr)
        return 2
    missing = gaps(dossier)
    if missing:
        print("Perfil industrial cerrado. Falta en el expediente de emplazamiento:")
        print("\n".join(f"- {x}" for x in missing))
        return 1
    print("Expediente de emplazamiento completo; para abrir el perfil industrial falta la firma del responsable OT"
          " y estar dentro de la ventana de cambio.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
