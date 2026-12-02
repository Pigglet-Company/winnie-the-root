"""Perfil declarativo firmado de un sensor (H02; diseño §9 «Salud y control»).

La gestión publica revisiones del perfil deseado firmadas con su clave Ed25519. El sensor sólo aplica un
documento firmado por esa clave, emitido para su propia identidad, de revisión posterior a la aplicada y
válido contra el catálogo de plugins. Sólo hay campos tipados del catálogo: ninguna orden ni texto libre que
ejecutar. El sensor informa de la revisión aplicada o del error por el buzón.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MANIFEST_PATH = Path(__file__).with_name("manifest.json")
INDUSTRIAL = "industrial"   # perfil del catálogo de un plugin industrial (H07-OT)


def is_industrial(catalogue: Any) -> bool:
    return isinstance(catalogue, dict) and catalogue.get("profile") == INDUSTRIAL


class ProfileError(Exception):
    """Motivo corto y estable: se informa tal cual como error del perfil."""


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, Any]:
    return json.loads(Path(path).read_text())


def manifest_digest(manifest: dict[str, Any], names: Any = None) -> str:
    """Digest del catálogo de plugins; con `names`, sólo de esas entradas. El perfil firma el de los plugins que
    nombra: un plugin rechazado en un lado sólo bloquea los perfiles que lo usan, no el resto."""
    if names is not None:
        manifest = {"manifest_version": manifest.get("manifest_version"),
                    "plugins": {n: manifest["plugins"].get(n) for n in sorted(names)}}
    return hashlib.sha256(canonical(manifest)).hexdigest()


def validate(manifest: dict[str, Any], plugins: Any) -> None:
    """El perfil sólo nombra plugins y campos del catálogo de plugins, con su tipo y rango."""
    if not isinstance(plugins, dict):
        raise ProfileError("plugins_not_object")
    for name, conf in plugins.items():
        spec = manifest["plugins"].get(name)
        if spec is None:
            raise ProfileError(f"unknown_plugin:{name}")
        if not isinstance(conf, dict):
            raise ProfileError(f"plugin_not_object:{name}")
        for field, value in conf.items():
            f = spec["fields"].get(field)
            if f is None:
                raise ProfileError(f"unknown_field:{name}.{field}")
            if f["type"] == "bool" and not isinstance(value, bool):
                raise ProfileError(f"bad_type:{name}.{field}")
            if f["type"] == "int" and (isinstance(value, bool) or not isinstance(value, int)
                                       or not f["min"] <= value <= f["max"]):
                raise ProfileError(f"out_of_range:{name}.{field}")
            if f["type"] == "enum" and value not in f["values"]:
                raise ProfileError(f"bad_value:{name}.{field}")
    ports: dict[int, str] = {}
    profiles = set()
    for name in sorted(plugins):   # dos plugins activos nunca comparten puerto
        spec, conf = manifest["plugins"][name], plugins[name]
        fields = spec["fields"]
        if conf.get("enabled", fields["enabled"].get("default")):
            port = conf.get("port", fields["port"].get("default"))
            if port in ports:
                raise ProfileError(f"port_taken:{name}")
            ports[port] = name
            profiles.add(is_industrial(spec))
    if len(profiles) > 1:   # el perfil industrial va separado: nunca junto a plugins IT activos
        raise ProfileError("industrial_mixed")


def sign(key: Ed25519PrivateKey, document: dict[str, Any]) -> dict[str, str]:
    data = canonical(document)
    return {"document": data.decode(), "signature": base64.b64encode(key.sign(data)).decode()}


def issue(key: Ed25519PrivateKey, manifest: dict[str, Any], tenant_id: str, sensor_id: str, revision: int,
          plugins: dict[str, Any], now: datetime | None = None) -> dict[str, str]:
    validate(manifest, plugins)
    return sign(key, {"tenant_id": tenant_id, "sensor_id": sensor_id, "revision": revision,
                      "manifest_sha256": manifest_digest(manifest, plugins), "plugins": plugins,
                      "issued_at": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")})


class Applier:
    """Lado sensor: verifica y aplica; guarda la última revisión aplicada en el directorio del sensor."""

    def __init__(self, directory: Path, tenant_id: str, sensor_id: str, public_key: Ed25519PublicKey,
                 manifest: dict[str, Any]):
        self.dir, self.tenant_id, self.sensor_id = Path(directory), tenant_id, sensor_id
        self.key, self.manifest = public_key, manifest
        self.path = self.dir / "profile.applied.json"

    def applied(self) -> dict[str, Any] | None:
        return json.loads(self.path.read_text()) if self.path.exists() else None

    def apply(self, signed: dict[str, str]) -> dict[str, Any]:
        try:
            data = signed["document"].encode()
            self.key.verify(base64.b64decode(signed["signature"], validate=True), data)
            doc = json.loads(data)
        except (KeyError, TypeError, ValueError, InvalidSignature):
            raise ProfileError("bad_signature") from None
        if (doc.get("tenant_id"), doc.get("sensor_id")) != (self.tenant_id, self.sensor_id):
            raise ProfileError("not_for_this_sensor")
        current = self.applied()
        if not isinstance(doc.get("revision"), int) or (current and doc["revision"] <= current["revision"]):
            raise ProfileError("stale_revision")
        validate(self.manifest, doc.get("plugins"))
        if doc.get("manifest_sha256") != manifest_digest(self.manifest, doc["plugins"]):
            raise ProfileError("manifest_mismatch")
        tmp = self.path.with_suffix(".new")
        with open(tmp, "w") as f:
            json.dump(doc, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        return doc
