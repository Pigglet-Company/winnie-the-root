#!/usr/bin/env python3
"""Contrato de plugin firmado (H04; diseño §12 «Sensor», PLUG-001).

Un plugin externo es un directorio con su declaración (`plugin.json`) y su firma (`plugin.sig`). La declaración
nombra versión, rango de ABI compatible, entrypoint, transporte del puerto, permisos (qué registros de interacción
puede enviar) y límites de memoria y descriptores, además de su entrada del catálogo de plugins. La firma Ed25519
de la clave de distribución cubre la declaración y el hash de cada fichero del paquete. El sensor y la gestión sólo
ofrecen en el catálogo un paquete verificado; uno rechazado nunca llega a lanzarse ni a abrir su puerto, y queda
con un motivo corto.

ABI 1, lo que el supervisor garantiza al proceso del plugin:
  - argumentos `--host H --port P`; el plugin escucha sólo ahí;
  - por la salida estándar, líneas JSON: `{"tick": 1}` cada medio segundo como pulso, y registros
    `{"kind", "data", "session", "ref", "parent"}`, donde `ref` es local y `parent` es el `ref` de otro registro;
  - la entrada estándar se cierra cuando el supervisor desaparece: el plugin debe terminar.

    python3 it/plugin.py sign --key distribucion.pem it/plugins/banner
    python3 it/plugin.py verify --key distribucion.pub.pem it/plugins
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import contract
from profile import canonical, is_industrial, load_manifest

CORE_CAPTURE = frozenset(v for spec in load_manifest()["plugins"].values()
                         for v in spec["fields"].get("capture", {}).get("values", []))

ABI = 1
MAX_MEMORY_MB = 256    # el núcleo no concede más que a sus propios plugins
MAX_FDS = 256
TRANSPORTS = {"tcp"}
DECLARATION, SIGNATURE = "plugin.json", "plugin.sig"
REQUIRED_FIELDS = {"enabled", "port", "max_events_per_s"}
CONTROL_MARKERS = ("upstream", "proxy", "forward", "target")   # un campo así llevaría tráfico hacia el proceso
log = logging.getLogger("winnie.it.plugin")


class PluginError(Exception):
    """Motivo corto y estable del rechazo de un paquete."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    entrypoint: Path
    kinds: frozenset[str]
    memory_mb: int
    fds: int
    catalogue: dict[str, Any]
    key: Ed25519PublicKey = field(repr=False, compare=False)

    def command(self, host: str, port: int) -> list[str]:
        return [sys.executable, "-I", str(self.entrypoint), "--host", host, "--port", str(port)]

    @property
    def rlimits(self) -> tuple[int, int]:
        """Memoria en bytes y descriptores para el proceso del plugin."""
        return self.memory_mb * 1024 * 1024, self.fds

    def recheck(self) -> None:
        """Vuelve a verificar el paquete en disco antes de cada arranque: un plugin no puede reescribirse y
        volver tras caer con código sin firmar."""
        load(self.entrypoint.parent, self.key)


class Loaded(NamedTuple):
    """Paquetes verificados del directorio de plugins y el motivo de cada rechazado."""
    packages: list[Package]
    rejected: dict[str, str]


def read_declaration(path: Path) -> dict[str, Any]:
    return json.loads((Path(path) / DECLARATION).read_text())


def write_declaration(path: Path, decl: dict[str, Any]) -> None:
    (Path(path) / DECLARATION).write_text(json.dumps(decl, indent=2, ensure_ascii=False) + "\n")


def _files(path: Path) -> dict[str, str]:
    """Hash de cada fichero del paquete salvo la firma; un enlace simbólico no se sigue: el paquete no vale."""
    out = {}
    for f in sorted(path.rglob("*")):
        rel = f.relative_to(path)
        if "__pycache__" in rel.parts or rel.as_posix() == SIGNATURE:
            continue
        if f.is_symlink():
            raise PluginError("symlink")
        if f.is_file():
            out[rel.as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def _statement(decl: dict[str, Any], files: dict[str, str]) -> bytes:
    return canonical({"declaration": decl, "files": files})


def sign(path: Path, key: Ed25519PrivateKey) -> None:
    path = Path(path)
    files = _files(path)
    sig = key.sign(_statement(read_declaration(path), files))
    (path / SIGNATURE).write_text(json.dumps({"files": files, "signature": base64.b64encode(sig).decode()},
                                             indent=2) + "\n")


def load(path: Path, key: Ed25519PublicKey) -> Package:
    """Verifica firma, ficheros y declaración; devuelve el paquete o PluginError con el motivo."""
    path = Path(path)
    try:
        signed = json.loads((path / SIGNATURE).read_text())
    except FileNotFoundError:
        raise PluginError("unsigned") from None
    except ValueError:
        raise PluginError("bad_signature") from None
    try:
        decl = read_declaration(path)
        files = signed["files"]
        key.verify(base64.b64decode(signed["signature"]), _statement(decl, files))
    except (InvalidSignature, KeyError, TypeError, ValueError, FileNotFoundError):
        raise PluginError("bad_signature") from None
    present = _files(path)
    if present != files:
        raise PluginError("file_mismatch")
    return _package(path, decl, present, key)


def _ints(*values: Any) -> bool:
    return all(isinstance(v, int) and not isinstance(v, bool) for v in values)


def _package(path: Path, decl: dict[str, Any], files: dict[str, str], key: Ed25519PublicKey) -> Package:
    try:
        name, version, entry = decl["name"], decl["version"], decl["entrypoint"]
        kinds, catalogue, transport = decl["permissions"]["kinds"], decl["catalogue"], decl["transport"]
        abi_min, abi_max = decl["abi"]["min"], decl["abi"]["max"]
        memory_mb, fds = decl["limits"]["memory_mb"], decl["limits"]["fds"]
        platform_os, python_min = decl["platform"]["os"], decl["platform"]["python"]
        fields = catalogue["fields"]
    except (KeyError, TypeError):
        raise PluginError("bad_declaration") from None
    if name != path.name or not isinstance(entry, str) or entry not in files or "/" in entry \
            or transport not in TRANSPORTS or not isinstance(fields, dict) or not REQUIRED_FIELDS <= set(fields) \
            or not isinstance(kinds, list) or not _ints(abi_min, abi_max, memory_mb, fds) \
            or not isinstance(platform_os, list) or not (isinstance(python_min, list) and _ints(*python_min)):
        raise PluginError("bad_declaration")
    if not abi_min <= ABI <= abi_max:
        raise PluginError("abi_incompatible")
    if sys.platform not in platform_os or tuple(sys.version_info[:len(python_min)]) < tuple(python_min):
        raise PluginError("platform_incompatible")
    if not set(kinds) <= contract.INTERACTION:
        raise PluginError("kind_not_allowed")
    capture = fields.get("capture", {}).get("values", [])
    if not set(capture) <= CORE_CAPTURE:   # un paquete no puede ofrecer más captura que el núcleo
        raise PluginError("capture_not_allowed")
    if not (0 < memory_mb <= MAX_MEMORY_MB and 0 < fds <= MAX_FDS):
        raise PluginError("limit_exceeded")
    if "profile" in catalogue and not is_industrial(catalogue):   # sin campo: plugin IT
        raise PluginError("bad_declaration")
    if is_industrial(catalogue) and any(m in f.lower() for f in fields for m in CONTROL_MARKERS):
        raise PluginError("ot_control_not_allowed")   # OT-ISO-001: sin proxy ni control hacia el proceso real
    return Package(name, version, path / entry, frozenset(kinds), memory_mb, fds, catalogue, key)


def load_all(root: Path, key: Ed25519PublicKey, taken: frozenset[str] = frozenset()) -> Loaded:
    """Paquetes verificados del directorio de plugins y, aparte, el motivo de cada rechazado.
    `taken` son los nombres del núcleo: un paquete no puede suplantar a un plugin propio."""
    packages, rejected = [], {}
    root = Path(root)
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []:
        try:
            if d.name in taken:
                raise PluginError("name_taken")
            packages.append(load(d, key))
        except PluginError as e:
            rejected[d.name] = str(e)
    return Loaded(packages, rejected)


def load_external(root: Path, key: Ed25519PublicKey) -> Loaded:
    """Paquetes del directorio de plugins frente al catálogo del núcleo: lo que usan sensor y gestión."""
    return load_all(root, key, frozenset(load_manifest()["plugins"]))


def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--plugins-dir", help="directorio de plugins externos firmados: el catálogo ofrece los verificados")
    ap.add_argument("--distribution-key", help="clave pública Ed25519 (PEM) de distribución que firma los plugins")


def from_args(a: argparse.Namespace, ap: argparse.ArgumentParser) -> Loaded:
    """Lo que sensor y gestión cargan de `--plugins-dir`/`--distribution-key`; cada rechazo queda en el log."""
    if bool(a.plugins_dir) != bool(a.distribution_key):
        ap.error("--plugins-dir y --distribution-key van juntos")
    if not a.plugins_dir:
        return Loaded([], {})
    loaded = load_external(Path(a.plugins_dir), public_key(a.distribution_key))
    for name, why in loaded.rejected.items():
        log.warning("plugin %s rechazado: %s", name, why)
    return loaded


def public_key(path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("la clave de distribución no es Ed25519")
    return key


def extend(manifest: dict[str, Any], packages: list[Package]) -> dict[str, Any]:
    """Catálogo de plugins con las entradas de los paquetes verificados."""
    return {**manifest, "plugins": {**manifest["plugins"], **{p.name: p.catalogue for p in packages}}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="firma un paquete con la clave privada de distribución")
    s.add_argument("--key", required=True)
    s.add_argument("package")
    v = sub.add_parser("verify", help="verifica cada paquete de un directorio de plugins")
    v.add_argument("--key", required=True, help="clave pública de distribución (PEM)")
    v.add_argument("root")
    a = ap.parse_args()
    if a.cmd == "sign":
        sign(Path(a.package), serialization.load_pem_private_key(Path(a.key).read_bytes(), None))
        return
    packages, rejected = load_external(Path(a.root), public_key(a.key))
    for p in packages:
        print(f"{p.name} {p.version}: verificado")
    for name, why in rejected.items():
        print(f"{name}: rechazado ({why})")
    sys.exit(1 if rejected else 0)


if __name__ == "__main__":
    main()
