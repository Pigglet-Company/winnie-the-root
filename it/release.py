#!/usr/bin/env python3
"""Bundle firmado de la candidata IT (H04b; diseño §12 «Operación de release», OPS-SBOM-001, LIC-001).

Un build produce, de un árbol identificado por commit:
  - `winnie-it-<versión>.tar.gz`: tar determinista con sensor, agente, consola, plugins, perfiles, verificador
    y guías, más `sbom.spdx.json` (SPDX 2.3), `provenance.json` y `licenses.json`;
  - `winnie-it-<versión>.release.json`: declaración {nombre, versión, canal, digest del bundle} firmada por una
    clave de release delegada.

Puertas: cada componente del cierre de dependencias tiene su decisión de licencia en `it/licenses.json` y su
versión fijada en `it/requirements.txt`; ningún componente figura en el boletín de vulnerabilidades del build.
En el canal `release` además: árbol limpio, decisiones resueltas por una persona y boletín presente. El canal
`candidata` admite decisiones pendientes y las deja constar con quién decide.

Confianza: la clave raíz vive offline y sólo firma el documento de confianza (`trust.json`): claves de release
delegadas con caducidad, claves revocadas y versiones vetadas, con un número de serie que sólo crece.

    python3 it/release.py keygen --out raiz.pem
    python3 it/release.py delegate --root raiz.pem --trust trust.json --key release.pub.pem --not-after 2027-06-30
    python3 it/release.py build --key release.pem --version 0.4.0-rc1 --out dist [--advisories boletin.json]
    python3 it/release.py verify --root raiz.pub.pem --trust trust.json dist/winnie-it-0.4.0-rc1.release.json
    python3 it/release.py revoke --root raiz.pem --trust trust.json --key-id <id>
    python3 it/release.py veto --root raiz.pem --trust trust.json --version 0.4.0-rc1
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
from datetime import date, datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, NamedTuple, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from profile import canonical

NAME = "winnie-it"
ROOT = Path(__file__).resolve().parent.parent
# Lo que se entrega: sensor, agente, consola (gestión, colector, vistas, casos), plugins, perfiles, verificador
# y guías. Nunca tests, claves ni cachés.
INCLUDE = ("it/*.py", "it/manifest.json", "it/matrix.example.json", "it/requirements.txt", "it/README.md",
           "it/plugins/*/*", "contracts/it-v1/**/*", "docs/it-containment.md", "GLOSSARY.md")
REQUIREMENTS, LICENSES = "it/requirements.txt", "it/licenses.json"
CHANNELS = ("candidata", "release")
VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
SIG_FILE = ".release.json"


class ReleaseError(Exception):
    """Motivo corto y estable por el que no sale o no se acepta una release."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# -- cierre de dependencias -----------------------------------------------------------------------------------
_MARKER_TOKEN = re.compile(r"\s*(\(|\)|not\s+in\b|in\b|and\b|or\b|[a-z_]+|'[^']*'|\"[^\"]*\"|===|==|!=|<=|>=|~=|<|>)")


def _environment() -> dict[str, str]:
    return {"python_version": "%d.%d" % sys.version_info[:2], "python_full_version": platform.python_version(),
            "sys_platform": sys.platform, "platform_system": platform.system(), "os_name": os.name,
            "platform_python_implementation": platform.python_implementation(),
            "implementation_name": sys.implementation.name, "platform_machine": platform.machine()}


def _version_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.+-]", v))


def marker_holds(marker: str, env: dict[str, str], extras: frozenset[str] = frozenset()) -> bool:
    """Evalúa un marcador PEP 508 sencillo (comparaciones unidas con and/or y paréntesis)."""
    tokens, pos, text = [], 0, marker.strip()
    while pos < len(text):
        m = _MARKER_TOKEN.match(text, pos)
        if not m:
            raise ReleaseError(f"marker:{marker}")
        tokens.append(re.sub(r"\s+", " ", m.group(1)))
        pos = m.end()

    def value(tok: str) -> str:
        return tok[1:-1] if tok[0] in "'\"" else env.get(tok, tok)

    def compare(left: str, op: str, right: str) -> bool:
        if "extra" in (left, right):
            other = right if left == "extra" else left
            return (_norm(value(other)) in {_norm(e) for e in extras}) == (op == "==")
        a, b = value(left), value(right)
        if op in ("in", "not in"):
            return (a in b) == (op == "in")
        if "version" in left or "version" in right:
            a, b = _version_key(a), _version_key(b)
        return {"==": a == b, "===": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b,
                ">=": a >= b, "~=": a >= b}[op]

    def expr(i: int) -> tuple[bool, int]:
        result, i = term(i)
        while i < len(tokens) and tokens[i] == "or":
            right, i = term(i + 1)
            result = result or right
        return result, i

    def term(i: int) -> tuple[bool, int]:
        result, i = atom(i)
        while i < len(tokens) and tokens[i] == "and":
            right, i = atom(i + 1)
            result = result and right
        return result, i

    def atom(i: int) -> tuple[bool, int]:
        if tokens[i] == "(":
            result, i = expr(i + 1)
            return result, i + 1
        return compare(tokens[i], tokens[i + 1], tokens[i + 2]), i + 3

    return expr(0)[0]


def _requirement(line: str) -> tuple[str, frozenset[str], Optional[str], Optional[str]]:
    """nombre, extras, versión fijada (==) y marcador de una línea de requisitos."""
    spec, _, marker = line.partition(";")
    m = re.match(r"\s*([A-Za-z0-9._-]+)\s*(?:\[([^\]]*)\])?\s*(.*)", spec)
    name, extras, constraint = m.group(1), m.group(2) or "", m.group(3).strip()
    pinned = constraint[2:].strip() if constraint.startswith("==") and "," not in constraint else None
    return name, frozenset(e.strip() for e in extras.split(",") if e.strip()), pinned, marker.strip() or None


class Component(NamedTuple):
    name: str
    version: str
    license: str
    requires: tuple[str, ...]


def closure(requirements: Path, env: Optional[dict[str, str]] = None) -> dict[str, Component]:
    """Componentes de terceros que el build instala, con su versión real en este entorno. Cada uno debe estar
    fijado en los requisitos: un cierre sin fijar no es reproducible."""
    env = env or _environment()
    pins, queue = {}, []
    for line in requirements.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name, extras, pinned, marker = _requirement(line)
        if marker and not marker_holds(marker, env):
            continue
        pins[_norm(name)] = pinned
        queue.append((name, extras))
    out: dict[str, Component] = {}
    while queue:
        name, extras = queue.pop()
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            raise ReleaseError(f"not_installed:{_norm(name)}") from None
        key = _norm(dist.metadata["Name"])
        requires = []
        for line in dist.requires or []:
            dep, dep_extras, _, marker = _requirement(line)
            if marker is None or marker_holds(marker, env, extras):
                requires.append(_norm(dep))
                queue.append((dep, dep_extras))
        if key in out:
            out[key] = out[key]._replace(requires=tuple(sorted(set(out[key].requires) | set(requires))))
            continue
        if pins.get(key) != dist.version:
            raise ReleaseError(f"not_pinned:{key}=={dist.version}")
        lic = dist.metadata.get("License-Expression") or "NOASSERTION"
        out[key] = Component(key, dist.version, lic, tuple(sorted(set(requires))))
    return dict(sorted(out.items()))


# -- puertas --------------------------------------------------------------------------------------------------
def license_gate(components: dict[str, Component], decisions: dict[str, Any], channel: str) -> list[dict[str, Any]]:
    """Decisión de licencia de cada componente distribuido. Sin decisión no sale ningún canal; pendiente sólo
    sale como candidata, y queda constando quién decide."""
    entries = decisions["components"]
    out = []
    for c in components.values():
        d = entries.get(f"{c.name}=={c.version}")
        if d is None:
            raise ReleaseError(f"license_undeclared:{c.name}=={c.version}")
        if d["status"] == "resuelta" and not (d.get("decided_by") and d.get("date")):
            raise ReleaseError(f"license_unsigned:{c.name}")
        if d["status"] != "resuelta" and channel == "release":
            raise ReleaseError(f"license_pending:{c.name}")
        out.append({"name": c.name, "version": c.version, **d})
    return out


def advisory_gate(components: dict[str, Component], advisories: Optional[list[dict[str, Any]]], channel: str
                  ) -> str:
    """Boletín offline de vulnerabilidades: [{"id", "package", "versions": [...]}]. Ninguna versión afectada
    sale; sin boletín sólo sale una candidata, que lo declara."""
    if advisories is None:
        if channel == "release":
            raise ReleaseError("no_advisories")
        return "sin comprobar"
    for a in advisories:
        c = components.get(_norm(a["package"]))
        if c is not None and c.version in a["versions"]:
            raise ReleaseError(f"vulnerable:{c.name}=={c.version}:{a['id']}")
    return "sin coincidencias"


# -- build ----------------------------------------------------------------------------------------------------
def _git(src: Path, *args: str) -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _payload(src: Path) -> dict[str, bytes]:
    files = {}
    for pattern in INCLUDE:
        for f in sorted(src.glob(pattern)):
            rel = f.relative_to(src)
            if f.is_file() and not f.is_symlink() and "__pycache__" not in rel.parts:
                files[rel.as_posix()] = f.read_bytes()
    return files


def _spdx(version: str, components: dict[str, Component], decisions: list[dict[str, Any]],
          own: dict[str, Any], files_digest: str, created: str) -> dict[str, Any]:
    by_name = {d["name"]: d for d in decisions}
    root_id = "SPDXRef-Package-winnie-it"

    def package(spdx_id: str, name: str, ver: str, d: dict[str, Any], declared: str, purl: Optional[str]):
        concluded = d["license"] if d["status"] == "resuelta" else "NOASSERTION"
        p = {"SPDXID": spdx_id, "name": name, "versionInfo": ver, "downloadLocation": "NOASSERTION",
             "filesAnalyzed": False, "licenseDeclared": declared, "licenseConcluded": concluded,
             "copyrightText": "NOASSERTION",
             "comment": f"distribución: {d['distribution']}; decisión: {d['status']} ({d['decides']})"
                        + (f"; incluye: {', '.join(d['embeds'])}" if d.get("embeds") else "")}
        if purl:
            p["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                  "referenceLocator": purl}]
        return p

    packages = [package(root_id, NAME, version, own, own["license"], None)]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": root_id}]
    ids = {c: f"SPDXRef-Package-{re.sub(r'[^A-Za-z0-9.-]', '-', c)}" for c in components}
    for c in components.values():
        packages.append(package(ids[c.name], c.name, c.version, by_name[c.name], c.license,
                                f"pkg:pypi/{c.name}@{c.version}"))
    direct = set(components) - {r for c in components.values() for r in c.requires}
    for name in sorted(direct):
        relationships.append({"spdxElementId": root_id, "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": ids[name]})
    for c in components.values():
        for r in c.requires:
            relationships.append({"spdxElementId": ids[c.name], "relationshipType": "DEPENDS_ON",
                                  "relatedSpdxElement": ids[r]})
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{NAME}-{version}",
            "documentNamespace": f"https://winnie.invalid/spdx/{NAME}-{version}-{files_digest[:16]}",
            "creationInfo": {"created": created, "creators": ["Tool: winnie-it-release"]},
            "packages": packages, "relationships": relationships}


def _tar(prefix: str, files: dict[str, bytes], mtime: int) -> bytes:
    """Tar comprimido determinista: mismo árbol, mismos bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in sorted(files):
            info = tarfile.TarInfo(f"{prefix}/{rel}")
            info.size, info.mtime, info.mode = len(files[rel]), mtime, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(files[rel]))
    return gzip.compress(raw.getvalue(), mtime=0)


class Built(NamedTuple):
    bundle: Path
    release: Path


def build(src: Path, version: str, channel: str, key: Ed25519PrivateKey, out: Path,
          advisories: Optional[list[dict[str, Any]]] = None, env: Optional[dict[str, str]] = None) -> Built:
    if not VERSION.match(version):
        raise ReleaseError("bad_version")
    if channel not in CHANNELS:
        raise ReleaseError("bad_channel")
    src = Path(src)
    commit = _git(src, "rev-parse", "HEAD")
    dirty = _git(src, "status", "--porcelain", "--untracked-files=no") != ""
    if channel == "release" and (commit is None or dirty):
        raise ReleaseError("dirty_tree")
    epoch = int(_git(src, "log", "-1", "--format=%ct") or 0)
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    decisions = json.loads((src / LICENSES).read_text())
    components = closure(src / REQUIREMENTS, env)
    third = license_gate(components, decisions, channel)
    own = decisions["components"].get(NAME)
    if own is None:
        raise ReleaseError(f"license_undeclared:{NAME}")
    if own["status"] != "resuelta" and channel == "release":
        raise ReleaseError(f"license_pending:{NAME}")
    checked = advisory_gate(components, advisories, channel)

    files = _payload(src)
    files_digest = _sha256(canonical({k: _sha256(v) for k, v in files.items()}))
    files[LICENSES] = (src / LICENSES).read_bytes()
    sbom = _spdx(version, components, third, own, files_digest, created)
    provenance = {
        "buildType": "winnie-it/release@1", "builder": {"id": "it/release.py", "python": platform.python_version(),
                                                         "platform": sys.platform},
        "source": {"commit": commit, "dirty": dirty, "committed_at": created},
        "version": version, "channel": channel,
        "materials": {p: _sha256((src / p).read_bytes()) for p in (REQUIREMENTS, LICENSES)}
        | {"advisories": _sha256(canonical(advisories)) if advisories is not None else None},
        "gates": {"licenses": "resueltas" if all(d["status"] == "resuelta" for d in third + [own])
                  else "pendientes declaradas", "advisories": checked},
        "files": {k: _sha256(v) for k, v in sorted(files.items())},
    }
    files["sbom.spdx.json"] = json.dumps(sbom, indent=2, ensure_ascii=False).encode() + b"\n"
    files["provenance.json"] = json.dumps(provenance, indent=2, ensure_ascii=False).encode() + b"\n"
    prefix = f"{NAME}-{version}"
    data = _tar(prefix, files, epoch)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    bundle = out / f"{prefix}.tar.gz"
    bundle.write_bytes(data)
    statement = {"name": NAME, "version": version, "channel": channel,
                 "bundle": {"file": bundle.name, "sha256": _sha256(data)},
                 "sbom_sha256": _sha256(files["sbom.spdx.json"]),
                 "provenance_sha256": _sha256(files["provenance.json"])}
    release = out / f"{prefix}{SIG_FILE}"
    release.write_text(json.dumps(_signed(statement, key) | {"key_id": key_id(key.public_key())}, indent=2) + "\n")
    return Built(bundle, release)


# -- confianza: raíz offline, delegación revocable, veto -------------------------------------------------------
def key_id(key: Ed25519PublicKey) -> str:
    return _sha256(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))[:16]


def _signed(doc: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    body = canonical(doc).decode()
    return {"document": body, "signature": base64.b64encode(key.sign(body.encode())).decode()}


def _open(signed: dict[str, Any], key: Ed25519PublicKey, reason: str) -> dict[str, Any]:
    try:
        key.verify(base64.b64decode(signed["signature"]), signed["document"].encode())
        return json.loads(signed["document"])
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise ReleaseError(reason) from None


EMPTY_TRUST = {"serial": 0, "delegations": [], "revoked": [], "vetoed": []}


def trust_update(root: Ed25519PrivateKey, signed: Optional[dict[str, Any]], *, delegate: Any = None,
                 not_after: Optional[str] = None, revoke: Optional[str] = None, veto: Optional[str] = None
                 ) -> dict[str, Any]:
    """Nueva revisión del documento de confianza firmada por la raíz; el número de serie sólo crece."""
    doc = _open(signed, root.public_key(), "bad_trust") if signed else dict(EMPTY_TRUST)
    doc = {**doc, "serial": doc["serial"] + 1, "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if delegate is not None:
        raw = delegate.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        date.fromisoformat(not_after)
        doc["delegations"] = [d for d in doc["delegations"] if d["key_id"] != key_id(delegate)] + [
            {"key_id": key_id(delegate), "public_key": base64.b64encode(raw).decode(), "not_after": not_after}]
    if revoke is not None:
        doc["revoked"] = sorted(set(doc["revoked"]) | {revoke})
    if veto is not None:
        doc["vetoed"] = sorted(set(doc["vetoed"]) | {veto})
    return _signed(doc, root)


class Verified(NamedTuple):
    version: str
    channel: str
    serial: int


def verify(release: Path, root: Ed25519PublicKey, trust: dict[str, Any], min_serial: int = 0,
           today: Optional[date] = None) -> Verified:
    """Comprueba la release frente a la raíz: documento de confianza vigente, clave delegada sin revocar ni
    caducar, firma, digest del bundle y de su SBOM y procedencia, y versión no vetada."""
    doc = _open(trust, root, "bad_trust")
    if doc["serial"] < min_serial:
        raise ReleaseError("stale_trust")
    release = Path(release)
    signed = json.loads(release.read_text())
    kid = signed.get("key_id")
    if kid in doc["revoked"]:
        raise ReleaseError("revoked")
    delegation = next((d for d in doc["delegations"] if d["key_id"] == kid), None)
    if delegation is None:
        raise ReleaseError("not_delegated")
    if (today or date.today()) > date.fromisoformat(delegation["not_after"]):
        raise ReleaseError("delegation_expired")
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(delegation["public_key"]))
    statement = _open(signed, key, "bad_signature")
    if statement["version"] in doc["vetoed"]:
        raise ReleaseError("vetoed")
    bundle = release.parent / Path(statement["bundle"]["file"]).name
    try:
        data = bundle.read_bytes()
    except FileNotFoundError:
        raise ReleaseError("bundle_missing") from None
    if _sha256(data) != statement["bundle"]["sha256"]:
        raise ReleaseError("bundle_mismatch")
    members = read_bundle(data)
    prefix = f"{statement['name']}-{statement['version']}/"
    for name, field in (("sbom.spdx.json", "sbom_sha256"), ("provenance.json", "provenance_sha256")):
        if _sha256(members.get(prefix + name, b"")) != statement[field]:
            raise ReleaseError("bundle_mismatch")
    return Verified(statement["version"], statement["channel"], doc["serial"])


def read_bundle(data: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


# -- línea de órdenes -----------------------------------------------------------------------------------------
def _private(path: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("la clave debe ser Ed25519")
    return key


def _public(path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit("la clave debe ser Ed25519")
    return key


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="genera una clave Ed25519 (privada en --out, pública en .pub.pem)")
    k.add_argument("--out", required=True)
    for name, extra in (("delegate", "--key"), ("revoke", "--key-id"), ("veto", "--version")):
        t = sub.add_parser(name, help=f"nueva revisión de trust.json firmada por la raíz ({name})")
        t.add_argument("--root", required=True, help="clave privada raíz (offline)")
        t.add_argument("--trust", required=True)
        t.add_argument(extra, required=True)
        if name == "delegate":
            t.add_argument("--not-after", required=True, help="AAAA-MM-DD")
    b = sub.add_parser("build", help="construye y firma el bundle desde un árbol identificado")
    b.add_argument("--src", default=str(ROOT))
    b.add_argument("--version", required=True)
    b.add_argument("--channel", choices=CHANNELS, default="candidata")
    b.add_argument("--key", required=True, help="clave privada de release delegada")
    b.add_argument("--advisories", help="boletín offline de vulnerabilidades (JSON)")
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify", help="verifica una release frente a la raíz y trust.json")
    v.add_argument("--root", required=True, help="clave pública raíz")
    v.add_argument("--trust", required=True)
    v.add_argument("--min-serial", type=int, default=0)
    v.add_argument("release")
    a = ap.parse_args()
    try:
        if a.cmd == "keygen":
            key = Ed25519PrivateKey.generate()
            out = Path(a.out)
            out.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
            out.chmod(0o600)
            out.with_suffix(".pub.pem").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            print(f"key_id {key_id(key.public_key())}")
        elif a.cmd in ("delegate", "revoke", "veto"):
            path = Path(a.trust)
            current = json.loads(path.read_text()) if path.exists() else None
            change = {"delegate": {"delegate": _public(a.key) if a.cmd == "delegate" else None,
                                   "not_after": getattr(a, "not_after", None)},
                      "revoke": {"revoke": getattr(a, "key_id", None)},
                      "veto": {"veto": getattr(a, "version", None)}}[a.cmd]
            path.write_text(json.dumps(trust_update(_private(a.root), current, **change), indent=2) + "\n")
        elif a.cmd == "build":
            adv = json.loads(Path(a.advisories).read_text()) if a.advisories else None
            built = build(Path(a.src), a.version, a.channel, _private(a.key), Path(a.out), adv)
            print(f"{built.bundle}\n{built.release}")
        else:
            ok = verify(Path(a.release), _public(a.root), json.loads(Path(a.trust).read_text()), a.min_serial)
            print(f"{NAME} {ok.version} ({ok.channel}): verificada con trust serial {ok.serial}")
    except ReleaseError as e:
        print(f"rechazada: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
