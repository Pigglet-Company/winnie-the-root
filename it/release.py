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

Confianza: la clave raíz vive offline y sólo firma el documento de confianza (`trust.json`): claves delegadas
con propósito (`release` o `plugin`) y caducidad, claves revocadas y versiones vetadas, con un número de serie
que sólo crece y una fecha tras la que el documento ya no vale (un documento viejo no puede ocultar un veto).

    python3 it/release.py keygen --out raiz.pem
    python3 it/release.py delegate --root raiz.pem --trust trust.json --key release.pub.pem --not-after 2027-06-30
    python3 it/release.py build --key release.pem --version 0.4.0-rc1 --out dist [--advisories boletin.json]
    python3 it/release.py verify --root raiz.pub.pem --trust trust.json dist/winnie-it-0.4.0-rc1.release.json
    python3 it/release.py revoke --root raiz.pem --trust trust.json --key-id <id>
    python3 it/release.py veto --root raiz.pem --trust trust.json --version 0.4.0-rc1
    python3 it/release.py eol --root raiz.pem --trust trust.json --version 0.4.0 --date 2027-06-30
    python3 it/release.py plugin-key --root raiz.pub.pem --trust trust.json --out distribucion.pub.pem
"""
from __future__ import annotations

import argparse
import ast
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
from datetime import date, datetime, timedelta, timezone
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
INCLUDE = ("it/*.py", "it/manifest.json", "it/matrix.example.json", "it/delivery.example.json", "it/requirements.txt", "it/README.md",
           "it/Containerfile",
           "it/plugins/*/*", "contracts/it-v1/**/*", "docs/it-containment.md",
           "docs/it-offline-support.md", "docs/it-delivery.md", "GLOSSARY.md")
REQUIREMENTS, LICENSES = "it/requirements.txt", "it/licenses.json"
CHANNELS = ("candidata", "release")
VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")
RELEASE_SUFFIX = ".release.json"
PURPOSES = ("release", "plugin")
TRUST_DAYS = 90                      # vigencia por defecto de cada revisión del documento de confianza
STATUSES = ("pendiente", "resuelta")


class ReleaseError(Exception):
    """Motivo corto y estable por el que no sale o no se acepta una release."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm(name: str) -> str:
    """Nombre de distribución normalizado (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _utc(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _raw(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# -- cierre de dependencias -----------------------------------------------------------------------------------
_MARKER_TOKEN = re.compile(r"\s*(\(|\)|not\s+in\b|in\b|and\b|or\b|[a-z_]+|'[^']*'|\"[^\"]*\"|===|==|!=|<=|>=|~=|<|>)")


def _environment() -> dict[str, str]:
    return {"python_version": "%d.%d" % sys.version_info[:2], "python_full_version": platform.python_version(),
            "sys_platform": sys.platform, "platform_system": platform.system(), "os_name": os.name,
            "platform_python_implementation": platform.python_implementation(),
            "implementation_name": sys.implementation.name, "platform_machine": platform.machine(),
            "implementation_version": platform.python_version(), "platform_release": platform.release(),
            "platform_version": platform.version()}


_VERSION_VARS = {"python_version", "python_full_version", "implementation_version"}


def _version_key(v: str) -> tuple[tuple[int, ...], int, str]:
    """Release numérica (con ceros a la derecha quitados) y si es preversión: 3.13rc1 < 3.13 == 3.13.0."""
    m = re.match(r"\s*(\d+(?:\.\d+)*)(.*)", v)
    if not m:
        raise ReleaseError(f"marker_version:{v}")
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums), 0 if m.group(2) else 1, m.group(2)


def _compatible(a: str, b: str) -> bool:
    """~=: igual o posterior y con el mismo prefijo salvo el último componente de b."""
    prefix = [int(x) for x in re.match(r"\d+(?:\.\d+)*", b).group(0).split(".")][:-1]
    nums = [int(x) for x in re.match(r"\d+(?:\.\d+)*", a).group(0).split(".")]
    nums += [0] * (len(prefix) - len(nums))
    return _version_key(a) >= _version_key(b) and nums[:len(prefix)] == prefix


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
        if tok[0] in "'\"":
            return tok[1:-1]
        if tok not in env:
            raise ReleaseError(f"marker_variable:{tok}")
        return env[tok]

    def compare(left: str, op: str, right: str) -> bool:
        if "extra" in (left, right):
            other = right if left == "extra" else left
            return (_norm(value(other)) in {_norm(e) for e in extras}) == (op == "==")
        a, b = value(left), value(right)
        if op in ("in", "not in"):
            return (a in b) == (op == "in")
        if op == "===":
            return a == b
        if left in _VERSION_VARS or right in _VERSION_VARS:
            if op == "~=":
                return _compatible(a, b)
            a, b = _version_key(a), _version_key(b)
        elif op == "~=":
            raise ReleaseError(f"marker:{marker}")
        return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]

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
    direct: bool = False             # pedido en los requisitos, no sólo arrastrado por otro componente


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
    direct = set(pins)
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
        out[key] = Component(key, dist.version, lic, tuple(sorted(set(requires))), key in direct)
    return dict(sorted(out.items()))


# -- puertas --------------------------------------------------------------------------------------------------
def _resolved(decision: dict[str, Any]) -> bool:
    return decision["status"] == "resuelta"


def license_gate(components: dict[str, Component], decisions: dict[str, Any], channel: str) -> list[dict[str, Any]]:
    """Decisión de licencia de cada componente distribuido, el propio (clave `winnie-it`) incluido. Sin decisión
    no sale ningún canal; pendiente sólo sale como candidata, y queda constando quién decide. La licencia anotada
    debe coincidir con la que el componente declara en sus metadatos, cuando la declara."""
    entries = decisions["components"]
    out = []
    for c in components.values():
        key = c.name if c.name == NAME else f"{c.name}=={c.version}"
        d = entries.get(key)
        if d is None:
            raise ReleaseError(f"license_undeclared:{key}")
        if d.get("status") not in STATUSES or not d.get("license") or not d.get("distribution"):
            raise ReleaseError(f"bad_decision:{c.name}")
        if _resolved(d) and not (d.get("decided_by") and d.get("date")):
            raise ReleaseError(f"license_unsigned:{c.name}")
        if not _resolved(d) and not d.get("decides"):
            raise ReleaseError(f"bad_decision:{c.name}")
        if c.license != "NOASSERTION" and d["license"] != c.license:
            raise ReleaseError(f"license_mismatch:{c.name}")
        if not _resolved(d) and channel == "release":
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


def _payload(src: Path, tracked: Optional[set[str]]) -> dict[str, bytes]:
    """Lo que entra en el bundle: ficheros de INCLUDE que git sigue (un fichero suelto en el árbol, como una
    clave olvidada, nunca entra). Sin git, todo lo que casa: sólo vale para una candidata."""
    files = {}
    for pattern in INCLUDE:
        for f in sorted(src.glob(pattern)):
            rel = f.relative_to(src).as_posix()
            if (f.is_file() and not f.is_symlink() and "__pycache__" not in rel
                    and (tracked is None or rel in tracked)):
                files[rel] = f.read_bytes()
    return files


def _tracked(src: Path) -> Optional[set[str]]:
    listed = _git(src, "ls-files", "-z")
    return None if listed is None else {p for p in listed.split("\0") if p}


def _spdx_id(kind: str, name: str) -> str:
    return f"SPDXRef-{kind}-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)


def _spdx(version: str, components: dict[str, Component], decisions: list[dict[str, Any]],
          files: dict[str, bytes], not_distributed: dict[str, Any], created: str) -> dict[str, Any]:
    """SBOM SPDX 2.3: el componente propio con cada fichero entregado y su huella, cada tercero del cierre con
    su licencia declarada, la decisión y quién decide, y las bibliotecas nativas que incluye cada wheel."""
    by_name = {d["name"]: d for d in decisions}
    root_id = _spdx_id("Package", NAME)
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": root_id}]

    def rel(a: str, kind: str, b: str) -> None:
        relationships.append({"spdxElementId": a, "relationshipType": kind, "relatedSpdxElement": b})

    def package(spdx_id: str, name: str, ver: str, d: dict[str, Any], declared: str) -> dict[str, Any]:
        return {"SPDXID": spdx_id, "name": name, "versionInfo": ver, "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False, "licenseDeclared": declared,
                "licenseConcluded": d["license"] if _resolved(d) else "NOASSERTION", "copyrightText": "NOASSERTION",
                "comment": f"origen: {d['origin']}; distribución: {d['distribution']}; decisión: {d['status']}"
                           + (f" ({d['decides']})" if not _resolved(d) else f" ({d['decided_by']}, {d['date']})")}

    own = package(root_id, NAME, version, by_name[NAME], by_name[NAME]["license"])
    sha1 = {rel_path: hashlib.sha1(data).hexdigest() for rel_path, data in files.items()}
    own |= {"filesAnalyzed": True, "licenseInfoFromFiles": ["NOASSERTION"],
            "packageVerificationCode": {"packageVerificationCodeValue":
                                        hashlib.sha1("".join(sorted(sha1.values())).encode()).hexdigest()}}
    packages, spdx_files = [own], []
    for rel_path, data in sorted(files.items()):
        fid = _spdx_id("File", rel_path)
        spdx_files.append({"SPDXID": fid, "fileName": f"./{rel_path}",
                           "checksums": [{"algorithm": "SHA1", "checksumValue": sha1[rel_path]},
                                         {"algorithm": "SHA256", "checksumValue": _sha256(data)}],
                           "licenseConcluded": "NOASSERTION", "licenseInfoInFiles": ["NOASSERTION"],
                           "copyrightText": "NOASSERTION"})
        rel(root_id, "CONTAINS", fid)
    for c in components.values():
        if c.name == NAME:
            continue
        d, pid = by_name[c.name], _spdx_id("Package", c.name)
        packages.append(package(pid, c.name, c.version, d, c.license) | {"externalRefs": [
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
             "referenceLocator": f"pkg:pypi/{c.name}@{c.version}"}]})
        if c.direct:
            rel(root_id, "DEPENDS_ON", pid)
        for r in c.requires:
            rel(pid, "DEPENDS_ON", _spdx_id("Package", r))
        for e in d.get("embeds", []):
            eid = _spdx_id("Package", f"{c.name}-{e['name']}")
            packages.append({"SPDXID": eid, "name": e["name"], "versionInfo": e.get("version", "NOASSERTION"),
                             "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                             "licenseDeclared": e["license"], "licenseConcluded": "NOASSERTION",
                             "copyrightText": "NOASSERTION",
                             "comment": f"biblioteca nativa incluida en el wheel de {c.name}; su decisión va con "
                                        f"la de {c.name} ({d['status']})"})
            rel(pid, "CONTAINS", eid)
    absent = "; ".join(f"{n} ({v['license']}): {v['reason']}" for n, v in sorted(not_distributed.items()))
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{NAME}-{version}",
            "documentNamespace": f"https://winnie.invalid/spdx/{NAME}-{version}-"
                                 f"{_sha256(canonical(sorted(sha1.items())))[:16]}",
            "creationInfo": {"created": created, "creators": ["Tool: winnie-it-release"]},
            "comment": f"No distribuidos en este bundle: {absent}" if absent else "",
            "packages": packages, "files": spdx_files, "relationships": relationships}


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


COMPAT_KINDS = ("queue", "console")


def _compat(src: Path) -> dict[str, Any]:
    """Esquemas de datos que esta versión escribe y sabe leer, tomados del árbol sin ejecutarlo:
    la cola del sensor (it/agent.py) y la consola (it/store.py)."""
    compat = {}
    for kind, module, prefix in (("queue", "agent", "QUEUE"), ("console", "store", "CONSOLE")):
        names, consts = (f"{prefix}_SCHEMA", f"{prefix}_READS"), {}
        for node in ast.parse((src / f"it/{module}.py").read_text()).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in names:
                    consts[node.targets[0].id] = ast.literal_eval(node.value)
        writes, reads = consts.get(names[0]), consts.get(names[1], (0, -1))
        if set(consts) != set(names) or not reads[0] <= writes <= reads[1]:
            raise ReleaseError("bad_compat")
        compat[kind] = {"writes": writes, "reads": list(reads)}
    return compat


WHEEL = re.compile(r"^([A-Za-z0-9_.]+)-([^-]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$")


def _wheels(directory: Path, components: dict[str, Component]) -> dict[str, bytes]:
    """Los wheels del cierre para instalar sin red y `requirements.lock` con su huella: sólo los de cada
    componente en su versión fijada, todos presentes y nada más."""
    wanted = {n: c.version for n, c in components.items() if n != NAME}
    files: dict[str, bytes] = {}
    hashes: dict[str, list[str]] = {}
    for f in sorted(directory.iterdir()):
        m = WHEEL.match(f.name)
        if not (f.is_file() and not f.is_symlink() and m and wanted.get(_norm(m.group(1))) == m.group(2)):
            raise ReleaseError(f"wheel_unexpected:{f.name}")
        files[f"wheels/{f.name}"] = f.read_bytes()
        hashes.setdefault(_norm(m.group(1)), []).append(_sha256(files[f"wheels/{f.name}"]))
    lock = []
    for name in sorted(wanted):
        if name not in hashes:
            raise ReleaseError(f"wheel_missing:{name}")
        lock.append(f"{name}=={wanted[name]} " + " ".join(f"--hash=sha256:{h}" for h in hashes[name]))
    files["requirements.lock"] = ("# pip install --no-index --find-links wheels --require-hashes -r requirements.lock\n"
                                  + "\n".join(lock) + "\n").encode()
    return files


CONTAINERFILE = "it/Containerfile"
BASE_REF = re.compile(r"^ARG BASE=(([a-z0-9./-]+):([A-Za-z0-9._-]+)@sha256:[0-9a-f]{64})$", re.M)


def _oci_base(src: Path, archive: Path, decisions: dict[str, Any], channel: str) -> tuple[bytes, dict[str, Any]]:
    """La imagen base que fija el Containerfile, guardada con `docker save`, para construir la imagen sin
    registro: el archivo debe llevar su etiqueta y, como todo lo que se redistribuye, una decisión de licencia
    (la clave es la referencia con su digest; pendiente sólo sale como candidata)."""
    m = BASE_REF.search((src / CONTAINERFILE).read_text())
    if m is None:
        raise ReleaseError("oci_base_unpinned")
    ref, tag = m.group(1), f"{m.group(2)}:{m.group(3)}"
    data = Path(archive).read_bytes()
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            member = t.extractfile("manifest.json")
            images = json.loads(member.read()) if member else []
    except (tarfile.TarError, KeyError, ValueError):
        images = []
    if not any(tag in (i.get("RepoTags") or []) for i in images if isinstance(i, dict)):
        raise ReleaseError("oci_base_mismatch")
    d = decisions["components"].get(ref)
    if d is None:
        raise ReleaseError(f"license_undeclared:{ref}")
    if d.get("status") not in STATUSES or not d.get("license") or not d.get("distribution"):
        raise ReleaseError(f"bad_decision:{ref}")
    if _resolved(d) and not (d.get("decided_by") and d.get("date")):
        raise ReleaseError(f"license_unsigned:{ref}")
    if channel == "release" and not _resolved(d):
        raise ReleaseError(f"license_pending:{ref}")
    return data, {"ref": ref, "sha256": _sha256(data), "license": d["status"], "decides": d.get("decides")}


class Built(NamedTuple):
    bundle: Path
    release: Path


def build(src: Path, version: str, channel: str, key: Ed25519PrivateKey, out: Path,
          advisories: Optional[list[dict[str, Any]]] = None, env: Optional[dict[str, str]] = None,
          wheels: Optional[Path] = None, oci_base: Optional[Path] = None) -> Built:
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
    created = _utc(datetime.fromtimestamp(epoch, timezone.utc))
    decisions = json.loads((src / LICENSES).read_text())
    components = {NAME: Component(NAME, version, "NOASSERTION", (), True)} | closure(src / REQUIREMENTS, env)
    licensed = license_gate(components, decisions, channel)
    advisories_result = advisory_gate(components, advisories, channel)
    if channel == "release" and wheels is None:
        raise ReleaseError("no_wheels")            # una release se instala sin red
    base = _oci_base(src, oci_base, decisions, channel) if oci_base is not None else None

    files = _payload(src, _tracked(src))
    files[LICENSES] = (src / LICENSES).read_bytes()
    sbom = _spdx(version, components, licensed, files, decisions.get("not_distributed", {}), created)
    if wheels is not None:                         # de terceros: constan en el SBOM como paquetes, no como ficheros
        files |= _wheels(Path(wheels), components)
    if base is not None:
        files["oci/base.tar"] = base[0]
    provenance = {
        "buildType": "winnie-it/release@1", "builder": {"id": "it/release.py", "python": platform.python_version(),
                                                         "platform": sys.platform},
        "source": {"commit": commit, "dirty": dirty, "committed_at": created},
        "version": version, "channel": channel, "offline": wheels is not None,
        "oci_base": base[1] if base else None,
        "materials": {p: _sha256((src / p).read_bytes()) for p in (REQUIREMENTS, LICENSES)}
        | {"advisories": _sha256(canonical(advisories)) if advisories is not None else None},
        "gates": {"licenses": "resueltas" if all(_resolved(d) for d in licensed) else "pendientes declaradas",
                  "advisories": advisories_result},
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
                 "bundle": {"file": bundle.name, "sha256": _sha256(data)}, "compat": _compat(src),
                 "sbom_sha256": _sha256(files["sbom.spdx.json"]),
                 "provenance_sha256": _sha256(files["provenance.json"])}
    release = out / f"{prefix}{RELEASE_SUFFIX}"
    release.write_text(json.dumps(_signed(statement, key) | {"key_id": key_id(key.public_key())}, indent=2) + "\n")
    return Built(bundle, release)


# -- confianza: raíz offline, delegación revocable, veto -------------------------------------------------------
def key_id(key: Ed25519PublicKey) -> str:
    return _sha256(_raw(key))[:16]


def _signed(doc: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    body = canonical(doc).decode()
    return {"document": body, "signature": base64.b64encode(key.sign(body.encode())).decode()}


def _open(signed: dict[str, Any], key: Ed25519PublicKey, reason: str) -> dict[str, Any]:
    try:
        key.verify(base64.b64decode(signed["signature"]), signed["document"].encode())
        return json.loads(signed["document"])
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise ReleaseError(reason) from None


EMPTY_TRUST = {"serial": 0, "delegations": [], "revoked": [], "vetoed": [], "eol": {}}


def _day(text: Optional[str]) -> date:
    try:
        return date.fromisoformat(text)
    except (TypeError, ValueError):
        raise ReleaseError(f"bad_date:{text}") from None


def trust_update(root: Ed25519PrivateKey, signed: Optional[dict[str, Any]], *, delegate: Any = None,
                 not_after: Optional[str] = None, purpose: str = "release", revoke: Optional[str] = None,
                 veto: Optional[str] = None, eol: Optional[tuple[str, str]] = None,
                 now: Optional[datetime] = None, valid_days: int = TRUST_DAYS) -> dict[str, Any]:
    """Nueva revisión del documento de confianza firmada por la raíz: el número de serie sólo crece y la
    revisión caduca a los `valid_days`, así que cada veto alcanza a quien verifique pasado ese plazo."""
    doc = _open(signed, root.public_key(), "bad_trust") if signed else dict(EMPTY_TRUST)
    now = now or datetime.now(timezone.utc)
    doc = {**doc, "serial": doc["serial"] + 1, "issued_at": _utc(now),
           "expires": (now + timedelta(days=valid_days)).date().isoformat()}
    if delegate is not None:
        if purpose not in PURPOSES:
            raise ReleaseError(f"bad_purpose:{purpose}")
        _day(not_after)
        doc["delegations"] = [d for d in doc["delegations"] if d["key_id"] != key_id(delegate)] + [
            {"key_id": key_id(delegate), "public_key": base64.b64encode(_raw(delegate)).decode(),
             "purpose": purpose, "not_after": not_after}]
    if revoke is not None:
        doc["revoked"] = sorted(set(doc["revoked"]) | {revoke})
    if veto is not None:
        doc["vetoed"] = sorted(set(doc["vetoed"]) | {veto})
    if eol is not None:                      # (versión, último día de soporte)
        _day(eol[1])
        doc["eol"] = {**doc.get("eol", {}), eol[0]: eol[1]}
    return _signed(doc, root)


class Verified(NamedTuple):
    version: str
    channel: str
    serial: int
    compat: Optional[dict[str, Any]] = None
    bundle: Optional[Path] = None
    bundle_sha256: str = ""


def open_trust(trust: dict[str, Any], root: Ed25519PublicKey, min_serial: int, today: date) -> dict[str, Any]:
    doc = _open(trust, root, "bad_trust")
    if doc["serial"] < min_serial:
        raise ReleaseError("stale_trust")
    if today > _day(doc.get("expires")):
        raise ReleaseError("trust_expired")
    return doc


def _delegated(doc: dict[str, Any], kid: Optional[str], purpose: str, today: date) -> Ed25519PublicKey:
    if kid in doc["revoked"]:
        raise ReleaseError("revoked")
    delegation = next((d for d in doc["delegations"] if d["key_id"] == kid and d.get("purpose") == purpose), None)
    if delegation is None:
        raise ReleaseError("not_delegated")
    if today > _day(delegation["not_after"]):
        raise ReleaseError("delegation_expired")
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(delegation["public_key"]))


def verify(release: Path, root: Ed25519PublicKey, trust: dict[str, Any], min_serial: int = 0,
           today: Optional[date] = None) -> Verified:
    """Comprueba la release frente a la raíz: documento de confianza vigente y no anterior al ya visto, clave
    delegada para releases sin revocar ni caducar, firma, digest del bundle y de su SBOM y procedencia, y
    versión no vetada."""
    today = today or date.today()
    doc = open_trust(trust, root, min_serial, today)
    release = Path(release)
    signed = json.loads(release.read_text())
    statement = _open(signed, _delegated(doc, signed.get("key_id"), "release", today), "bad_signature")
    if statement.get("name") != NAME or not VERSION.match(str(statement.get("version"))):
        raise ReleaseError("bad_statement")
    if statement["version"] in doc["vetoed"]:
        raise ReleaseError("vetoed")
    if statement["version"] in doc.get("eol", {}) and today > _day(doc["eol"][statement["version"]]):
        raise ReleaseError("eol")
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
    # Las releases anteriores a H04c (cola) y H04d (consola) no lo declaran: escribían y leían el esquema 1.
    compat = {kind: {"writes": 1, "reads": [1, 1]} for kind in COMPAT_KINDS} | (statement.get("compat") or {})
    return Verified(statement["version"], statement["channel"], doc["serial"], compat, bundle,
                    statement["bundle"]["sha256"])


def plugin_key(root: Ed25519PublicKey, trust: dict[str, Any], min_serial: int = 0,
               today: Optional[date] = None) -> Ed25519PublicKey:
    """Clave de distribución de plugins vigente según la raíz: la única delegación `plugin` sin revocar ni
    caducar. Así la clave que el sensor usa para verificar plugins también cuelga de la raíz offline."""
    today = today or date.today()
    doc = open_trust(trust, root, min_serial, today)
    live = [d for d in doc["delegations"] if d.get("purpose") == "plugin" and d["key_id"] not in doc["revoked"]
            and today <= _day(d["not_after"])]
    if len(live) != 1:
        raise ReleaseError("not_delegated" if not live else "ambiguous_plugin_key")
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(live[0]["public_key"]))


def read_bundle(data: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


# -- línea de órdenes -----------------------------------------------------------------------------------------
def _private(path: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("la clave debe ser Ed25519")
    return key


def load_public(path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit("la clave debe ser Ed25519")
    return key


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="genera una clave Ed25519 (privada en --out, pública en .pub.pem)")
    k.add_argument("--out", required=True)
    for name, extra in (("delegate", "--key"), ("revoke", "--key-id"), ("veto", "--version"),
                        ("eol", "--version")):
        t = sub.add_parser(name, help=f"nueva revisión de trust.json firmada por la raíz ({name})")
        t.add_argument("--root", required=True, help="clave privada raíz (offline)")
        t.add_argument("--trust", required=True)
        t.add_argument(extra, required=True)
        if name == "delegate":
            t.add_argument("--not-after", required=True, help="AAAA-MM-DD")
            t.add_argument("--purpose", choices=PURPOSES, default="release")
        if name == "eol":
            t.add_argument("--date", required=True, help="último día de soporte, AAAA-MM-DD")
    b = sub.add_parser("build", help="construye y firma el bundle desde un árbol identificado")
    b.add_argument("--src", default=str(ROOT))
    b.add_argument("--version", required=True)
    b.add_argument("--channel", choices=CHANNELS, default="candidata")
    b.add_argument("--key", required=True, help="clave privada de release delegada")
    b.add_argument("--advisories", help="boletín offline de vulnerabilidades (JSON)")
    b.add_argument("--out", required=True)
    b.add_argument("--oci-base", help="imagen base del Containerfile guardada con docker save, para construir "
                   "la imagen OCI sin registro (exige su decisión de licencia)")
    b.add_argument("--wheels", help="directorio con un wheel por componente del cierre (pip download); "
                                    "obligatorio en el canal release")
    v = sub.add_parser("verify", help="verifica una release frente a la raíz y trust.json")
    v.add_argument("--root", required=True, help="clave pública raíz")
    v.add_argument("--trust", required=True)
    v.add_argument("--min-serial", type=int, default=0)
    v.add_argument("--state", help="fichero con el mayor número de serie ya aceptado (se lee y se actualiza)")
    v.add_argument("release")
    p = sub.add_parser("plugin-key", help="exporta la clave de distribución de plugins delegada por la raíz")
    p.add_argument("--root", required=True, help="clave pública raíz")
    p.add_argument("--trust", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        if a.cmd == "keygen":
            key = Ed25519PrivateKey.generate()
            out = Path(a.out)
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # nunca legible por otros
            with os.fdopen(fd, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
            out.with_suffix(".pub.pem").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            print(f"key_id {key_id(key.public_key())}")
        elif a.cmd in ("delegate", "revoke", "veto", "eol"):
            path = Path(a.trust)
            current = json.loads(path.read_text()) if path.exists() else None
            if a.cmd == "delegate":
                change = {"delegate": load_public(a.key), "not_after": a.not_after, "purpose": a.purpose}
            elif a.cmd == "revoke":
                change = {"revoke": a.key_id}
            elif a.cmd == "veto":
                change = {"veto": a.version}
            else:
                change = {"eol": (a.version, a.date)}
            path.write_text(json.dumps(trust_update(_private(a.root), current, **change), indent=2) + "\n")
        elif a.cmd == "build":
            adv = json.loads(Path(a.advisories).read_text()) if a.advisories else None
            built = build(Path(a.src), a.version, a.channel, _private(a.key), Path(a.out), adv,
                          wheels=Path(a.wheels) if a.wheels else None,
                          oci_base=Path(a.oci_base) if a.oci_base else None)
            print(f"{built.bundle}\n{built.release}")
        elif a.cmd == "plugin-key":
            key = plugin_key(load_public(a.root), json.loads(Path(a.trust).read_text()))
            Path(a.out).write_bytes(key.public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
            print(f"key_id {key_id(key)}")
        else:
            state = Path(a.state) if a.state else None
            seen = max(int(state.read_text()) if state and state.exists() else 0, a.min_serial)
            root, trust = load_public(a.root), json.loads(Path(a.trust).read_text())
            # El documento vigente se recuerda aunque la release se rechace: si no, tras un veto bastaría con
            # volver a presentar el documento anterior.
            serial = open_trust(trust, root, seen, date.today())["serial"]
            if state:
                state.write_text(f"{serial}\n")
            ok = verify(Path(a.release), root, trust, serial)
            print(f"{NAME} {ok.version} ({ok.channel}): verificada con trust serial {ok.serial}")
    except ReleaseError as e:
        print(f"rechazada: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
