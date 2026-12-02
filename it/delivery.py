#!/usr/bin/env python3
"""Cierre H05: entrega y aceptación de la versión comercial on-prem (diseño «Entrega, mantenimiento y
derechos» y «Operación de release»; guía en docs/it-delivery.md).

Comprueba lo que una máquina puede comprobar; las aprobaciones son de personas y, sin ellas, la entrega sigue
candidata con cada pendiente y su dueño. No juzga si una licencia, un SLO o un plazo son correctos.

    python3 it/delivery.py scope alcance.json                       # huecos del alcance (sale con 1 si hay)
    python3 it/delivery.py diff pilotado.tar.gz candidato.tar.gz    # diferencias y suites a repetir
    python3 it/delivery.py dossier expediente.json                  # 0 sólo si la entrega queda aceptada
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
from datetime import date
from pathlib import Path
from typing import Any

SCOPE_TEXT = ("version", "patches", "advisories", "eol", "migration_guide")
PLATFORM_TEXT = ("os", "arch", "python", "abi")


class DeliveryError(ValueError):
    pass


def _text(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _iso_day(value: Any) -> bool:
    try:
        date.fromisoformat(value)
    except (TypeError, ValueError):
        return False
    return True


def check_scope(scope: Any) -> list[str]:
    """Huecos del alcance aprobado: matriz SO/ABI y versiones por componente, SLO, canal de soporte,
    titular y suplente del PSIRT, parches, avisos, fecha de fin de soporte y guía de migración previa."""
    if not isinstance(scope, dict):
        return ["scope"]
    gaps = [k for k in SCOPE_TEXT if not _text(scope.get(k))]
    if "eol" not in gaps and not _iso_day(scope["eol"]):
        gaps.append("eol")
    platforms = scope.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        gaps.append("platforms")
    else:
        for i, p in enumerate(platforms):
            p = p if isinstance(p, dict) else {}
            gaps += [f"platforms[{i}].{k}" for k in PLATFORM_TEXT if not _text(p.get(k))]
            if not isinstance(p.get("components"), list) or not p["components"]:
                gaps.append(f"platforms[{i}].components")
    slo = scope.get("slo")
    if not isinstance(slo, list) or not slo or not all(
            isinstance(s, dict) and all(_text(s.get(k)) for k in ("metric", "target", "source")) for s in slo):
        gaps.append("slo")
    support = scope.get("support") if isinstance(scope.get("support"), dict) else {}
    gaps += [f"support.{k}" for k in ("channel", "hours") if not _text(support.get(k))]
    psirt = scope.get("psirt") if isinstance(scope.get("psirt"), dict) else {}
    gaps += [f"psirt.{k}" for k in ("owner", "deputy", "intake") if not _text(psirt.get(k))]
    if "psirt.deputy" not in gaps and psirt.get("deputy") == psirt.get("owner"):
        gaps.append("psirt.deputy")
    return gaps


# Activos de la tabla «Entrega, mantenimiento y derechos» y lo que debe constar de cada uno.
ASSETS = ("sensor", "consola", "reglas", "informes", "datasets", "pesos")
RIGHTS = ("license", "notices", "recipient", "rights", "purpose", "validity", "withdrawal", "approved_by")
CLOSED, PENDING, NOT_DELIVERED = "cerrado", "pendiente", "no entregado"


def rights(assets: Any) -> dict[str, dict[str, Any]]:
    """Cierre de derechos por activo. Un activo que llega al cliente queda cerrado sólo con licencia,
    avisos, destinatario, derechos, propósito, vigencia, retirada y la aprobación de una persona; si falta
    algo, pendiente con su dueño. Un activo que no se entrega consta como tal y no se promete."""
    if not isinstance(assets, dict):
        raise DeliveryError("assets")
    out = {}
    for name in ASSETS:
        a = assets.get(name)
        if not isinstance(a, dict) or not isinstance(a.get("delivered"), bool):
            raise DeliveryError(f"asset_undeclared:{name}")
        if not _text(a.get("owner")):
            raise DeliveryError(f"asset_without_owner:{name}")
        missing = [k for k in RIGHTS if not _text(a.get(k))] if a["delivered"] else []
        status = NOT_DELIVERED if not a["delivered"] else PENDING if missing else CLOSED
        out[name] = {"status": status, "missing": missing, "owner": a["owner"]}
    return out


OFFLINE_INSTALL = "tests/check_it_offline_install.sh"
MAX_PROVENANCE = 4 << 20


def _provenance(bundle: bytes) -> dict[str, Any]:
    """provenance.json de un bundle de release.py, sin extraer nada al disco."""
    try:
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as tar:
            for m in tar:
                if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/provenance.json") \
                        and m.size <= MAX_PROVENANCE:
                    doc = json.loads(tar.extractfile(m).read())
                    if isinstance(doc, dict) and isinstance(doc.get("files"), dict):
                        return doc
    except (tarfile.TarError, OSError, EOFError, gzip.BadGzipFile, ValueError):
        pass
    raise DeliveryError("bad_bundle")


def _suites(module: str, tests: Path) -> list[str]:
    pattern = re.compile(rf"^\s*(?:import|from)\s+{re.escape(module)}\b", re.M)
    return [f"tests/{t.name}" for t in sorted(tests.glob("test_*.py")) if pattern.search(t.read_text())]


def build_diff(piloted: bytes, candidate: bytes, tests: Path) -> dict[str, Any]:
    """Diferencias del bundle candidato respecto del pilotado (ficheros por huella, constructor e imagen
    base) y qué repetir: un módulo cambiado, las suites que lo importan; una guía, su revisión; cualquier
    otra cosa (dependencias, licencias, plugins, Containerfile, constructor o base), todas las suites y la
    instalación sin red."""
    a, b = _provenance(piloted), _provenance(candidate)
    changed = sorted(k for k in a["files"].keys() | b["files"].keys() if a["files"].get(k) != b["files"].get(k))
    changed += [f"provenance.{k}" for k in ("builder", "oci_base") if a.get(k) != b.get(k)]
    review = [p for p in changed if p.endswith(".md")]
    suites: set[str] = set()
    for p in changed:
        module = re.fullmatch(r"it/(\w+)\.py", p)
        if module:
            suites.update(_suites(module[1], Path(tests)))
        elif p not in review:
            suites.update(f"tests/{t.name}" for t in Path(tests).glob("test_*.py"))
            suites.add(OFFLINE_INSTALL)
    return {"piloted": hashlib.sha256(piloted).hexdigest(), "candidate": hashlib.sha256(candidate).hexdigest(),
            "same": not changed, "changed": changed, "suites": sorted(suites), "review": review}


# Los cuatro expedientes enlazados de la aceptación (ENTREGAS «Cierre H05»).
REPO_ITEMS = ("commit", "digest", "provenance", "sbom", "licenses", "suites", "signature")
DEPLOYMENT_ITEMS = ("offline_install", "acl", "revocation", "host_loss", "restore_client_keys", "rollback",
                    "zip_third_party")
HUMAN_ITEMS = ("security_review", "obligations", "owners", "support_terms", "rights", "client_acceptance")
PASSED, FAILED = "superado", "fallido"
COMPLETE = "completo"
ACCEPTED, CANDIDATE = "aceptada", "candidata"
DEFERRED = ("ML por cliente (H06)", "gestionado o híbrido (H07)", "OT (H07)")


def _owner(item: Any, where: str) -> str:
    if not isinstance(item, dict) or not _text(item.get("owner")):
        raise DeliveryError(f"item_without_owner:{where}")
    return item["owner"]


def _tested(name: str, items: Any, keys: tuple[str, ...]) -> tuple[list[dict[str, str]], bool]:
    """Pruebas con su evidencia: superado con referencia, fallido o pendiente con dueño."""
    items = items if isinstance(items, dict) else {}
    pending, failed = [], False
    for k in keys:
        item = items.get(k)
        owner = _owner(item, f"{name}.{k}")
        if item.get("result") == FAILED:
            failed = True
        if item.get("result") != PASSED or not _text(item.get("ref")):
            pending.append({"record": name, "item": k, "owner": owner})
    return pending, failed


def _approved(item: Any) -> bool:
    return isinstance(item, dict) and _text(item.get("by")) and _iso_day(item.get("date")) \
        and _text(item.get("channel"))


def _pilot(pilot: Any, scope: dict[str, Any]) -> list[dict[str, str]]:
    """El acta cuenta si promueve, la firman todos los que pedía y fija los SLO que el alcance promete."""
    owner = _owner(pilot, "pilot")
    record = pilot.get("record") if isinstance(pilot.get("record"), dict) else {}
    signatures = pilot.get("signatures") if isinstance(pilot.get("signatures"), dict) else {}
    agreed = (record.get("targets") or {}).get("slo") or {}
    missing = []
    if record.get("decision") != "promover":
        missing.append("acta sin decisión de promover")
    unsigned = [s for s in record.get("signatures_pending") or ["acta"] if s not in (signatures.get("by") or [])]
    if unsigned or not _iso_day(signatures.get("date")) or not _text(signatures.get("channel")):
        missing.append("firmas del acta: " + ", ".join(unsigned or ["fecha y canal"]))
    missing += [f"SLO sin medir en el piloto: {s.get('metric')}" for s in scope.get("slo") or []
                if isinstance(s, dict) and s.get("metric") not in agreed]
    return [{"record": "pilot", "item": m, "owner": owner} for m in missing]


def dossier(spec: dict[str, Any]) -> dict[str, Any]:
    """Expediente de entrega: repo/build, despliegue, piloto y humano, enlazados. Sólo queda aceptada con
    los cuatro completos, el digest entregado igual al aceptado y, si el build cambió desde el piloto, las
    suites afectadas repetidas; si no, sigue candidata y dice qué falta y de quién depende. Lo aplazado
    (activos no entregados, ML, gestionado/híbrido y OT) consta como no prometido."""
    if not isinstance(spec, dict):
        raise DeliveryError("spec")
    scope = spec.get("scope") if isinstance(spec.get("scope"), dict) else {}
    assets = rights(spec.get("assets"))
    records: dict[str, dict[str, Any]] = {}

    pending, failed = _tested("repo", spec.get("repo"), REPO_ITEMS)
    repo_owner = spec["repo"]["digest"]["owner"]
    if not _text(spec.get("delivered_digest")) or spec.get("delivered_digest") != spec.get("accepted_digest"):
        pending.append({"record": "repo", "item": "digest entregado distinto del aceptado", "owner": repo_owner})
    build = spec.get("build") if isinstance(spec.get("build"), dict) else {}
    if build.get("same") is not True:
        pending += [{"record": "repo", "item": f"repetir {s}", "owner": spec["repo"]["suites"]["owner"]}
                    for s in build.get("suites") or ["todas las suites"] if s not in (spec.get("repeated") or [])]
    records["repo"] = {"pending": pending, "failed": failed}

    pending, failed = _tested("deployment", spec.get("deployment"), DEPLOYMENT_ITEMS)
    records["deployment"] = {"pending": pending, "failed": failed}

    records["pilot"] = {"pending": _pilot(spec.get("pilot"), scope), "failed": False}

    human = spec.get("human") if isinstance(spec.get("human"), dict) else {}
    pending = [{"record": "human", "item": k, "owner": _owner(human.get(k), f"human.{k}")}
               for k in HUMAN_ITEMS if not _approved(human.get(k))]
    pending += [{"record": "human", "item": f"derechos de {a}: {', '.join(r['missing'])}", "owner": r["owner"]}
                for a, r in assets.items() if r["status"] == PENDING]
    pending += [{"record": "human", "item": f"alcance: {g}", "owner": human["support_terms"]["owner"]}
                for g in check_scope(scope)]
    records["human"] = {"pending": pending, "failed": False}

    for r in records.values():
        r["status"] = FAILED if r["failed"] else PENDING if r["pending"] else COMPLETE
        del r["failed"]
    all_pending = [p for r in records.values() for p in r["pending"]]
    version, digest = spec.get("version"), spec.get("delivered_digest")
    delivered = [{"asset": a, "digest": digest, "rights": r["status"],
                  "verify": f"python3 it/release.py verify --root raiz.pub.pem --trust trust.json "
                            f"winnie-it-{version}.release.json  # bundle sha256 {digest}",
                  "coverage": {"platforms": [p for p in scope.get("platforms") or []
                                             if isinstance(p, dict) and a in (p.get("components") or [])],
                               "support": scope.get("support"), "eol": scope.get("eol")}}
                 for a, r in assets.items() if r["status"] != NOT_DELIVERED]
    return {"format": "winnie-delivery/1", "version": version,
            "status": ACCEPTED if all(r["status"] == COMPLETE for r in records.values()) else CANDIDATE,
            "records": records, "pending": all_pending, "rights": assets, "build": build,
            "delivered": delivered,
            "not_promised": [a for a, r in assets.items() if r["status"] == NOT_DELIVERED] + list(DEFERRED)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scope", help="huecos del alcance aprobado (sale con 1 si hay)").add_argument("scope")
    d = sub.add_parser("diff", help="diferencias del bundle candidato con el pilotado y qué repetir")
    d.add_argument("piloted")
    d.add_argument("candidate")
    d.add_argument("--tests", default=str(Path(__file__).resolve().parent.parent / "tests"))
    sub.add_parser("dossier", help="expediente de entrega (sale con 0 sólo si queda aceptada)").add_argument("spec")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "scope":
            gaps = check_scope(json.loads(Path(a.scope).read_text()))
            print("\n".join(gaps))
            return 1 if gaps else 0
        if a.cmd == "diff":
            diff = build_diff(Path(a.piloted).read_bytes(), Path(a.candidate).read_bytes(), Path(a.tests))
            print(json.dumps(diff, ensure_ascii=False, indent=2))
            return 0 if diff["same"] else 1
        result = dossier(json.loads(Path(a.spec).read_text()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"rechazado: {e}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == ACCEPTED else 1


if __name__ == "__main__":
    sys.exit(main())
