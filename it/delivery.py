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


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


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
    support = _dict(scope.get("support"))
    gaps += [f"support.{k}" for k in ("channel", "hours") if not _text(support.get(k))]
    psirt = _dict(scope.get("psirt"))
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
HUMAN_ITEMS = ("security_review", "obligations", "owners", "support_terms", "rights", "distribution_authorization",
               "client_acceptance")
PASSED, FAILED = "superado", "fallido"
PSIRT_OK = ("superado", "no aplicable")         # resultados de pilot.psirt() que sostienen la promoción
COMPLETE = "completo"
ACCEPTED, CANDIDATE = "aceptada", "candidata"
DEFERRED = ("ML por cliente (H06)", "gestionado o híbrido (H07)", "OT (H07)")
# Cómo comprueba el cliente cada activo que llega: los del bundle, por su digest firmado; los informes y la
# evidencia los genera él y los valida sin red.
IN_BUNDLE = ("sensor", "consola", "reglas")
VERIFY_BUNDLE = "python3 it/release.py verify --root raiz.pub.pem --trust trust.json winnie-it-{version}.release.json"
VERIFY_EVIDENCE = "python3 -I it/verify.py paquete.zip --export-key custodio.pem --receipt-key colector.pem"


def _gap(record: str, item: str, owner: str) -> dict[str, str]:
    return {"record": record, "item": item, "owner": owner}


def _owner(item: Any, where: str) -> str:
    if not _text(_dict(item).get("owner")):
        raise DeliveryError(f"item_without_owner:{where}")
    return item["owner"]


def _record(pending: list[dict[str, str]], failed: bool = False) -> dict[str, Any]:
    return {"status": FAILED if failed else PENDING if pending else COMPLETE, "pending": pending}


def _tested(name: str, items: Any, keys: tuple[str, ...]) -> tuple[dict[str, str], list[dict[str, str]], bool]:
    """Pruebas con su evidencia: superado con referencia, fallido o pendiente con dueño."""
    items = _dict(items)
    owners = {k: _owner(items.get(k), f"{name}.{k}") for k in keys}
    pending = [_gap(name, k, owners[k]) for k in keys
               if items[k].get("result") != PASSED or not _text(items[k].get("ref"))]
    return owners, pending, any(items[k].get("result") == FAILED for k in keys)


def _repo(spec: dict[str, Any]) -> dict[str, Any]:
    """Repo/build: las pruebas del build, el digest entregado igual al aceptado, las diferencias con el
    pilotado calculadas sobre esos mismos bundles con lo afectado repetido o revisado, y ninguna licencia de
    terceros pendiente (la decide su responsable; la herramienta nunca la resuelve)."""
    owners, pending, failed = _tested("repo", spec.get("repo"), REPO_ITEMS)
    delivered, piloted = spec.get("delivered_digest"), _dict(spec.get("piloted")).get("digest")
    if not _text(delivered) or delivered != spec.get("accepted_digest"):
        pending.append(_gap("repo", "digest entregado distinto del aceptado", owners["digest"]))
    if not _text(piloted):
        pending.append(_gap("repo", "digest pilotado sin declarar", owners["digest"]))
    elif piloted != delivered:
        build = _dict(spec.get("build"))
        if (build.get("piloted"), build.get("candidate")) != (piloted, delivered):
            pending.append(_gap("repo", "diferencias con el build pilotado sin calcular sobre estos bundles",
                                owners["suites"]))
        else:
            repeated, reviewed = spec.get("repeated") or [], spec.get("reviewed") or []
            pending += [_gap("repo", f"repetir {s}", owners["suites"]) for s in build.get("suites") or []
                        if s not in repeated]
            pending += [_gap("repo", f"revisar {p}", owners["suites"]) for p in build.get("review") or []
                        if p not in reviewed]
    licenses = _dict(spec.get("licenses")).get("components")
    if not isinstance(licenses, dict) or not licenses:
        pending.append(_gap("repo", "decisiones de licencia del bundle sin aportar", owners["licenses"]))
    else:
        pending += [_gap("repo", f"licencia de {name}", d.get("decides") if _text(_dict(d).get("decides"))
                         else owners["licenses"])
                    for name, d in sorted(licenses.items()) if _dict(d).get("status") != "resuelta"]
    return _record(pending, failed)


def _pilot(spec: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    """Piloto: el acta de la versión pilotada promueve sin pendientes, con costes medidos, soporte acordado,
    un ejercicio PSIRT superado (o no aplicable por decisión) de esa versión y los SLO que el alcance promete;
    la firman todos los que pedía, y el caso del piloto se puede reproducir."""
    pilot = _dict(spec.get("pilot"))
    owner = _owner(pilot, "pilot")
    record, signatures = _dict(pilot.get("record")), _dict(pilot.get("signatures"))
    version = _dict(spec.get("piloted")).get("version")
    missing = []
    if not _text(version) or record.get("version") != version:
        missing.append("acta de otra versión que la pilotada")
    if record.get("decision") != "promover" or record.get("pending"):
        missing.append("acta sin decisión de promover")
    if _dict(_dict(record.get("observed")).get("cost_per_sensor_month")).get("status") != "medido":
        missing.append("coste por sensor y mes sin medir")
    targets = _dict(record.get("targets"))
    if not targets.get("support"):
        missing.append("soporte sin acordar en el acta")
    if not any(_dict(x).get("result") in PSIRT_OK and _dict(x).get("release") == version
               for x in _list(record.get("psirt"))):
        missing.append("ejercicio PSIRT de la versión pilotada")
    by = _list(signatures.get("by"))
    unsigned = [str(s) for s in _list(record.get("signatures_pending")) or ["acta"] if s not in by]
    if unsigned or not _iso_day(signatures.get("date")) or not _text(signatures.get("channel")):
        missing.append("firmas del acta: " + ", ".join(unsigned or ["fecha y canal"]))
    if not _text(pilot.get("case")):
        missing.append("caso reproducible del piloto")
    agreed = _dict(targets.get("slo"))
    missing += [f"SLO sin medir en el piloto: {s.get('metric')}" for s in _list(scope.get("slo"))
                if isinstance(s, dict) and not (_text(s.get("metric")) and s["metric"] in agreed)]
    return _record([_gap("pilot", m, owner) for m in missing])


def _human(spec: dict[str, Any], scope: dict[str, Any], assets: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Humano: cada aprobación con quién, fecha y canal; derechos abiertos o huecos del alcance también la
    dejan pendiente."""
    human = _dict(spec.get("human"))
    owners = {k: _owner(human.get(k), f"human.{k}") for k in HUMAN_ITEMS}
    pending = [_gap("human", k, owners[k]) for k in HUMAN_ITEMS
               if not (_text(human[k].get("by")) and _iso_day(human[k].get("date")) and _text(human[k].get("channel")))]
    pending += [_gap("human", f"derechos de {a}: {', '.join(r['missing'])}", r["owner"])
                for a, r in assets.items() if r["status"] == PENDING]
    pending += [_gap("human", f"alcance: {g}", owners["support_terms"]) for g in check_scope(scope)]
    return _record(pending)


def _delivered(asset: str, version: str, digest: Any, scope: dict[str, Any]) -> dict[str, Any]:
    if asset in IN_BUNDLE:
        how, digest = VERIFY_BUNDLE.format(version=version), digest
    elif asset == "informes":
        how, digest = VERIFY_EVIDENCE + "  # los genera el cliente: cada paquete con su propio manifiesto", None
    else:
        how, digest = "manifiesto firmado del propio activo (H06)", None
    return {"asset": asset, "digest": digest, "verify": how,
            "coverage": {"platforms": [p for p in _list(scope.get("platforms"))
                                       if isinstance(p, dict) and asset in _list(p.get("components"))],
                         "support": scope.get("support"), "eol": scope.get("eol")}}


def dossier(spec: Any) -> dict[str, Any]:
    """Expediente de entrega: repo/build, despliegue, piloto y humano, enlazados por la versión pilotada y los
    digests pilotado, aceptado y entregado. Sólo queda aceptada con los cuatro completos; si no, sigue
    candidata y dice qué falta y de quién depende. Lo aplazado (activos no entregados, ML, gestionado/híbrido
    y OT) consta como no prometido."""
    if not isinstance(spec, dict) or not _text(spec.get("version")):
        raise DeliveryError("spec")
    scope = _dict(spec.get("scope"))
    assets = rights(spec.get("assets"))
    owners, pending, failed = _tested("deployment", spec.get("deployment"), DEPLOYMENT_ITEMS)
    records = {"repo": _repo(spec), "deployment": _record(pending, failed), "pilot": _pilot(spec, scope),
               "human": _human(spec, scope, assets)}
    return {"format": "winnie-delivery/1", "version": spec["version"],
            "status": ACCEPTED if all(r["status"] == COMPLETE for r in records.values()) else CANDIDATE,
            "records": records, "pending": [p for r in records.values() for p in r["pending"]],
            "rights": assets,
            "delivered": [_delivered(a, spec["version"], spec.get("delivered_digest"), scope)
                          for a, r in assets.items() if r["status"] != NOT_DELIVERED],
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
    except (OSError, ValueError) as e:
        print(f"rechazado: {e}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == ACCEPTED else 1


if __name__ == "__main__":
    sys.exit(main())
