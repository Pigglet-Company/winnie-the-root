#!/usr/bin/env python3
"""Verificador offline de paquetes evidence/1 (H03c; diseño §10 «Prueba de un tercero»).

    python3 -I verify.py PAQUETE.zip --export-key custodio.pem --receipt-key colector.pem [--json]

Las claves públicas del custodio y de recibos del colector son la raíz de confianza y llegan por otro
canal: las copias de keys/ y trust.json no se usan. Sólo depende de la biblioteca estándar y de
`cryptography`, para que un tercero lo ejecute sin el sistema que generó el paquete.

Resultado por eje: estructura, confianza (firma), integridad de bytes, trazabilidad
(original → adquisición → recibo → proyección), cobertura del alcance y calidad temporal.
Salida: 0 verificable sin reservas, 2 íntegro con salvedades, 1 fallo de integridad, confianza o
estructura (también ante contenido malformado). La firma acredita los bytes recibidos por el colector; no acredita identidad humana,
completitud de lo ocurrido durante un silencio, corrección del reloj ni admisibilidad judicial.
Límites v1: una clave por papel (sin historial de rotaciones); de los perfiles sólo viaja el digest, no
el documento; el propio verificador se comprueba aparte con la raíz de distribución.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import io
import json
import stat
import unicodedata
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FORMAT = "evidence/1"
SUPPORTED = {"format": FORMAT, "projection": "case-events/1", "receipt": "canonical-json/ed25519"}
FIXED = {"manifest.json", "manifest.sig"}
REQUIRED = {"keys/export.pub", "keys/receipt.pub", "trust.json", "acquisition.ndjson", "receipts.ndjson",
            "receipts.sig", "events.ndjson", "edges.ndjson", "clocks.ndjson", "gaps.ndjson", "profiles.json",
            "rules.json", "schemas.json", "audit.ndjson", "custody.ndjson", "report.md", "README.txt"}
MAX_MEMBERS = 10_000
MAX_TOTAL = 64 * 1024 * 1024       # expansión total admitida
MAX_RATIO = 200                    # compresión por miembro por encima de la cual se rechaza
AXES = ("structure", "trust", "integrity", "traceability", "coverage", "temporal")
PROJECTED = ("boot_id", "sequence", "kind", "session_id", "parent_event_id", "observed_at")


class StructureError(Exception):
    pass


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def rfc3339(t: datetime) -> str:
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + (f".{t.microsecond:06d}" if t.microsecond else "") + "Z"


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def signed(key: Ed25519PublicKey, sig_b64: Any, data: bytes) -> bool:
    try:
        key.verify(base64.b64decode(sig_b64, validate=True), data)
        return True
    except (InvalidSignature, binascii.Error, TypeError, ValueError):
        return False


# -- estructura ---------------------------------------------------------------------------------
def _safe_name(name: str) -> bool:
    parts = name.split("/")
    return (bool(name) and not name.startswith("/") and "\\" not in name and ":" not in parts[0]
            and all(p not in ("", ".", "..") for p in parts))


def read_members(archive: bytes) -> dict[str, bytes]:
    """Miembros del ZIP tras rechazar rutas absolutas, traversal, enlaces, duplicados y expansión excesiva."""
    try:
        z = zipfile.ZipFile(io.BytesIO(archive))
        infos = z.infolist()
    except (zipfile.BadZipFile, OSError, ValueError) as e:
        raise StructureError(f"no es un ZIP legible: {e}") from None
    if len(infos) > MAX_MEMBERS:
        raise StructureError("demasiadas entradas")
    names = [i.filename for i in infos]
    if len(set(names)) != len(names):
        raise StructureError("entradas duplicadas: " + ", ".join(sorted({n for n in names if names.count(n) > 1})))
    folded = [unicodedata.normalize("NFC", n).casefold() for n in names]
    if len(set(folded)) != len(folded):
        raise StructureError("nombres que sólo difieren en mayúsculas o normalización Unicode")
    total = 0
    for i in infos:
        if not (i.filename.isascii() or i.flag_bits & 0x800):
            raise StructureError(f"nombre no marcado como UTF-8: {i.filename!r}")
        if not _safe_name(i.filename) or i.is_dir():
            raise StructureError(f"ruta no admitida: {i.filename!r}")
        if stat.S_ISLNK(i.external_attr >> 16):
            raise StructureError(f"enlace simbólico: {i.filename}")
        if i.flag_bits & 0x1:
            raise StructureError(f"miembro cifrado: {i.filename}")
        total += i.file_size
        if total > MAX_TOTAL or i.file_size > MAX_RATIO * max(i.compress_size, 1) + 4096:
            raise StructureError(f"expansión excesiva en {i.filename}")
    out = {}
    for i in infos:
        try:
            with z.open(i) as f:
                data = f.read(i.file_size + 1)   # el tamaño declarado puede mentir: no se lee más
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as e:
            raise StructureError(f"{i.filename}: {e}") from None
        if len(data) != i.file_size:
            raise StructureError(f"tamaño declarado falso en {i.filename}")
        out[i.filename] = data
    return out


def _ndjson(files: dict[str, bytes], name: str) -> list[dict[str, Any]]:
    try:
        rows = [json.loads(line) for line in files[name].decode().splitlines() if line]
    except (KeyError, ValueError, UnicodeDecodeError):
        raise StructureError(f"{name}: no es NDJSON") from None
    if not all(isinstance(r, dict) for r in rows):
        raise StructureError(f"{name}: cada línea debe ser un objeto")
    return rows


def _json(files: dict[str, bytes], name: str) -> Any:
    try:
        return json.loads(files[name].decode())
    except (KeyError, ValueError, UnicodeDecodeError):
        raise StructureError(f"{name}: no es JSON") from None


# -- verificación -------------------------------------------------------------------------------
class Report:
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.originals = 0

    def fail(self, axis: str, detail: str, path: str | None = None, event_id: str | None = None, **kw: Any) -> None:
        self.findings.append({"axis": axis, "severity": "fail", "detail": detail, "path": path,
                              "event_id": event_id} | kw)

    def caveat(self, axis: str, detail: str, **kw: Any) -> None:
        self.findings.append({"axis": axis, "severity": "caveat", "detail": detail} | kw)

    def result(self, checked: bool = True) -> dict[str, Any]:
        axes = {}
        for a in AXES:
            sev = {f["severity"] for f in self.findings if f["axis"] == a}
            axes[a] = "fail" if "fail" in sev else "caveats" if "caveat" in sev else "ok" if checked else "not_checked"
        if not checked:
            axes = {a: ("fail" if a == "structure" else "not_checked") for a in AXES}
        code = 1 if "fail" in axes.values() else 2 if "caveats" in axes.values() else 0
        return {"exit": code, "axes": axes, "originals": self.originals, "findings": self.findings}


def verify(archive: bytes, export_key: Ed25519PublicKey, receipt_key: Ed25519PublicKey) -> dict[str, Any]:
    """Verifica un paquete evidence/1 frente a la raíz externa. Devuelve exit, ejes y hallazgos."""
    rep = Report()
    try:
        files = read_members(archive)
        if not FIXED <= files.keys():
            raise StructureError("faltan manifest.json o manifest.sig")
        manifest = _json(files, "manifest.json")
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise StructureError("formato distinto de evidence/1")
        listed = manifest.get("members")
        if not isinstance(listed, list) or not all(isinstance(m, dict) and isinstance(m.get("path"), str)
                                                    for m in listed):
            raise StructureError("lista de miembros inválida")
        paths = [m["path"] for m in listed]
        if paths != sorted(set(paths)) or FIXED & set(paths):
            raise StructureError("lista de miembros desordenada, repetida o con el manifiesto")
        unexpected = sorted(files.keys() - set(paths) - FIXED)
        if unexpected:
            raise StructureError("miembros inesperados: " + ", ".join(unexpected))
        if not REQUIRED <= set(paths):
            raise StructureError("faltan miembros obligatorios: " + ", ".join(sorted(REQUIRED - set(paths))))
        if manifest.get("mode") not in ("complete", "partial") or not isinstance(manifest.get("missing"), list):
            raise StructureError("modo o lista de ausencias inválidos")
    except StructureError as e:
        rep.fail("structure", str(e))
        return rep.result(checked=False)

    _trust(rep, files, manifest, export_key)
    _integrity(rep, files, listed)
    try:
        events, gaps = _traceability(rep, files, manifest, export_key, receipt_key)
        _caveats(rep, manifest, events, gaps)
    except StructureError as e:
        rep.fail("structure", str(e))
    except (KeyError, TypeError, ValueError, AttributeError) as e:   # contenido firmado pero malformado
        rep.fail("structure", f"contenido malformado: {type(e).__name__}: {e}")
    return rep.result()


def _trust(rep: Report, files: dict[str, bytes], manifest: dict[str, Any], export_key: Ed25519PublicKey) -> None:
    if not signed(export_key, files["manifest.sig"].strip(), files["manifest.json"]):
        rep.fail("trust", "manifest.sig no verifica con la clave del custodio de la raíz externa",
                 path="manifest.sig")
    if manifest.get("key_id") != key_id(export_key):
        rep.fail("trust", f"key_id {manifest.get('key_id')!r} no es el de la raíz externa {key_id(export_key)}",
                 path="manifest.json")


def _integrity(rep: Report, files: dict[str, bytes], listed: list[dict[str, Any]]) -> None:
    for m in listed:
        data = files.get(m["path"])
        if data is None:
            rep.fail("integrity", "miembro listado ausente", path=m["path"])
        elif len(data) != m.get("bytes") or sha256(data) != m.get("sha256"):
            rep.fail("integrity", "bytes o SHA-256 distintos de los del manifiesto", path=m["path"])


def _corrected(observed: str | None, clock: dict[str, Any]) -> dict[str, Any] | None:
    off = clock.get("offset_ms")
    if not observed or not isinstance(off, int) or not off:   # igual que case._event
        return None
    unc = clock.get("uncertainty_ms")
    return {"at": rfc3339(parse_ts(observed) - timedelta(milliseconds=off)),
            "uncertainty_s": unc / 1000 if isinstance(unc, int) else None,
            "basis": "offset declarado por el sensor"}


def _rows(rep: Report, files: dict[str, bytes], name: str) -> dict[str, dict[str, Any]]:
    """Filas por event_id; un ID repetido es un fallo (no se colapsa en silencio)."""
    out: dict[str, dict[str, Any]] = {}
    for r in _ndjson(files, name):
        eid = r.get("event_id")
        if not isinstance(eid, str) or eid in out:
            rep.fail("traceability", "event_id ausente o repetido", path=name, event_id=eid if isinstance(eid, str)
                     else None)
        else:
            out[eid] = r
    return out


def _traceability(rep: Report, files: dict[str, bytes], manifest: dict[str, Any], export_key: Ed25519PublicKey,
                  receipt_key: Ed25519PublicKey) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Original → adquisición → recibo → proyección, relaciones, relojes, reglas, auditoría y watermark."""
    tr = "traceability"
    acq = _rows(rep, files, "acquisition.ndjson")
    sigs = _rows(rep, files, "receipts.sig")
    events = _ndjson(files, "events.ndjson")
    edges, gaps = _ndjson(files, "edges.ndjson"), _ndjson(files, "gaps.ndjson")
    schemas, rules = _json(files, "schemas.json"), _json(files, "rules.json")
    custody, audit = _ndjson(files, "custody.ndjson"), _ndjson(files, "audit.ndjson")
    clocks = _rows(rep, files, "clocks.ndjson")
    _json(files, "profiles.json")
    _json(files, "trust.json")
    missing = {m["event_id"]: m for m in manifest["missing"]}
    rep.originals = len(acq)

    for k, v in SUPPORTED.items():
        if schemas.get(k) != v:
            rep.fail(tr, f"versión {k} {schemas.get(k)!r} no admitida por este verificador (espera {v})",
                     path="schemas.json")
    if rules.get("revision") != manifest.get("rules_revision"):
        rep.fail(tr, "revisión de reglas distinta de la del manifiesto", path="rules.json")

    # recibos: firma del colector (raíz externa), sello del custodio y enlaces con original y adquisición
    by_event: dict[str, dict[str, Any]] = {}
    for r in _ndjson(files, "receipts.ndjson"):
        body = json.loads(r["body"])
        eid = body["event_id"]
        if eid in by_event:
            rep.fail(tr, "recibo repetido", path="receipts.ndjson", event_id=eid)
            continue
        by_event[eid] = body
        if not signed(receipt_key, r.get("sig"), r["body"].encode()):
            rep.fail("trust", "recibo sin firma válida del colector de la raíz externa", path="receipts.ndjson",
                     event_id=eid)
        s = sigs.get(eid)
        if s is None or s.get("key_id") != manifest.get("key_id") or \
                not signed(export_key, s.get("sig"), r["body"].encode()):
            rep.fail("trust", "recibo no sellado por el custodio", path="receipts.sig", event_id=eid)
        if body.get("tenant_id") != manifest.get("tenant_id"):
            rep.fail(tr, "recibo de otro tenant", path="receipts.ndjson", event_id=eid)
        a = acq.get(eid)
        if a is None:
            rep.fail(tr, "recibo sin adquisición", path="acquisition.ndjson", event_id=eid)
            continue
        if body.get("context_sha256") != sha256(canonical(a.get("acquisition")).encode()):
            rep.fail(tr, "context_sha256 no enlaza con la adquisición", path="acquisition.ndjson", event_id=eid)
        if body.get("received_at") != a.get("received_at"):
            rep.fail(tr, "hora de recepción distinta de la del recibo", path="acquisition.ndjson", event_id=eid)
        path = f"raw/{eid}.json"
        raw = files.get(path)
        if raw is None:
            if eid in missing and manifest["mode"] == "partial":
                rep.caveat("coverage", f"original ausente declarado: {missing[eid].get('reason')}", event_id=eid,
                           evidence=[eid])
            else:
                rep.fail(tr, "original ausente sin declarar en un paquete " + manifest["mode"], path=path,
                         event_id=eid)
        elif eid in missing:
            rep.fail(tr, "original declarado ausente pero presente", path=path, event_id=eid)
        elif body.get("raw_sha256") != sha256(raw) or a["envelope"].get("raw_sha256") != sha256(raw):
            rep.fail(tr, "el original no coincide con raw_sha256 del recibo", path=path, event_id=eid)
    for eid in acq.keys() - by_event.keys():
        rep.fail(tr, "adquisición sin recibo", path="receipts.ndjson", event_id=eid)
    for eid in sorted(missing.keys() - by_event.keys()):
        if manifest["mode"] == "partial":   # caducado con su recibo: sólo queda la referencia (lápida)
            rep.caveat("coverage", f"referencia caducada sin original ni recibo: {missing[eid].get('reason')}",
                       event_id=eid, evidence=[eid])
        else:
            rep.fail(tr, "ausencia declarada de un original sin recibo en el paquete", path="manifest.json",
                     event_id=eid)
    if manifest["mode"] == "complete" and missing:
        rep.fail("coverage", "paquete completo con ausencias declaradas", path="manifest.json")
    extra_raw = {p[4:-5] for p in files if p.startswith("raw/")} - acq.keys()
    for eid in sorted(extra_raw):
        rep.fail(tr, "original sin adquisición ni recibo", path=f"raw/{eid}.json", event_id=eid)

    # proyección recalculada desde los originales y su adquisición; relojes coherentes con ella
    seen = set()
    for e in events:
        eid = e["event_id"]
        if eid in seen:
            rep.fail(tr, "evento proyectado repetido", path="events.ndjson", event_id=eid)
        seen.add(eid)
        a, body = acq.get(eid), by_event.get(eid)
        if a is None or body is None:
            rep.fail(tr, "evento proyectado sin original adquirido", path="events.ndjson", event_id=eid)
            continue
        env = a["envelope"]
        clock = env.get("clock") or {}
        obs = env.get("observed_at")
        expected = {k: env.get(k) for k in PROJECTED} | {
            "producer": env.get("sensor_id"), "received_at": a["received_at"], "clock": clock,
            "corrected_at": _corrected(obs, clock), "receipt_id": body.get("receipt_id"),
            "projection": SUPPORTED["projection"],
            "apparent_skew_s": round((parse_ts(obs) - parse_ts(a["received_at"])).total_seconds()) if obs else None}
        wrong = sorted(k for k, v in expected.items() if e.get(k) != v)
        raw = files.get(f"raw/{eid}.json")
        if raw is not None:
            data = json.loads(raw)
            if not isinstance(e.get("summary"), dict) or any(data.get(k) != v for k, v in e["summary"].items()):
                wrong.append("summary")
        if wrong:
            rep.fail(tr, "la proyección no se sigue del original: " + ", ".join(wrong), path="events.ndjson",
                     event_id=eid)
        c = clocks.get(eid)
        if c is None or any(c.get(k) != e.get(k) for k in ("producer", "clock", "observed_at", "received_at",
                                                              "corrected_at")):
            rep.fail(tr, "reloj distinto del de la proyección", path="clocks.ndjson", event_id=eid)
    for eid in acq.keys() - seen:
        rep.fail(tr, "original adquirido sin proyectar", path="events.ndjson", event_id=eid)
    for eid in clocks.keys() - seen:
        rep.fail(tr, "reloj de un evento que no está en el paquete", path="clocks.ndjson", event_id=eid)
    for name, rows in (("edges.ndjson", edges), ("gaps.ndjson", gaps)):
        for row in rows:
            ev = row.get("evidence")
            if not isinstance(ev, list) or not ev or not all(isinstance(x, str) and x in seen for x in ev):
                rep.fail(tr, "evidencias que no están en el paquete", path=name)

    # watermark, auditoría y custodia
    wm = manifest["watermark"]
    cut, created = parse_ts(wm["cut"]), parse_ts(manifest["created_at"])
    received = [parse_ts(a["received_at"]) for a in acq.values()]
    if wm.get("originals") != len(acq) or any(t > cut for t in received) or not str(wm.get("commit_xmin")).isdigit() \
            or wm.get("last_received_at") != (rfc3339(max(received)) if received else None):
        rep.fail(tr, "watermark incoherente con los originales del paquete", path="manifest.json")
    if any(parse_ts(r["at"]) > created for r in audit):
        rep.fail(tr, "auditoría posterior a la exportación", path="audit.ndjson")
    if not custody or custody[0].get("export_id") != manifest.get("export_id") or \
            custody[0].get("key_id") != manifest.get("key_id"):
        rep.fail(tr, "custody.ndjson no recoge la solicitud de esta exportación", path="custody.ndjson")
    return events, gaps


def _caveats(rep: Report, manifest: dict[str, Any], events: list[dict[str, Any]], gaps: list[dict[str, Any]]) -> None:
    """Las salvedades se derivan de los datos y deben coincidir, en ambos sentidos, con las declaradas."""
    declared = {(c["axis"], tuple(sorted(c["evidence"]))) for c in manifest.get("caveats") or []}
    derived = {("temporal", (e["event_id"],)): "reloj con desfase declarado; hora corregida con incertidumbre"
               for e in events if e.get("corrected_at")}
    derived |= {("coverage", tuple(sorted(g["evidence"]))): "hueco de visibilidad: lo ocurrido durante el silencio "
                "es indeterminado" for g in gaps}
    for (axis, ev), detail in derived.items():
        if (axis, ev) in declared:
            rep.caveat(axis, detail, evidence=list(ev))
        else:
            rep.fail(axis, "salvedad no declarada en el manifiesto: " + detail, path="manifest.json", evidence=list(ev))
    for axis, ev in declared - derived.keys():
        rep.fail(axis if axis in AXES else "traceability", "salvedad declarada que los datos no sostienen",
                 path="manifest.json", evidence=list(ev))


# -- CLI ----------------------------------------------------------------------------------------
VERDICT = {0: "verificable sin reservas", 2: "íntegro con salvedades", 1: "fallo de integridad, confianza o estructura"}


def _load_pub(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        k = serialization.load_pem_public_key(f.read())
    if not isinstance(k, Ed25519PublicKey):
        raise ValueError(f"{path}: no es una clave pública Ed25519")
    return k


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("package")
    ap.add_argument("--export-key", required=True, help="clave pública PEM del custodio (raíz externa)")
    ap.add_argument("--receipt-key", required=True, help="clave pública PEM de recibos del colector (raíz externa)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        ek, rk = _load_pub(a.export_key), _load_pub(a.receipt_key)
        with open(a.package, "rb") as f:
            archive = f.read(MAX_TOTAL + 1)
        if len(archive) > MAX_TOTAL:
            raise ValueError(f"{a.package}: mayor que el límite de {MAX_TOTAL} bytes")
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    r = verify(archive, ek, rk)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(f"{a.package}: {VERDICT[r['exit']]} · originales {r['originals']}")
        for axis in AXES:
            print(f"  {axis:13} {r['axes'][axis]}")
        for f in r["findings"]:
            where = " ".join(x for x in (f.get("path"), f.get("event_id")) if x)
            ev = f" [{','.join(f['evidence'])}]" if f.get("evidence") else ""
            print(f"  - {f['severity']} {f['axis']}: {f['detail']}{(' · ' + where) if where else ''}{ev}")
    return r["exit"]


if __name__ == "__main__":
    sys.exit(main())
