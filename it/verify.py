#!/usr/bin/env python3
"""Verificador offline de paquetes evidence/1 (H03c; diseño §10 «Prueba de un tercero»).

    python3 -I verify.py PAQUETE.zip --export-key custodio.pem --receipt-key colector.pem [--json]

Las claves públicas del custodio y de recibos del colector son la raíz de confianza y llegan por otro
canal: las copias de keys/ y trust.json no se usan. Sólo depende de la biblioteca estándar y de
`cryptography`, para que un tercero lo ejecute sin el sistema que generó el paquete.

Resultado por eje: estructura, confianza (firma), integridad de bytes, trazabilidad
(original → adquisición → recibo → proyección), cobertura del alcance y calidad temporal.
Salida: 0 verificable sin reservas, 2 verificable con salvedades, 1 fallo de integridad, confianza o
estructura. La firma acredita los bytes recibidos por el colector; no acredita identidad humana,
completitud de lo ocurrido durante un silencio, corrección del reloj ni admisibilidad judicial.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import io
import json
import stat
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FORMAT = "evidence/1"
FIXED = {"manifest.json", "manifest.sig"}
REQUIRED = {"keys/export.pub", "keys/receipt.pub", "trust.json", "acquisition.ndjson", "receipts.ndjson",
            "receipts.sig", "events.ndjson", "edges.ndjson", "clocks.ndjson", "gaps.ndjson", "profiles.json",
            "rules.json", "schemas.json", "audit.ndjson", "custody.ndjson", "report.md", "README.txt"}
MAX_MEMBERS = 10_000
MAX_TOTAL = 64 * 1024 * 1024       # expansión total admitida
MAX_RATIO = 200                    # compresión por miembro por encima de la cual se rechaza
AXES = ("structure", "trust", "integrity", "traceability", "coverage", "temporal")
PROJECTED = ("boot_id", "sequence", "kind", "session_id", "parent_event_id", "observed_at")


class Structure(Exception):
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
        raise Structure(f"no es un ZIP legible: {e}") from None
    if len(infos) > MAX_MEMBERS:
        raise Structure("demasiadas entradas")
    names = [i.filename for i in infos]
    if len(set(names)) != len(names):
        raise Structure("entradas duplicadas: " + ", ".join(sorted({n for n in names if names.count(n) > 1})))
    total = 0
    for i in infos:
        if not _safe_name(i.filename) or i.is_dir():
            raise Structure(f"ruta no admitida: {i.filename!r}")
        if stat.S_ISLNK(i.external_attr >> 16):
            raise Structure(f"enlace simbólico: {i.filename}")
        if i.flag_bits & 0x1:
            raise Structure(f"miembro cifrado: {i.filename}")
        total += i.file_size
        if total > MAX_TOTAL or i.file_size > MAX_RATIO * max(i.compress_size, 1) + 4096:
            raise Structure(f"expansión excesiva en {i.filename}")
    out = {}
    for i in infos:
        try:
            with z.open(i) as f:
                data = f.read(i.file_size + 1)   # el tamaño declarado puede mentir: no se lee más
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as e:
            raise Structure(f"{i.filename}: {e}") from None
        if len(data) != i.file_size:
            raise Structure(f"tamaño declarado falso en {i.filename}")
        out[i.filename] = data
    return out


def _ndjson(files: dict[str, bytes], name: str) -> list[dict[str, Any]]:
    try:
        rows = [json.loads(line) for line in files[name].decode().splitlines() if line]
    except (KeyError, ValueError, UnicodeDecodeError):
        raise Structure(f"{name}: no es NDJSON") from None
    if not all(isinstance(r, dict) for r in rows):
        raise Structure(f"{name}: cada línea debe ser un objeto")
    return rows


def _json(files: dict[str, bytes], name: str) -> Any:
    try:
        return json.loads(files[name].decode())
    except (KeyError, ValueError, UnicodeDecodeError):
        raise Structure(f"{name}: no es JSON") from None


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
        if axes["structure"] == "fail":
            axes = {a: ("fail" if a == "structure" else "not_checked") for a in AXES}
        code = 1 if "fail" in axes.values() else 2 if "caveats" in axes.values() else 0
        return {"exit": code, "axes": axes, "originals": self.originals, "findings": self.findings}


def verify(archive: bytes, export_key: Ed25519PublicKey, receipt_key: Ed25519PublicKey) -> dict[str, Any]:
    """Verifica un paquete evidence/1 frente a la raíz externa. Devuelve exit, ejes y hallazgos."""
    rep = Report()
    try:
        files = read_members(archive)
        if not FIXED <= files.keys():
            raise Structure("faltan manifest.json o manifest.sig")
        manifest = _json(files, "manifest.json")
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise Structure("formato distinto de evidence/1")
        listed = manifest.get("members")
        if not isinstance(listed, list) or not all(isinstance(m, dict) and isinstance(m.get("path"), str)
                                                    for m in listed):
            raise Structure("lista de miembros inválida")
        paths = [m["path"] for m in listed]
        if paths != sorted(set(paths)) or FIXED & set(paths):
            raise Structure("lista de miembros desordenada, repetida o con el manifiesto")
        unexpected = sorted(files.keys() - set(paths) - FIXED)
        if unexpected:
            raise Structure("miembros inesperados: " + ", ".join(unexpected))
        if not REQUIRED <= set(paths):
            raise Structure("faltan miembros obligatorios: " + ", ".join(sorted(REQUIRED - set(paths))))
        if manifest.get("mode") not in ("complete", "partial") or not isinstance(manifest.get("missing"), list):
            raise Structure("modo o lista de ausencias inválidos")
    except Structure as e:
        rep.fail("structure", str(e))
        return rep.result(checked=False)

    _trust(rep, files, manifest, export_key)
    _integrity(rep, files, listed)
    try:
        _traceability(rep, files, manifest, export_key, receipt_key)
    except Structure as e:
        rep.fail("structure", str(e))
        return rep.result(checked=False)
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
    if not observed or not isinstance(off, int) or isinstance(off, bool) or not off:
        return None
    unc = clock.get("uncertainty_ms")
    return {"at": rfc3339(parse_ts(observed) - timedelta(milliseconds=off)),
            "uncertainty_s": unc / 1000 if isinstance(unc, int) else None,
            "basis": "offset declarado por el sensor"}


def _traceability(rep: Report, files: dict[str, bytes], manifest: dict[str, Any], export_key: Ed25519PublicKey,
                  receipt_key: Ed25519PublicKey) -> None:
    T = "traceability"
    acq = {a.get("event_id"): a for a in _ndjson(files, "acquisition.ndjson")}
    receipts = _ndjson(files, "receipts.ndjson")
    sigs = {s.get("event_id"): s for s in _ndjson(files, "receipts.sig")}
    events = _ndjson(files, "events.ndjson")
    edges, gaps = _ndjson(files, "edges.ndjson"), _ndjson(files, "gaps.ndjson")
    schemas = _json(files, "schemas.json")
    custody = _ndjson(files, "custody.ndjson")
    for name in ("profiles.json", "rules.json", "trust.json"):
        _json(files, name)
    _ndjson(files, "audit.ndjson")
    _ndjson(files, "clocks.ndjson")
    missing = {m.get("event_id"): m for m in manifest["missing"] if isinstance(m, dict)}
    rep.originals = len(acq)

    # recibos: firma del colector, contrafirma del custodio y enlaces con original y adquisición
    by_event: dict[str, dict[str, Any]] = {}
    for r in receipts:
        try:
            body = json.loads(r["body"])
            eid = body["event_id"]
        except (KeyError, TypeError, ValueError):
            rep.fail(T, "recibo ilegible", path="receipts.ndjson")
            continue
        by_event[eid] = body
        if not signed(receipt_key, r.get("sig"), r["body"].encode()):
            rep.fail(T, "recibo sin firma válida del colector de la raíz externa", path="receipts.ndjson",
                     event_id=eid)
        s = sigs.get(eid)
        if s is None or s.get("key_id") != manifest.get("key_id") or \
                not signed(export_key, s.get("sig"), r["body"].encode()):
            rep.fail(T, "recibo no sellado por el custodio", path="receipts.sig", event_id=eid)
        if body.get("tenant_id") != manifest.get("tenant_id"):
            rep.fail(T, "recibo de otro tenant", path="receipts.ndjson", event_id=eid)
        a = acq.get(eid)
        if a is None:
            rep.fail(T, "recibo sin adquisición", path="acquisition.ndjson", event_id=eid)
            continue
        if body.get("context_sha256") != sha256(canonical(a.get("acquisition")).encode()):
            rep.fail(T, "context_sha256 no enlaza con la adquisición", path="acquisition.ndjson", event_id=eid)
        if body.get("received_at") != a.get("received_at"):
            rep.fail(T, "hora de recepción distinta de la del recibo", path="acquisition.ndjson", event_id=eid)
        path = f"raw/{eid}.json"
        raw = files.get(path)
        if raw is None:
            if eid in missing and manifest["mode"] == "partial":
                rep.caveat("coverage", f"original ausente declarado: {missing[eid].get('reason')}", event_id=eid,
                           evidence=[eid])
            else:
                rep.fail(T, "original ausente sin declarar en un paquete " + manifest["mode"], path=path,
                         event_id=eid)
        elif body.get("raw_sha256") != sha256(raw) or (a.get("envelope") or {}).get("raw_sha256") != sha256(raw):
            rep.fail(T, "el original no coincide con raw_sha256 del recibo", path=path, event_id=eid)
    for eid in acq.keys() - by_event.keys():
        rep.fail(T, "adquisición sin recibo", path="receipts.ndjson", event_id=eid)
    if manifest["mode"] == "complete" and missing:
        rep.fail("coverage", "paquete completo con ausencias declaradas", path="manifest.json")

    # proyección recalculada desde los originales y su adquisición
    projection = schemas.get("projection") if isinstance(schemas, dict) else None
    seen = set()
    for e in events:
        eid = e.get("event_id")
        seen.add(eid)
        a, body = acq.get(eid), by_event.get(eid)
        if a is None or body is None:
            rep.fail(T, "evento proyectado sin original adquirido", path="events.ndjson", event_id=eid)
            continue
        env = a.get("envelope") or {}
        clock = env.get("clock") or {}
        obs = env.get("observed_at")
        expected = {k: env.get(k) for k in PROJECTED} | {
            "producer": env.get("sensor_id"), "received_at": a.get("received_at"), "clock": clock,
            "corrected_at": _corrected(obs, clock), "receipt_id": body.get("receipt_id"),
            "projection": projection,
            "apparent_skew_s": round((parse_ts(obs) - parse_ts(a["received_at"])).total_seconds()) if obs else None}
        wrong = sorted(k for k, v in expected.items() if e.get(k) != v)
        raw = files.get(f"raw/{eid}.json")
        if raw is not None and isinstance(e.get("summary"), dict):
            try:
                data = json.loads(raw)
            except ValueError:
                data = {}
            if not isinstance(data, dict) or any(data.get(k) != v for k, v in e["summary"].items()):
                wrong.append("summary")
        if wrong:
            rep.fail(T, "la proyección no se sigue del original: " + ", ".join(wrong), path="events.ndjson",
                     event_id=eid)
    for eid in acq.keys() - seen:
        rep.fail(T, "original adquirido sin proyectar", path="events.ndjson", event_id=eid)
    for name, rows in (("edges.ndjson", edges), ("gaps.ndjson", gaps)):
        for row in rows:
            ev = row.get("evidence")
            if not isinstance(ev, list) or not ev or not set(ev) <= seen:
                rep.fail(T, "evidencias que no están en el paquete", path=name)

    # watermark
    wm = manifest.get("watermark") or {}
    received = [a.get("received_at") for a in acq.values() if isinstance(a.get("received_at"), str)]
    try:
        late = [t for t in received if parse_ts(t) > parse_ts(wm["cut"])]
        last_ok = wm.get("last_received_at") == (max(received, key=parse_ts) if received else None)
    except (KeyError, TypeError, ValueError):
        late, last_ok = [], False
    if wm.get("originals") != len(acq) or not last_ok or late or not wm.get("commit_xmin"):
        rep.fail(T, "watermark incoherente con los originales del paquete", path="manifest.json")
    if not custody or custody[0].get("export_id") != manifest.get("export_id") or \
            custody[0].get("key_id") != manifest.get("key_id"):
        rep.fail(T, "custody.ndjson no recoge la solicitud de esta exportación", path="custody.ndjson")

    # salvedades: se derivan de los datos y deben estar declaradas en el manifiesto
    declared = {(c.get("axis"), tuple(sorted(c.get("evidence") or []))) for c in manifest.get("caveats") or []
                if isinstance(c, dict)}
    derived = [("temporal", [e["event_id"]], "reloj con desfase declarado; hora corregida con incertidumbre")
               for e in events if e.get("corrected_at")]
    derived += [("coverage", g.get("evidence") or [], "hueco de visibilidad: lo ocurrido durante el silencio "
                 "es indeterminado") for g in gaps]
    for axis, ev, detail in derived:
        if (axis, tuple(sorted(ev))) in declared:
            rep.caveat(axis, detail, evidence=ev)
        else:
            rep.fail(axis, "salvedad no declarada en el manifiesto: " + detail, path="manifest.json", evidence=ev)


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
