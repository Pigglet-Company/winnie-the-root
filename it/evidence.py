"""Original autorizado y paquete evidence/1 del piloto IT (H03b; diseño §10 «Privacidad, custodia y
aceptación independiente» y «Formato evidence/1»).

Toda lectura sensible, exportación y entrega deja en la cadena de custodia actor, rol, caso, finalidad,
objeto, hora, decisión y, si existe, el hash del manifiesto. La anotación va en la misma transacción
que la lectura: si no se puede anotar, no se lee.

El paquete es un ZIP sin cifrado propio con los nombres listados exactamente. El custodio firma los
bytes de manifest.json con su clave, distinta de la de recibos del colector, y firma también cada
recibo exportado. Las claves incluidas son informativas: la raíz se obtiene fuera del ZIP.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import uuid
import zipfile
from datetime import datetime, timedelta
from typing import Any

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import case
import contract
from agent import rfc3339
from store import POLICY, Store, canonical, key_id, verify_receipt

FORMAT = "evidence/1"
EXPORTER = "winnie-it-evidence/1"
PROJECTION = "case-events/1"
MAX_EXPORT_TTL = timedelta(hours=24)  # descarga disponible 24 h (diseño §10, política H4)
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")   # nombre de miembro raw/<id>.json sin rutas
MAX_TEXT = 500
ZIP_TIME = (1980, 1, 1, 0, 0, 0)      # fecha fija: el mismo contenido da los mismos bytes
RULES = {
    "it.credential_presented/1": "Una presentación de credencial (auth.result) abre alerta; un sondeo no.",
    "ip-eq/1": "Dos sesiones con la misma IP de origen comparten fuente; pivote técnico, no atribución.",
    "snapshot/1": "Sesión iniciada sin más registros del mismo arranque al corte: sin continuación observada.",
    "timeout/1": "Tres periodos de latido sin recepción: aviso de visibilidad; la primera recepción "
                 "posterior es la reanudación.",
}
README = """evidence/1 · caso {case_id} · tenant {tenant_id}

Verificación offline:
1. Obtén por otro canal la clave pública del custodio (key_id {key_id}) y la de recibos del colector.
   Las copias de keys/ y trust.json son informativas.
2. Comprueba manifest.sig (Ed25519) sobre los bytes exactos de manifest.json.
3. Comprueba que el ZIP contiene exactamente manifest.json, manifest.sig y los miembros listados, con
   sus bytes y SHA-256, sin rutas absolutas, «..», enlaces ni nombres repetidos.
4. Cada recibo de receipts.ndjson verifica con la clave del colector y su firma de receipts.sig con la
   del custodio; raw_sha256 enlaza con raw/<event_id>.json y context_sha256 con acquisition.ndjson.
5. Recalcula events.ndjson desde raw/ y acquisition.ndjson según schemas.json.
Las salvedades del manifiesto (reloj, cobertura) no son fallos: el resultado es «íntegro con salvedades».
La firma acredita los bytes recibidos; no lo ocurrido durante un silencio ni la veracidad de un sensor
comprometido.
"""


# Lo que el custodio exige al receptor de una copia entregada, que escapa al borrado del proveedor.
RECIPIENT_OBLIGATIONS = [
    "conservar el paquete sólo para la finalidad declarada y el plazo que el receptor pacte y documente",
    "no redistribuirlo fuera de esa finalidad; registrar a quién lo entrega (continuar la cadena de custodia)",
    "borrarlo al terminar la finalidad y confirmarlo al custodio si lo pide",
    "protegerlo como dato de máxima sensibilidad: puede contener credenciales de terceros",
]


class EvidenceError(ValueError):
    pass


def _b64(public_key: Ed25519PublicKey) -> str:
    return base64.b64encode(public_key.public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)).decode()


def _pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _text(v: Any, error: str) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > MAX_TEXT:
        raise EvidenceError(error)
    return v


def _log(c: Any, at: datetime, tenant: str, case_id: str, actor: str, role: str, operation: str, purpose: str,
         obj: str, decision: str, manifest: str | None = None, recipient: str | None = None) -> None:
    try:
        c.execute("""INSERT INTO custody_log (at, tenant_id, case_id, actor, role, operation, purpose, object,
                                               decision, manifest_sha256, recipient)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                  (at, tenant, case_id, actor, role, operation, purpose, obj, decision, manifest, recipient))
    except psycopg.Error:
        raise EvidenceError("audit_unavailable") from None


def refuse(st: Store, tenant: str, case_id: str, actor: str, role: str, operation: str, purpose: Any,
           obj: str) -> None:
    """Anota un intento denegado. Si no se puede anotar, el intento sigue denegado."""
    why = purpose[:MAX_TEXT] if isinstance(purpose, str) else ""
    try:
        with st.connect() as c:
            _log(c, st.now(), tenant, case_id[:MAX_TEXT], actor, role, operation, why, obj[:MAX_TEXT], "denied")
    except (EvidenceError, psycopg.Error):
        pass


def custody(st: Store, tenant: str, case_id: str) -> list[dict[str, Any]]:
    """Cadena de custodia del caso, en orden."""
    with st.connect() as c:
        cur = c.execute("""SELECT at, actor, role, operation, purpose, object, decision, manifest_sha256, recipient
                           FROM custody_log WHERE tenant_id=%s AND case_id=%s ORDER BY id""", (tenant, case_id))
        names = [d.name for d in cur.description]
        return [dict(zip(names, r)) | {"at": rfc3339(r[0])} for r in cur]


# -- original autorizado ------------------------------------------------------------------------
def read_original(st: Store, tenant: str, case_id: str, event_id: str, actor: str, role: str,
                  purpose: Any) -> dict[str, Any]:
    """Bytes exactos de un original del caso con su recibo. La lectura queda anotada antes de salir."""
    purpose = _text(purpose, "purpose_required")
    with st.connect() as c, c.transaction():
        meta, rows = case.originals(c, tenant, case_id, event_id)
        if not rows:
            if case.tombstones(c, tenant, meta["sensor_id"], meta["cut"], event_id):
                _log(c, st.now(), tenant, case_id, actor, role, "raw.read", purpose, event_id, "expired")
                gone = True
            else:
                raise case.CaseError("not_found")
        else:
            gone = False
        if not gone:
            r = rows[0]
            _log(c, st.now(), tenant, case_id, actor, role, "raw.read", purpose, event_id, "allowed")
    if gone:
        raise EvidenceError("expired")
    return {"event_id": event_id, "original_b64": base64.b64encode(r["raw"]).decode(),
            "raw_sha256": r["env"]["raw_sha256"], "receipt": r["receipt"]}


# -- evidence/1 ---------------------------------------------------------------------------------
def _ndjson(items: list[Any]) -> bytes:
    return "".join(canonical(i) + "\n" for i in items).encode()


def _json(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def _caveats(view: dict[str, Any]) -> list[dict[str, Any]]:
    out = [{"axis": "temporal", "detail": "reloj del sensor con desfase declarado; hora corregida con incertidumbre",
            "evidence": [e["event_id"]]} for e in view["events"] if e["corrected_at"]]
    out += [{"axis": "coverage", "detail": "hueco de visibilidad: lo ocurrido durante el silencio es indeterminado",
             "evidence": h["evidence"]} for h in view["huecos"]]
    return out


def _audit(c: Any, tenant: str, case_id: str) -> list[dict[str, Any]]:
    """Accesos y decisiones del caso anteriores a la exportación (la solicitud va en custody.ndjson)."""
    out = [{"source": "admin_actions", "at": rfc3339(at), "actor": actor, "operation": op, "outcome": outcome,
            "reason": reason} for at, actor, op, outcome, reason in c.execute(
        """SELECT at, actor, operation, outcome, reason FROM admin_actions
           WHERE tenant_id=%s AND operation LIKE 'case.%%' AND (target = %s OR starts_with(target, %s))
           ORDER BY id""", (tenant, case_id, case_id + "/"))]
    out += [{"source": "custody_log", "at": rfc3339(at), "actor": actor, "role": role, "operation": op,
             "purpose": purpose, "object": obj, "decision": decision} for at, actor, role, op, purpose, obj, decision
            in c.execute("""SELECT at, actor, role, operation, purpose, object, decision FROM custody_log
                            WHERE tenant_id=%s AND case_id=%s ORDER BY id""", (tenant, case_id))]
    return out


def _profiles(c: Any, tenant: str, sensor: str) -> list[dict[str, Any]]:
    return [{"sensor_id": sensor, "revision": rev, "plugins": plugins, "author": author,
             "created_at": rfc3339(at), "document_sha256": hashlib.sha256(doc.encode()).hexdigest()}
            for rev, plugins, author, at, doc in c.execute(
                """SELECT revision, plugins, author, created_at, document FROM profile_revisions
                   WHERE tenant_id=%s AND sensor_id=%s ORDER BY revision""", (tenant, sensor))]


def _report(view: dict[str, Any], caveats: list[dict[str, Any]], ref: dict[str, str]) -> bytes:
    def refs(ids: list[str]) -> str:
        return ",".join(ref.get(i, i) for i in ids)
    lines = [f"# Caso {view['case_id']} · sensor {view['sensor_id']} · corte {view['cut']}", "",
             f"Revisión de reglas: {view['rules_revision']}", "", "## Referencias", ""]
    lines += [f"- {ref[e['event_id']]} `{e['event_id']}` {e['kind']} recibido {e['received_at']}" for e in view["events"]]
    lines += ["", "## Sesiones", ""]
    for s in view["sessions"]:
        lines.append(f"- {s['session_id']}: {s['src']} → {s['dst']} [{refs(s['events'])}] {s['state']}"
                     + "".join(f"; alerta {a['rule']} [{refs(a['evidence'])}]" for a in s["alerts"]))
    lines += ["", "## Huecos de visibilidad", ""]
    lines += [f"- {h['sensor_id']}: en duda desde {h['last_received_at']}, aviso {h['overdue_at']}, reanudación "
              f"{h['resumed_at'] or 'pendiente al corte'} [{refs(h['evidence'])}]" for h in view["huecos"]] or ["- ninguno"]
    lines += ["", "## Decisiones", ""]
    lines += [f"- {d['at']} {d['actor']}: {d['decision']}. {d['justification']} [{refs(d['evidence'])}]"
              for d in view["decisions"]] or ["- ninguna registrada"]
    lines += ["", "## Incertidumbre y salvedades", ""]
    lines += [f"- {c['axis']}: {c['detail']} [{refs(c['evidence'])}]" for c in caveats] or ["- ninguna"]
    if view["huecos"]:
        lines.append("- identidad y actividad durante el silencio indeterminadas")
    lines += ["", "## Originales caducados", ""]
    lines += [f"- `{x['event_id']}` recibido {x['received_at']}: {x['reason']}; raw_sha256 {x['raw_sha256']}"
              for x in view["expired"]] or ["- ninguno"]
    lines += ["", "## Artefactos", "", f"- {view['artifacts']['state']}", "",
              "Clases no instrumentadas en el piloto IT: artefactos, input de terminal y ficheros.", ""]
    return "\n".join(lines).encode()


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, members[name])
    return buf.getvalue()


def export(st: Store, tenant: str, case_id: str, custodian: Ed25519PrivateKey, receipt_key: Ed25519PublicKey,
           actor: str, role: str, purpose: Any, recipient: Any, expires_at: datetime) -> dict[str, Any]:
    """Genera el paquete evidence/1 del caso al corte y lo registra con su manifiesto firmado.
    `receipt_key` es la clave pública de recibos del colector: un recibo que no verifica con ella
    no se sella."""
    purpose, recipient = _text(purpose, "purpose_required"), _text(recipient, "recipient_required")
    now = st.now()
    if not isinstance(expires_at, datetime) or expires_at.tzinfo is None or \
            not now < expires_at <= now + MAX_EXPORT_TTL:
        raise EvidenceError("invalid_expiry")
    export_id, kid = str(uuid.uuid4()), key_id(custodian.public_key())
    with st.connect() as c, c.transaction():
        # Una sola instantánea: vistas, originales y watermark describen el mismo estado confirmado.
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        commit_xmin = c.execute("SELECT pg_snapshot_xmin(pg_current_snapshot())::text").fetchone()[0]
        view = case.reconstruct(st, tenant, case_id, conn=c)
        meta, rows = case.originals(c, tenant, case_id)
        if not all(SAFE_ID.fullmatch(r["env"]["event_id"]) for r in rows):
            raise EvidenceError("unsafe_member")
        if not all(verify_receipt(receipt_key, r["receipt"]) for r in rows):
            raise EvidenceError("receipt_key_mismatch")
        audit = _audit(c, tenant, case_id)
        profiles = _profiles(c, tenant, meta["sensor_id"])
        request = {"operation": "export.create", "export_id": export_id, "actor": actor, "role": role,
                   "purpose": purpose, "recipient": recipient, "requested_at": rfc3339(now),
                   "expires_at": rfc3339(expires_at), "key_id": kid}
        ref = {r["env"]["event_id"]: f"#{i}" for i, r in enumerate(rows, 1)}
        caveats = _caveats(view)
        members = {f"raw/{r['env']['event_id']}.json": r["raw"] for r in rows}
        members |= {
            "keys/export.pub": _pem(custodian.public_key()),
            "keys/receipt.pub": _pem(receipt_key),
            "trust.json": _json({"note": "copias informativas; la raíz y la revocación se obtienen fuera del ZIP",
                                 "keys": {"export": {"key_id": kid, "public_key": _b64(custodian.public_key()),
                                                     "role": "custodian"},
                                          "receipt": {"key_id": key_id(receipt_key),
                                                      "public_key": _b64(receipt_key),
                                                      "role": "collector", "collector": st.collector_id}},
                                 "periods": "vigencia y revocación según la política del custodio, fuera del ZIP",
                                 "rotations": [],
                                 "anchor": {"reference": "huellas key_id publicadas por el custodio por un canal "
                                                         "independiente", "key_ids": [kid, key_id(receipt_key)]}}),
            "acquisition.ndjson": _ndjson([{"event_id": r["env"]["event_id"], "envelope": r["env"],
                                            "acquisition": r["acquisition"], "received_at": rfc3339(r["received"])}
                                           for r in rows]),
            "receipts.ndjson": _ndjson([r["receipt"] for r in rows]),
            "receipts.sig": _ndjson([{"event_id": r["env"]["event_id"], "key_id": kid,
                                      "sig": base64.b64encode(custodian.sign(r["receipt"]["body"].encode())).decode()}
                                     for r in rows]),
            "events.ndjson": _ndjson([e | {"projection": PROJECTION} for e in view["events"]]),
            "edges.ndjson": _ndjson(view["edges"]),
            "clocks.ndjson": _ndjson([{"event_id": e["event_id"], "producer": e["producer"], "clock": e["clock"],
                                       "observed_at": e["observed_at"], "received_at": e["received_at"],
                                       "corrected_at": e["corrected_at"]} for e in view["events"]]),
            "gaps.ndjson": _ndjson([h | {"basis": "timeout/1"} for h in view["huecos"]]),
            "profiles.json": _json({"profiles": profiles, "policy": POLICY}),
            "rules.json": _json({"revision": view["rules_revision"], "rules": RULES}),
            "schemas.json": _json({"envelope": contract.SCHEMA_VERSION, "projection": PROJECTION,
                                   "receipt": "canonical-json/ed25519", "format": FORMAT}),
            "audit.ndjson": _ndjson(audit),
            "custody.ndjson": _ndjson([request]),
            "report.md": _report(view, caveats, ref),
            "README.txt": README.format(case_id=case_id, tenant_id=tenant, key_id=kid).encode(),
        }
        manifest = {
            "format": FORMAT, "exporter": EXPORTER, "export_id": export_id, "tenant_id": tenant, "case_id": case_id,
            "issuer": actor, "key_id": kid, "purpose": purpose, "recipient": recipient, "scope": "case",
            "mode": "partial" if view["expired"] else "complete", "missing": view["expired"],
            "recipient_obligations": RECIPIENT_OBLIGATIONS,
            "omitted": [{"class": "artifacts", "reason": view["artifacts"]["state"]}],
            "rules_revision": view["rules_revision"], "caveats": caveats,
            "watermark": {"cut": view["cut"], "originals": len(rows), "commit_xmin": commit_xmin,
                          "last_received_at": rfc3339(max(r["received"] for r in rows)) if rows else None},
            "created_at": rfc3339(now), "expires_at": rfc3339(expires_at),
            "members": [{"path": p, "bytes": len(members[p]), "sha256": hashlib.sha256(members[p]).hexdigest()}
                        for p in sorted(members)],
        }
        members["manifest.json"] = _json(manifest)
        sig = custodian.sign(members["manifest.json"])
        try:   # una firma que no verifica no se sella ni se descarga
            custodian.public_key().verify(sig, members["manifest.json"])
        except InvalidSignature:
            raise EvidenceError("signing_failed") from None
        members["manifest.sig"] = base64.b64encode(sig) + b"\n"
        digest = hashlib.sha256(members["manifest.json"]).hexdigest()
        archive = _zip(members)
        c.execute("""INSERT INTO exports (tenant_id, export_id, case_id, created_by, created_at, purpose, recipient,
                                          expires_at, key_id, manifest_sha256, archive)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                  (tenant, export_id, case_id, actor, now, purpose, recipient, expires_at, kid, digest, archive))
        _log(c, now, tenant, case_id, actor, role, "export.create", purpose, export_id, "allowed", digest, recipient)
    return {"export_id": export_id, "case_id": case_id, "manifest_sha256": digest, "key_id": kid,
            "expires_at": rfc3339(expires_at), "bytes": len(archive), "mode": manifest["mode"], "archive": archive}


def deliver(st: Store, tenant: str, export_id: str, actor: str, role: str, purpose: Any,
            case_id: str | None = None) -> dict[str, Any]:
    """Entrega un paquete ya sellado. La entrega se anota con el hash del manifiesto; un paquete
    caducado no sale."""
    purpose = _text(purpose, "purpose_required")
    try:
        uuid.UUID(export_id)
    except (ValueError, TypeError):
        raise case.CaseError("not_found") from None
    with st.connect() as c, c.transaction():
        row = c.execute("""SELECT case_id, expires_at, manifest_sha256, recipient, archive FROM exports
                           WHERE tenant_id=%s AND export_id=%s""", (tenant, export_id)).fetchone()
        if row is None or (case_id is not None and row[0] != case_id):
            raise case.CaseError("not_found")
        cid, expires, digest, recipient, archive = row
        now = st.now()
        expired = now >= expires
        _log(c, now, tenant, cid, actor, role, "export.deliver", purpose, export_id,
             "expired" if expired else "allowed", digest, recipient)
    if expired:
        raise EvidenceError("expired")
    return {"export_id": export_id, "manifest_sha256": digest, "archive": bytes(archive)}
