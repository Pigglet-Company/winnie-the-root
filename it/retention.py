"""Caducidad y copias bajo control (H03d; diseño §10, tabla de conservación y «Un job aplica expiración…»).

- INVENTORY: cada tabla con su clase, responsable, plazo y acción. Una tabla nueva sin clase rompe la prueba.
- expire(): el job. Borra lo vencido y deja una lápida mínima, encadenada y firmada, en el registro de
  borrados (deletion_journal). Ese registro no viaja en los backups.
- backup()/restore(): copia cifrada por tenant con la clave X25519 del cliente. La restauración carga la
  copia, reaplica borrados y revocaciones del registro verificado y vuelve a pasar el job, todo en una
  transacción: nada se consulta antes de que los borrados estén aplicados.
- copies(): confirma la caducidad en cada copia bajo control (almacén, backups, descarga de paquetes) y
  nombra las copias entregadas, que ya no controla el proveedor, con las obligaciones del receptor.

- restore_drill(): restauración de ensayo (H04d) con acta: copia, esquema, registro reaplicado y recibos
  que verifican con las claves públicas del colector, conservadas aparte de la consola.

    python3 it/retention.py expire --dsn …  --receipt-key colector.pem
    python3 it/retention.py copies --dsn …  --tenant T1
    python3 it/retention.py backup --dsn …  --tenant T1 --client-pub cliente.pub --dir /copias
    python3 it/retention.py journal --dsn … --tenant T1 --out registro.json      # se guarda junto a la copia
    python3 it/retention.py restore --dsn … --tenant T1 --backup T1-….wnb --client-key cliente.pem \
        --journal registro.json --key colector.pub [--key gestion.pub] --operator nombre --record acta.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import sys
import time
import uuid
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from psycopg import sql

from agent import rfc3339
from evidence import RECIPIENT_OBLIGATIONS
import store
from store import Store, insert_journal, journal_digest, key_id, verify_receipt

DAY = timedelta(days=1)
BACKUP_TTL = 7 * DAY
MAGIC = b"WNB1"
EXPIRED = "caducado (original, TTL 7 d)"


class RetentionError(ValueError):
    """Registro de borrados o backup inválido, o restauración imposible. El mensaje es un código corto."""


@dataclass(frozen=True)
class Kind:
    """Una clase de dato: dónde vive, quién responde, cuánto dura y qué hace el job al vencer."""
    name: str
    table: str
    owner: str
    term: str
    ttl: timedelta | None = None   # None: no caduca por tiempo (ver `term`)
    at: str = ""                   # columna que inicia el plazo
    key: tuple[str, ...] = ()
    tomb: str = ""                 # SQL de la lápida mínima (jsonb)
    extra: str = ""                # condición adicional
    action: str = "delete"         # delete · wipe · file · revoke · keep


INVENTORY: tuple[Kind, ...] = (
    Kind("original", "originals", "custodio del tenant",
         "7 d con su proyección, IDs y recibo; deja lápida (ID, recepción, hashes)", 7 * DAY, "received_at",
         ("event_id",),
         """jsonb_build_object('event_id', event_id, 'sensor_id', sensor_id, 'kind', kind,
                               'origin', acquisition->>'origin', 'about', acquisition->>'about',
                               'received_at', to_char(received_at AT TIME ZONE 'UTC',
                                                      'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                               'raw_sha256', raw_sha256, 'receipt_id', receipt_id::text)"""),
    Kind("aviso de visibilidad", "visibility_notices", "operación del cliente",
         "cerrado, con el original del aviso", None, "", ("sensor_id", "last_event_id"),
         extra="""resumed_event_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM originals o
                  WHERE o.tenant_id = t.tenant_id AND o.event_id = t.notice_event_id)"""),
    Kind("anotación", "case_notes", "SOC del tenant", "7 d o plazo del caso justificado", 7 * DAY, "at", ("id",)),
    Kind("incidencia", "incidents", "operación del cliente", "30 d (fallos)", 30 * DAY, "opened_at", ("id",)),
    Kind("observación de red", "network_observations", "operación del cliente", "30 d (contadores de egreso)",
         30 * DAY, "received_at", ("id",)),
    Kind("revisión de perfil", "profile_revisions", "operación del cliente",
         "30 d (cambios de perfil); la última de cada sensor se conserva", 30 * DAY, "created_at",
         ("sensor_id", "revision"),
         extra="""revision < (SELECT max(revision) FROM profile_revisions p
                              WHERE p.tenant_id = t.tenant_id AND p.sensor_id = t.sensor_id)"""),
    Kind("token de alta", "enroll_tokens", "operación del cliente", "al vencer", timedelta(0), "expires_at",
         ("token_sha256",)),
    Kind("custodia", "custody_log", "auditor/custodio", "90 d bajo aprobación", 90 * DAY, "at", ("id",)),
    Kind("administración", "admin_actions", "auditor/custodio", "90 d bajo aprobación", 90 * DAY, "at", ("id",)),
    Kind("paquete", "exports", "custodio del tenant", "descarga disponible hasta su caducidad (≤ 24 h)",
         timedelta(0), "expires_at", ("export_id",), extra="length(archive) > 0", action="wipe"),
    Kind("exportación", "exports", "auditor/custodio", "90 d (referencias de la entrega)", 90 * DAY, "created_at",
         ("export_id",), extra="length(archive) = 0"),
    Kind("caso", "cases", "SOC del tenant", "90 d sin anotaciones ni exportaciones vivas", 90 * DAY, "opened_at",
         ("case_id",),
         extra="""NOT EXISTS (SELECT 1 FROM case_notes n WHERE n.tenant_id = t.tenant_id AND n.case_id = t.case_id)
                  AND NOT EXISTS (SELECT 1 FROM exports x WHERE x.tenant_id = t.tenant_id
                                                           AND x.case_id = t.case_id)"""),
    Kind("backup", "backups", "operación del cliente", "7 d rotativo, cifrado por tenant con clave del cliente",
         BACKUP_TTL, "created_at", ("backup_id",), extra="deleted_at IS NULL", action="file"),
    Kind("revocación", "sensor_certs", "operación del cliente",
         "mientras exista el sensor; cada revocación queda en el registro de borrados", action="revoke"),
    Kind("estado de perfil", "profile_status", "operación del cliente", "estado vigente del sensor; se sustituye",
         action="keep"),
    Kind("rechazo", "rejections", "operación del cliente", "contadores vigentes del sensor; se sustituyen",
         action="keep"),
    Kind("versión de esquema", "schema_meta", "operación del cliente",
         "metadato de la base sin datos de tenant; se sustituye en cada migración", action="keep"),
    Kind("registro de borrados", "deletion_journal", "custodio del tenant",
         "mientras exista una copia restaurable; sólo lápidas sin contenido", action="keep"),
)
KINDS = {k.name: k for k in INVENTORY}
# Lo que viaja en un backup, en orden de claves foráneas. El registro y los backups quedan fuera.
TABLES = ("cases", "originals", "incidents", "enroll_tokens", "sensor_certs", "admin_actions", "profile_revisions",
          "profile_status", "network_observations", "visibility_notices", "case_notes", "custody_log", "exports",
          "rejections")
SERIAL = ("incidents", "admin_actions", "network_observations", "case_notes", "custody_log")


# -- el job ---------------------------------------------------------------------------------------
def _due(k: Kind, now: datetime, tenant: str | None) -> tuple[sql.Composable, dict[str, Any]]:
    """Condición SQL (alias `t`) de lo vencido de la clase `k` en `now`."""
    cond = [sql.SQL("true")]
    if k.ttl is not None:
        cond.append(sql.SQL("{} <= %(limit)s").format(sql.Identifier(k.at)))
    if k.extra:
        cond.append(sql.SQL(k.extra))
    if tenant is not None:
        cond.append(sql.SQL("tenant_id = %(tenant)s"))
    return sql.SQL(" AND ").join(cond), {"limit": now - (k.ttl or timedelta(0)), "tenant": tenant}


def _expire(c: psycopg.Connection, st: Store, tenant: str | None = None) -> dict[str, int]:
    """Caduca lo vencido dentro de la transacción de `c` y anota cada lápida. Los ficheros de backup se
    borran después del commit (`_sweep`): si la transacción se deshace, el backup sigue registrado y entero."""
    now, out = st.now(), {}
    for k in INVENTORY:
        if k.action in ("keep", "revoke"):
            continue
        where, params = _due(k, now, tenant)
        tomb = sql.SQL(k.tomb or "'{}'::jsonb")
        cols = sql.SQL(", ").join(sql.Identifier(x) for x in k.key)
        extra = sql.SQL(", path") if k.action == "file" else sql.SQL("")
        rows = c.execute(sql.SQL("SELECT tenant_id, {cols}, {tomb}{extra} FROM {t} t WHERE {w} FOR UPDATE")
                         .format(cols=cols, tomb=tomb, extra=extra, t=sql.Identifier(k.table), w=where),
                         params).fetchall()
        for row in rows:
            key = {x: (str(v) if isinstance(v, uuid.UUID) else v) for x, v in zip(k.key, row[1:1 + len(k.key)])}
            _apply(c, k, row[0], key, now)
            st.journal_append(c, row[0], k.name, k.table, key, EXPIRED if k.name == "original" else
                              f"caducado ({k.name}, {k.term})", row[1 + len(k.key)])
        out[k.name] = len(rows)
    return out


def _apply(c: psycopg.Connection, k: Kind, tenant: str, key: dict[str, Any], at: datetime) -> int:
    """Aplica a un objeto la acción de su clase; también al reaplicar el registro en una restauración."""
    match = sql.SQL(" AND ").join([sql.SQL("tenant_id = %s")] +
                                  [sql.SQL("{} = %s").format(sql.Identifier(x)) for x in k.key])
    t, args = sql.Identifier(k.table), [tenant, *(key[x] for x in k.key)]
    if k.action == "wipe":
        q = sql.SQL("UPDATE {} SET archive = ''::bytea WHERE {} AND length(archive) > 0").format(t, match)
    elif k.action == "file":
        q, args = sql.SQL("UPDATE {} SET deleted_at = %s WHERE {} AND deleted_at IS NULL").format(t, match), \
            [at, *args]
    elif k.action == "revoke":
        q = sql.SQL("UPDATE sensor_certs SET revoked_at = %s WHERE tenant_id = %s AND sensor_id = %s "
                    "AND serial = ANY(%s) AND revoked_at IS NULL")
        args = [at, tenant, key["sensor_id"], list(key["serials"])]
    else:
        q = sql.SQL("DELETE FROM {} WHERE {}").format(t, match)
    return c.execute(q, args).rowcount


def expire(st: Store, tenant: str | None = None) -> dict[str, int]:
    """Aplica los plazos del inventario. Devuelve cuántos objetos caducó por clase. Idempotente."""
    with st.connect() as c, c.transaction():
        out = _expire(c, st, tenant)
    _sweep(st, tenant)
    return out


def _sweep(st: Store, tenant: str | None) -> None:
    """Borra el fichero de cada backup ya caducado. Se repite en cada pasada: un borrado fallido se reintenta
    y `copies` lo muestra mientras tanto."""
    with st.connect() as c:
        paths = [r[0] for r in c.execute("SELECT path FROM backups WHERE deleted_at IS NOT NULL "
                                         "AND (%(t)s::text IS NULL OR tenant_id = %(t)s)", {"t": tenant})]
    for p in paths:
        Path(p).unlink(missing_ok=True)


# -- registro de borrados ---------------------------------------------------------------------------
def journal(st: Store, tenant: str) -> list[dict[str, Any]]:
    """El registro de borrados del tenant, en orden."""
    with st.connect() as c:
        cur = c.execute("""SELECT tenant_id, n, at, class, "table", key, object, reason, tombstone, prev_sha256,
                                  entry_sha256, key_id, sig FROM deletion_journal WHERE tenant_id=%s ORDER BY n""",
                        (tenant,))
        names = [d.name for d in cur.description]
        return [dict(zip(names, r)) for r in cur]


def check_journal(entries: list[dict[str, Any]], keys: list[Ed25519PublicKey]) -> None:
    """La cadena empieza en 1, no tiene saltos, cada huella cubre su contenido y la anterior, y cada
    firma verifica con una de las claves dadas (colector y gestión)."""
    known = {key_id(k): k for k in keys}
    prev, tenant = "0" * 64, entries[0]["tenant_id"] if entries else None
    for i, e in enumerate(entries, 1):
        if e.get("n") != i or e.get("prev_sha256") != prev or e.get("tenant_id") != tenant:
            raise RetentionError("journal_broken")
        if journal_digest(e) != e.get("entry_sha256"):
            raise RetentionError("journal_tampered")
        k = known.get(e.get("key_id"))
        try:
            if k is None:
                raise InvalidSignature
            k.verify(base64.b64decode(e["sig"]), e["entry_sha256"].encode())
        except (InvalidSignature, ValueError, TypeError):
            raise RetentionError("journal_unsigned") from None
        prev = e["entry_sha256"]


# -- backup cifrado por tenant ------------------------------------------------------------------------
def _aead(shared: bytes, header: bytes) -> AESGCM:
    return AESGCM(HKDF(hashes.SHA256(), 32, None, b"winnie-backup/1 " + header).derive(shared))


def backup(st: Store, tenant: str, client: X25519PublicKey, directory: Path) -> dict[str, Any]:
    """Copia del tenant cifrada con la clave pública del cliente. Sin el registro de borrados."""
    now, backup_id = st.now(), str(uuid.uuid4())
    with st.connect() as c, c.transaction():
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        tables = {t: c.execute(sql.SQL("SELECT coalesce(json_agg(x), '[]') FROM {} x WHERE tenant_id = %s")
                               .format(sql.Identifier(t)), (tenant,)).fetchone()[0] for t in TABLES}
        head = c.execute("SELECT coalesce(max(n), 0) FROM deletion_journal WHERE tenant_id=%s",
                         (tenant,)).fetchone()[0]
        schema = store.console_schema(c)
    path = Path(directory) / f"{tenant}-{backup_id}.wnb"
    header = json.dumps({"format": "winnie-backup/1", "tenant_id": tenant, "backup_id": backup_id,
                         "created_at": rfc3339(now), "journal_n": head, "console_schema": schema},
                        sort_keys=True).encode()
    eph = X25519PrivateKey.generate()
    nonce = os.urandom(12)
    ct = _aead(eph.exchange(client), header).encrypt(nonce, zlib.compress(json.dumps(tables).encode()), header)
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    blob = MAGIC + struct.pack(">I", len(header)) + header + eph_pub + nonce + ct
    digest = hashlib.sha256(blob).hexdigest()
    # Primero el registro y luego el fichero, en la misma transacción: no queda copia sin plazo.
    try:
        with st.connect() as c, c.transaction():
            c.execute("INSERT INTO backups VALUES (%s,%s,%s,%s,%s,%s,%s,NULL)",
                      (tenant, backup_id, now, now + BACKUP_TTL, str(path), digest, head))
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {"backup_id": backup_id, "path": str(path), "sha256": digest, "expires_at": rfc3339(now + BACKUP_TTL)}


def _open(blob: bytes, tenant: str, client: X25519PrivateKey) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        if blob[:4] != MAGIC:
            raise ValueError
        (n,) = struct.unpack(">I", blob[4:8])
        header_b = blob[8:8 + n]
        header = json.loads(header_b)
        eph, nonce, ct = blob[8 + n:40 + n], blob[40 + n:52 + n], blob[52 + n:]
        shared = client.exchange(X25519PublicKey.from_public_bytes(eph))
        tables = json.loads(zlib.decompress(_aead(shared, header_b).decrypt(nonce, ct, header_b)))
    except (ValueError, InvalidTag, struct.error, zlib.error):
        raise RetentionError("backup_unreadable") from None
    if header.get("tenant_id") != tenant or header.get("format") != "winnie-backup/1":
        raise RetentionError("backup_mismatch")
    return header, tables


def restore(st: Store, tenant: str, blob: bytes, client: X25519PrivateKey, entries: list[dict[str, Any]],
            journal_keys: list[Ed25519PublicKey]) -> dict[str, Any]:
    """Restaura el backup del tenant con la clave del cliente y reaplica el registro de borrados
    verificado, en una sola transacción. Si algo falla, no queda nada servible."""
    header, tables = _open(blob, tenant, client)
    schema = header.get("console_schema", 1)          # copias anteriores a H04d: esquema 1
    if not store.CONSOLE_READS[0] <= schema <= store.CONSOLE_READS[1]:
        raise RetentionError(f"schema_incompatible:{schema}")
    check_journal(entries, journal_keys)
    if (entries and entries[0]["tenant_id"] != tenant) or len(entries) < header["journal_n"]:
        raise RetentionError("journal_short")
    reapplied: dict[str, int] = {}
    try:
        with st.connect() as c, c.transaction():
            for t in TABLES + ("deletion_journal",):
                if c.execute(sql.SQL("SELECT 1 FROM {} WHERE tenant_id = %s LIMIT 1").format(sql.Identifier(t)),
                             (tenant,)).fetchone():
                    raise RetentionError("tenant_not_empty")
            for t in TABLES:
                c.execute(sql.SQL("INSERT INTO {t} SELECT * FROM json_populate_recordset(NULL::{t}, %s::json)")
                          .format(t=sql.Identifier(t)), (json.dumps(tables[t]),))
                if t in SERIAL:   # ni los IDs restaurados ni los ya borrados se vuelven a emitir
                    gone = max((int(e["key"]["id"]) for e in entries if e["table"] == t and "id" in e["key"]),
                               default=0)
                    c.execute(sql.SQL("SELECT setval(pg_get_serial_sequence(%s, 'id'), "
                                      "greatest((SELECT max(id) FROM {}), %s, 1))").format(sql.Identifier(t)),
                              (t, gone))
            for e in entries:
                insert_journal(c, e)
                k = KINDS.get(e["class"])
                if k is None or k.table != e["table"] or k.action in ("keep", "file") or \
                        set(e["key"]) != (set(k.key) if k.action != "revoke" else {"sensor_id", "serials"}):
                    continue   # sólo clases conocidas, sobre su tabla y su clave
                n = _apply(c, k, tenant, e["key"], datetime.fromisoformat(e["at"].replace("Z", "+00:00")))
                reapplied[k.name] = reapplied.get(k.name, 0) + n
            expired = _expire(c, st, tenant)
    except psycopg.Error as err:
        raise RetentionError("restore_failed") from err
    _sweep(st, tenant)
    return {"backup_id": header["backup_id"], "backup_created_at": header["created_at"], "console_schema": schema,
            "reapplied": reapplied, "expired": expired, "journal_n": len(entries)}


# -- ensayo de restauración (H04d) -------------------------------------------------------------------
DRILL_PENDING = ("La copia se restauró con las claves del cliente, custodiadas por el cliente",
                 "Se ensayó la pérdida del host de la consola (host nuevo, sin acceso al anterior)",
                 "El cliente firma el acta")


def _receipts(st: Store, tenant: str, keys: list[Ed25519PublicKey]) -> dict[str, int]:
    """Originales cuyo recibo firma una de las claves dadas y nombra su propio evento y bytes."""
    verified = unverified = 0
    with st.connect() as c:
        for eid, raw, raw_sha, receipt in c.execute(
                "SELECT event_id, raw, raw_sha256, receipt FROM originals WHERE tenant_id=%s", (tenant,)):
            try:
                body = json.loads(receipt["body"])
            except (KeyError, TypeError, ValueError):
                body = {}
            ok = (any(verify_receipt(k, receipt) for k in keys) and body.get("event_id") == eid
                  and body.get("tenant_id") == tenant and body.get("raw_sha256") == raw_sha
                  == hashlib.sha256(bytes(raw)).hexdigest())
            verified, unverified = verified + ok, unverified + (not ok)
    return {"verified": verified, "unverified": unverified}


def restore_drill(st: Store, tenant: str, blob: bytes, client: X25519PrivateKey, entries: list[dict[str, Any]],
                  keys: list[Ed25519PublicKey], operator: str) -> dict[str, Any]:
    """restore() y el acta del ensayo: lo comprobado por la máquina y lo que queda para personas."""
    started = time.monotonic()
    report = restore(st, tenant, blob, client, entries, keys)
    with st.connect() as c:
        console = store.console_schema(c)
    return {"format": "winnie-restore-record/1", "tenant_id": tenant, "operator": operator,
            "restored_at": rfc3339(st.now()), "duration_s": round(time.monotonic() - started, 3),
            "backup_id": report["backup_id"], "backup_created_at": report["backup_created_at"],
            "backup_sha256": hashlib.sha256(blob).hexdigest(),
            "console_schema": {"backup": report["console_schema"], "console": console},
            "journal_n": report["journal_n"], "reapplied": report["reapplied"], "expired": report["expired"],
            "receipts": _receipts(st, tenant, keys), "pending": list(DRILL_PENDING)}


# -- copias bajo control ------------------------------------------------------------------------------
def copies(st: Store, tenant: str) -> list[dict[str, Any]]:
    """Estado de caducidad de cada copia del tenant."""
    now, out = st.now(), []
    with st.connect() as c:
        due = {}
        for k in INVENTORY:
            if k.action in ("keep", "revoke", "file", "wipe"):
                continue
            where, params = _due(k, now, tenant)
            n = c.execute(sql.SQL("SELECT count(*) FROM {} t WHERE {}").format(sql.Identifier(k.table), where),
                          params).fetchone()[0]
            if n:
                due[k.name] = n
        out.append({"copy": "almacén", "state": "pendiente de caducar" if due else "al día", "due": due})
        for bid, expires, deleted, path in c.execute("""SELECT backup_id, expires_at, deleted_at, path FROM backups
                                                        WHERE tenant_id=%s ORDER BY created_at""", (tenant,)):
            state = ("pendiente de borrar el fichero" if Path(path).exists() else "borrada") if deleted else \
                "pendiente de caducar" if now >= expires else "vigente"
            out.append({"copy": f"backup {bid}", "expires_at": rfc3339(expires), "state": state})
        for xid, expires, size in c.execute("""SELECT export_id, expires_at, length(archive)
                                               FROM exports WHERE tenant_id=%s ORDER BY created_at""", (tenant,)):
            out.append({"copy": f"paquete {xid} (descarga)", "expires_at": rfc3339(expires),
                        "state": "borrada" if size == 0 else "pendiente de caducar" if now >= expires else "vigente"})
        for obj, recipient, at in c.execute("""SELECT object, recipient, min(at) FROM custody_log
                                               WHERE tenant_id=%s AND operation='export.deliver'
                                                 AND decision='allowed' GROUP BY 1, 2 ORDER BY 3""", (tenant,)):
            out.append({"copy": f"paquete {obj} entregado a {recipient}", "delivered_at": rfc3339(at),
                        "state": "fuera del control del proveedor", "obligations": RECIPIENT_OBLIGATIONS})
    return out


# -- CLI ----------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("expire", help="aplica los plazos y anota las lápidas")
    e.add_argument("--receipt-key", required=True, help="clave Ed25519 del colector (firma el registro)")
    cp = sub.add_parser("copies", help="estado de caducidad de cada copia del tenant")
    b = sub.add_parser("backup", help="copia del tenant cifrada con la clave pública X25519 del cliente")
    b.add_argument("--client-pub", required=True)
    b.add_argument("--dir", required=True)
    j = sub.add_parser("journal", help="exporta el registro de borrados para guardarlo junto a la copia")
    j.add_argument("--out", required=True)
    r = sub.add_parser("restore", help="restauración de ensayo en una consola vacía, con acta")
    r.add_argument("--backup", required=True)
    r.add_argument("--client-key", required=True, help="clave privada X25519 del cliente")
    r.add_argument("--journal", required=True)
    r.add_argument("--key", action="append", required=True,
                   help="clave pública Ed25519 del colector o de la gestión (repetible)")
    r.add_argument("--operator", required=True)
    r.add_argument("--record", required=True, help="dónde escribir el acta (JSON)")
    for p in (cp, b, j, r):
        p.add_argument("--tenant", required=True)
    for p in (e, cp, b, j, r):
        p.add_argument("--dsn", required=True)
    a = ap.parse_args(argv)

    def load(path: str, private: bool, kind: type) -> Any:
        data = Path(path).read_bytes()
        key = (serialization.load_pem_private_key(data, None) if private
               else serialization.load_pem_public_key(data))
        if not isinstance(key, kind):
            ap.error(f"{path}: se esperaba una clave {kind.__name__}")
        return key

    # Salvo expire, ninguna orden firma con la clave del Store: se usa una efímera.
    st = (Store(a.dsn, "retention", load(a.receipt_key, True, Ed25519PrivateKey)) if a.cmd == "expire"
          else Store(a.dsn, "retention", Ed25519PrivateKey.generate()))
    try:
        if a.cmd == "expire":
            out: Any = expire(st)
        elif a.cmd == "copies":
            out = copies(st, a.tenant)
        elif a.cmd == "backup":
            out = backup(st, a.tenant, load(a.client_pub, False, X25519PublicKey), Path(a.dir))
        elif a.cmd == "journal":
            Path(a.out).write_text(json.dumps(journal(st, a.tenant), ensure_ascii=False, indent=2) + "\n")
            out = {"journal": a.out}
        else:
            st.migrate()
            out = restore_drill(st, a.tenant, Path(a.backup).read_bytes(),
                                load(a.client_key, True, X25519PrivateKey), json.loads(Path(a.journal).read_text()),
                                [load(k, False, Ed25519PublicKey) for k in a.key], a.operator)
            Path(a.record).write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    except RetentionError as err:
        sys.exit(f"rechazada: {err}")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
