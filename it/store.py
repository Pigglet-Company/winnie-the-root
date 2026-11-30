"""Custodia del colector IT (H01; diseño §9, «Frontera de persistencia»).

Una transacción PostgreSQL por registro valida identidad y tamaño y guarda bytes exactos, SHA-256,
metadatos de adquisición y recibo firmado (Ed25519). El resultado por ítem se devuelve sólo tras el
commit. Mismo event_id y mismos bytes: duplicado con el primer recibo. Mismo event_id con otros
bytes, o secuencia reutilizada: conflicto que preserva lo primero e impugna la fuente con una
incidencia. Un rechazo cuenta motivo por sensor sin guardar el payload.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from psycopg.types.json import Jsonb

import contract
from agent import HEARTBEAT_S, MAX_ITEM, rfc3339

log = logging.getLogger("winnie.it.store")
POLICY = {"sensitivity": "restricted", "purpose": "incident-triage", "policy": "IT-7d-v1"}
OVERDUE_S = 3 * HEARTBEAT_S   # el aviso de visibilidad salta a tres periodos de latido sin recepción
COLLECTOR_KINDS = frozenset({"collector.visibility", "collector.receipt"})
COLLECTOR_CLOCK = {"state": "reference", "offset_ms": 0, "uncertainty_ms": None, "source": "collector"}
COLLECTOR_PRODUCER = {"producer": "winnie-it-collector", "version": contract.SCHEMA_VERSION, "build": None,
                      "config_ref": None}
TTL = timedelta(days=7)   # valor del fixture IT; el responsable aprueba el real (diseño, «Custodia y privacidad»)

# Esquema de la base de la consola: el que escribe esta versión y el rango que sabe leer. Como en la cola
# (agent.QUEUE_SCHEMA), un cambio va en tres versiones: expandir, escribir el nuevo, contraer.
CONSOLE_SCHEMA = 1
CONSOLE_READS = (1, 1)


class ConsoleSchemaError(RuntimeError):
    """La base la escribió una versión cuyo esquema ésta no sabe leer."""


def console_schema(c: psycopg.Connection) -> int:
    """Esquema de la base: 0 si está vacía; 1 si es anterior al registro de esquema (H04d)."""
    if c.execute("SELECT to_regclass('schema_meta')").fetchone()[0]:
        row = c.execute("SELECT version FROM schema_meta").fetchone()
        if row:
            return row[0]
    return 1 if c.execute("SELECT to_regclass('originals')").fetchone()[0] else 0


SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta (
  one boolean PRIMARY KEY DEFAULT true CHECK (one), version integer NOT NULL
);
CREATE TABLE IF NOT EXISTS originals (
  tenant_id text NOT NULL, event_id text NOT NULL, sensor_id text NOT NULL,
  boot_id text NOT NULL, sequence bigint NOT NULL, kind text NOT NULL,
  raw bytea NOT NULL, raw_sha256 text NOT NULL, envelope jsonb NOT NULL, acquisition jsonb NOT NULL,
  received_at timestamptz NOT NULL, receipt_id uuid NOT NULL UNIQUE, receipt jsonb NOT NULL,
  PRIMARY KEY (tenant_id, event_id),
  UNIQUE (tenant_id, sensor_id, boot_id, sequence)
);
CREATE TABLE IF NOT EXISTS incidents (
  id bigserial PRIMARY KEY, tenant_id text NOT NULL, sensor_id text NOT NULL, event_id text NOT NULL,
  reason text NOT NULL, detail jsonb NOT NULL, opened_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  token_sha256 text PRIMARY KEY, tenant_id text NOT NULL, sensor_id text NOT NULL,
  expires_at timestamptz NOT NULL, used_at timestamptz
);
CREATE TABLE IF NOT EXISTS sensor_certs (
  serial text PRIMARY KEY, tenant_id text NOT NULL, sensor_id text NOT NULL,
  not_after timestamptz NOT NULL, revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS admin_actions (
  id bigserial PRIMARY KEY, at timestamptz NOT NULL, tenant_id text NOT NULL, actor text NOT NULL,
  operation text NOT NULL, target text, mfa jsonb NOT NULL, outcome text NOT NULL, reason text,
  before_ref text, after_ref text
);
CREATE TABLE IF NOT EXISTS profile_revisions (
  tenant_id text NOT NULL, sensor_id text NOT NULL, revision int NOT NULL, plugins jsonb NOT NULL,
  document text NOT NULL, signature text NOT NULL, author text NOT NULL, created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, sensor_id, revision)
);
CREATE TABLE IF NOT EXISTS profile_status (
  tenant_id text NOT NULL, sensor_id text NOT NULL, applied_revision int, applied_at timestamptz,
  error_revision int, error_reason text, reported_at timestamptz NOT NULL, PRIMARY KEY (tenant_id, sensor_id)
);
CREATE TABLE IF NOT EXISTS network_observations (
  id bigserial PRIMARY KEY, tenant_id text NOT NULL, sensor_id text NOT NULL, reported_by text NOT NULL,
  received_at timestamptz NOT NULL, from_sensor bigint NOT NULL, to_sensor bigint NOT NULL, dropped jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS visibility_notices (
  tenant_id text NOT NULL, sensor_id text NOT NULL, last_event_id text NOT NULL, notice_event_id text NOT NULL,
  resumed_event_id text, PRIMARY KEY (tenant_id, sensor_id, last_event_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS visibility_notices_open ON visibility_notices (tenant_id, sensor_id)
  WHERE resumed_event_id IS NULL;
CREATE TABLE IF NOT EXISTS cases (
  tenant_id text NOT NULL, case_id text NOT NULL, sensor_id text NOT NULL, cut timestamptz NOT NULL,
  opened_by text NOT NULL, opened_at timestamptz NOT NULL, rules_revision text NOT NULL,
  PRIMARY KEY (tenant_id, case_id)
);
CREATE TABLE IF NOT EXISTS case_notes (
  id bigserial PRIMARY KEY, tenant_id text NOT NULL, case_id text NOT NULL, kind text NOT NULL,
  actor text NOT NULL, at timestamptz NOT NULL, body jsonb NOT NULL,
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases
);
-- Cadena de custodia: lecturas sensibles, exportaciones y entregas (diseño §10, «Privacidad, custodia…»).
CREATE TABLE IF NOT EXISTS custody_log (
  id bigserial PRIMARY KEY, at timestamptz NOT NULL, tenant_id text NOT NULL, case_id text NOT NULL,
  actor text NOT NULL, role text NOT NULL, operation text NOT NULL, purpose text NOT NULL, object text NOT NULL,
  decision text NOT NULL, manifest_sha256 text, recipient text
);
CREATE TABLE IF NOT EXISTS exports (
  tenant_id text NOT NULL, export_id uuid NOT NULL, case_id text NOT NULL, created_by text NOT NULL,
  created_at timestamptz NOT NULL, purpose text NOT NULL, recipient text NOT NULL, expires_at timestamptz NOT NULL,
  key_id text NOT NULL, manifest_sha256 text NOT NULL, archive bytea NOT NULL,
  PRIMARY KEY (tenant_id, export_id), FOREIGN KEY (tenant_id, case_id) REFERENCES cases
);
-- Registro de borrados (H03d): lápidas mínimas encadenadas y firmadas; se conserva fuera de los backups y
-- se reaplica al restaurar antes de servir.
CREATE TABLE IF NOT EXISTS deletion_journal (
  tenant_id text NOT NULL, n bigint NOT NULL, at text NOT NULL, class text NOT NULL, "table" text NOT NULL,
  key jsonb NOT NULL, object text NOT NULL, reason text NOT NULL, tombstone jsonb NOT NULL,
  prev_sha256 text NOT NULL, entry_sha256 text NOT NULL, key_id text NOT NULL, sig text NOT NULL,
  PRIMARY KEY (tenant_id, n)
);
CREATE TABLE IF NOT EXISTS backups (
  tenant_id text NOT NULL, backup_id uuid PRIMARY KEY, created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL, path text NOT NULL, sha256 text NOT NULL, journal_n bigint NOT NULL,
  deleted_at timestamptz
);
CREATE TABLE IF NOT EXISTS rejections (
  tenant_id text NOT NULL, sensor_id text NOT NULL, reason text NOT NULL, producer_version text NOT NULL,
  n bigint NOT NULL, PRIMARY KEY (tenant_id, sensor_id, reason, producer_version)
);
"""


def new_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


JOURNAL_FIELDS = ("tenant_id", "n", "at", "class", "table", "key", "object", "reason", "tombstone", "prev_sha256")


def journal_digest(entry: dict[str, Any]) -> str:
    """Huella de una entrada del registro de borrados: cubre su contenido y la entrada anterior."""
    return hashlib.sha256(canonical({k: entry[k] for k in JOURNAL_FIELDS}).encode()).hexdigest()


def insert_journal(c: psycopg.Connection, e: dict[str, Any]) -> None:
    """Escribe una entrada ya firmada del registro de borrados."""
    c.execute("INSERT INTO deletion_journal VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
              (e["tenant_id"], e["n"], e["at"], e["class"], e["table"], Jsonb(e["key"]), e["object"], e["reason"],
               Jsonb(e["tombstone"]), e["prev_sha256"], e["entry_sha256"], e["key_id"], e["sig"]))


def canonical(obj: Any) -> str:
    """JSON canónico de los recibos: claves ordenadas, compacto, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_receipt(public_key: Ed25519PublicKey, receipt: dict[str, str]) -> bool:
    try:
        public_key.verify(base64.b64decode(receipt["sig"]), receipt["body"].encode())
        return True
    except (InvalidSignature, KeyError, binascii.Error):
        return False


class Store:
    def __init__(self, dsn: str, collector_id: str, signing_key: Ed25519PrivateKey,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.dsn, self.collector_id, self.key, self.now = dsn, collector_id, signing_key, now
        # El colector también es productor (vigilancia de visibilidad): su arranque y su secuencia.
        self.boot_id = str(uuid.uuid4())

    def connect(self) -> psycopg.Connection:
        # autocommit: cada c.transaction() es un BEGIN…COMMIT real; el resultado sale tras el commit.
        return psycopg.connect(self.dsn, autocommit=True)

    def migrate(self) -> None:
        with self.connect() as c, c.transaction():
            c.execute("SELECT pg_advisory_xact_lock(4064)")   # dos arranques a la vez no se pisan
            found = console_schema(c)
            if found and not CONSOLE_READS[0] <= found <= CONSOLE_READS[1]:
                raise ConsoleSchemaError(f"console_schema:{found}")
            c.execute(SCHEMA)
            c.execute("""INSERT INTO schema_meta (version) VALUES (%(v)s)
                         ON CONFLICT (one) DO UPDATE SET version = greatest(schema_meta.version, %(v)s)""",
                      {"v": max(found, CONSOLE_SCHEMA)})

    def public_key(self) -> Ed25519PublicKey:
        return self.key.public_key()

    def public_key_pem(self) -> bytes:
        return self.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)

    # -- ingesta -----------------------------------------------------------------------------
    def ingest(self, identity: dict[str, str], items: list[dict[str, Any]],
               batch_id: str | None = None) -> list[dict[str, Any]]:
        """identity: tenant_id, sensor_id y huella del certificado autenticado."""
        batch_id = batch_id or str(uuid.uuid4())
        with self.connect() as c:
            return [self._one(c, identity, item, batch_id, i) for i, item in enumerate(items)]

    def _one(self, c: psycopg.Connection, ident: dict[str, str], item: Any, batch_id: str,
             index: int) -> dict[str, Any]:
        eid = item.get("event_id") if isinstance(item, dict) else None
        reason, raw = self._check(ident, item)
        if reason:
            self._reject(c, ident, item, reason)
            return {"event_id": eid, "result": "rejected", "reason": reason}
        received = self.now()
        acquisition = {"collector": self.collector_id, "batch_id": batch_id, "item_index": index,
                       "peer_cert_sha256": ident["peer_cert_sha256"],
                       "config_ref": (item.get("provenance") or {}).get("config_ref")}
        envelope = {k: v for k, v in item.items() if k != "raw"}
        try:
            with c.transaction():
                receipt_id = self._keep(c, envelope, raw, acquisition, received)
                self._resumed(c, ident["tenant_id"], ident["sensor_id"], eid, received)
        except psycopg.errors.UniqueViolation:
            return self._existing(c, ident, item)
        except psycopg.Error as e:   # fallo transitorio de este ítem: no hay recibo, el agente reintenta
            log.warning("ingesta: reintento pedido para un ítem (%s)", type(e).__name__)
            return {"event_id": eid, "result": "retry"}
        return {"event_id": eid, "result": "accepted", "receipt_id": receipt_id, "received_at": rfc3339(received)}

    def _keep(self, c: psycopg.Connection, envelope: dict[str, Any], raw: bytes, acquisition: dict[str, Any],
              received: datetime) -> str:
        """Guarda un original con su recibo firmado dentro de la transacción en curso; devuelve el recibo."""
        envelope = envelope | POLICY | {"received_at": rfc3339(received), "expires_at": rfc3339(received + TTL)}
        receipt_id = str(uuid.uuid4())
        body = canonical({"receipt_id": receipt_id, "collector": self.collector_id,
                       "tenant_id": envelope["tenant_id"], "sensor_id": envelope["sensor_id"],
                       "event_id": envelope["event_id"], "raw_sha256": envelope["raw_sha256"],
                       "context_sha256": hashlib.sha256(canonical(acquisition).encode()).hexdigest(),
                       "received_at": envelope["received_at"]})
        receipt = {"body": body, "sig": base64.b64encode(self.key.sign(body.encode())).decode()}
        envelope["provenance"] = dict(envelope.get("provenance") or {}) | {
            "collector": self.collector_id, "receipt_id": receipt_id}
        c.execute("""INSERT INTO originals (tenant_id, event_id, sensor_id, boot_id, sequence, kind, raw,
                     raw_sha256, envelope, acquisition, received_at, receipt_id, receipt)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                  (envelope["tenant_id"], envelope["event_id"], envelope["sensor_id"], envelope["boot_id"],
                   envelope["sequence"], envelope["kind"], raw, envelope["raw_sha256"], Jsonb(envelope),
                   Jsonb(acquisition), received, receipt_id, Jsonb(receipt)))
        return receipt_id

    # -- vigilancia de visibilidad (productor C1) ----------------------------------------------
    @staticmethod
    def _lock(c: psycopg.Connection, *key: str) -> None:
        """Cerrojo de la transacción en curso: serializa a quien comparte la clave, en todos los procesos."""
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("\x1f".join(key),))

    def _own(self, c: psycopg.Connection, tenant_id: str, about: str, data: dict[str, Any], parent: str | None,
             at: datetime, event_id: str) -> None:
        """Original del propio colector sobre la fuente `about`: su reloj es la referencia, así que
        observación = recepción. La secuencia sale de lo ya guardado: una transacción revertida no
        deja una falta que se leería como pérdida."""
        raw = contract.original("collector.visibility", data)
        self._lock(c, "collector", self.collector_id, self.boot_id)
        seq = c.execute("SELECT coalesce(max(sequence), 0) + 1 FROM originals WHERE sensor_id=%s AND boot_id=%s",
                        (self.collector_id, self.boot_id)).fetchone()[0]
        envelope = {"schema_version": contract.SCHEMA_VERSION, "event_id": event_id, "tenant_id": tenant_id,
                    "sensor_id": self.collector_id, "boot_id": self.boot_id, "sequence": seq, "session_id": None,
                    "parent_event_id": parent, "kind": "collector.visibility", "observed_at": rfc3339(at),
                    "clock": dict(COLLECTOR_CLOCK), "provenance": dict(COLLECTOR_PRODUCER),
                    "raw_sha256": hashlib.sha256(raw).hexdigest()}
        self._keep(c, envelope, raw, {"collector": self.collector_id, "origin": "watchdog", "about": about}, at)

    def watch(self, limit: float = OVERDUE_S) -> list[str]:
        """Registra, una vez por silencio, el vencimiento del latido de cada sensor (E5).
        Devuelve los event_id de los avisos nuevos."""
        now, out = self.now(), []
        with self.connect() as c:
            last = c.execute("""SELECT DISTINCT ON (tenant_id, sensor_id) tenant_id, sensor_id, event_id, received_at
                                FROM originals WHERE kind='sensor.heartbeat'
                                ORDER BY tenant_id, sensor_id, received_at DESC, sequence DESC""").fetchall()
            for tenant, sensor, _, seen in last:
                if (now - seen).total_seconds() < limit:
                    continue
                eid = str(uuid.uuid4())
                with c.transaction():
                    # Con el cerrojo de la fuente se relee su último latido: uno recibido mientras tanto
                    # no puede quedar detrás de un aviso que ya no toca.
                    self._lock(c, "visibility", tenant, sensor)
                    last_id, received = c.execute(
                        """SELECT event_id, received_at FROM originals WHERE tenant_id=%s AND sensor_id=%s
                           AND kind='sensor.heartbeat' ORDER BY received_at DESC, sequence DESC LIMIT 1""",
                        (tenant, sensor)).fetchone()
                    if (now - received).total_seconds() < limit:   # vence al cumplirse el plazo (E4 10:00:06 → E5 10:00:36)
                        continue
                    opened = c.execute("""INSERT INTO visibility_notices (tenant_id, sensor_id, last_event_id,
                                          notice_event_id) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                                       (tenant, sensor, last_id, eid)).rowcount
                    if opened:
                        self._own(c, tenant, sensor, {"event": "heartbeat_overdue", "sensor_id": sensor,
                                              "last_event_id": last_id, "last_received_at": rfc3339(received),
                                              "deadline_s": int(limit)}, None, now, eid)
                        out.append(eid)
        return out

    def _resumed(self, c: psycopg.Connection, tenant_id: str, sensor_id: str, event_id: str,
                 received: datetime) -> None:
        """Primera recepción de un sensor con aviso abierto (E7): cierra el aviso y cita lo recibido."""
        self._lock(c, "visibility", tenant_id, sensor_id)
        row = c.execute("""UPDATE visibility_notices SET resumed_event_id=%s WHERE tenant_id=%s AND sensor_id=%s
                           AND resumed_event_id IS NULL RETURNING notice_event_id""",
                        (event_id, tenant_id, sensor_id)).fetchone()
        if row:
            self._own(c, tenant_id, sensor_id, {"event": "reception_resumed", "sensor_id": sensor_id, "event_id": event_id,
                                     "after_event_id": row[0]}, row[0], received, str(uuid.uuid4()))

    def _check(self, ident: dict[str, str], item: Any) -> tuple[str | None, bytes]:
        if not isinstance(item, dict):
            return "malformed", b""
        if (item.get("tenant_id"), item.get("sensor_id")) != (ident["tenant_id"], ident["sensor_id"]):
            return "identity_mismatch", b""
        if contract.writer_problems(item):
            return "contract", b""
        if item.get("kind") in COLLECTOR_KINDS:   # sólo los produce el colector: un sensor no habla por él
            return "reserved_kind", b""
        try:
            raw = base64.b64decode(item.get("raw", ""), validate=True)
        except (binascii.Error, TypeError):
            return "malformed", b""
        if len(raw) > MAX_ITEM:
            return "too_large", b""
        if hashlib.sha256(raw).hexdigest() != item["raw_sha256"]:
            return "hash_mismatch", b""
        return None, raw

    def _existing(self, c: psycopg.Connection, ident: dict[str, str], item: dict[str, Any]) -> dict[str, Any]:
        eid = item["event_id"]
        row = c.execute("""SELECT raw_sha256, boot_id, sequence, receipt_id, received_at, sensor_id FROM originals
                           WHERE tenant_id=%s AND event_id=%s""", (ident["tenant_id"], eid)).fetchone()
        if row and (row[0], row[1], row[2], row[5]) == (item["raw_sha256"], item["boot_id"], item["sequence"],
                                                        ident["sensor_id"]):
            return {"event_id": eid, "result": "duplicate", "receipt_id": str(row[3]),
                    "received_at": rfc3339(row[4])}
        if row is None:
            reason = "sequence_reused"
        else:
            reason = "content_mismatch" if row[5] == ident["sensor_id"] else "identity_reused"
        with c.transaction():
            c.execute("""INSERT INTO incidents (tenant_id, sensor_id, event_id, reason, detail, opened_at)
                         VALUES (%s,%s,%s,%s,%s,%s)""",
                      (ident["tenant_id"], ident["sensor_id"], eid, reason,
                       Jsonb({"boot_id": item["boot_id"], "sequence": item["sequence"],
                              "raw_sha256": item["raw_sha256"]}), self.now()))
        return {"event_id": eid, "result": "conflict", "reason": reason}

    def _reject(self, c: psycopg.Connection, ident: dict[str, str], item: Any, reason: str) -> None:
        prov = item.get("provenance") if isinstance(item, dict) else None
        version = str((prov or {}).get("version", "unknown"))[:32] if isinstance(prov, dict) else "unknown"
        with c.transaction():
            c.execute("""INSERT INTO rejections VALUES (%s,%s,%s,%s,1) ON CONFLICT
                         (tenant_id, sensor_id, reason, producer_version) DO UPDATE SET n = rejections.n + 1""",
                      (ident["tenant_id"], ident["sensor_id"], reason, version))

    # -- alta y revocación --------------------------------------------------------------------
    def create_token(self, tenant_id: str, sensor_id: str, ttl: timedelta = timedelta(hours=1)) -> str:
        """Token de un uso para el alta de un sensor. Sólo se guarda su hash."""
        token = secrets.token_urlsafe(32)
        with self.connect() as c:
            c.execute("INSERT INTO enroll_tokens VALUES (%s,%s,%s,%s,NULL)",
                      (hashlib.sha256(token.encode()).hexdigest(), tenant_id, sensor_id, self.now() + ttl))
        return token

    def redeem_token(self, token: str) -> tuple[str, str] | None:
        """Consume el token (atómico). Devuelve (tenant, sensor) o None si no vale."""
        with self.connect() as c:
            row = c.execute("""UPDATE enroll_tokens SET used_at=%s WHERE token_sha256=%s AND used_at IS NULL
                               AND expires_at > %s RETURNING tenant_id, sensor_id""",
                            (self.now(), hashlib.sha256(token.encode()).hexdigest(), self.now())).fetchone()
        return (row[0], row[1]) if row else None

    def record_cert(self, serial: str, tenant_id: str, sensor_id: str, not_after: datetime) -> None:
        with self.connect() as c:
            c.execute("INSERT INTO sensor_certs VALUES (%s,%s,%s,%s,NULL)", (serial, tenant_id, sensor_id, not_after))

    def replace_cert(self, old_serial: str, serial: str, tenant_id: str, sensor_id: str, not_after: datetime) -> bool:
        """Renovación: el nuevo y la retirada del anterior en una transacción. Si el anterior ya no está
        vigente (una revocación llegó mientras se firmaba), no se emite nada: la revocación gana."""
        with self.connect() as c:
            retired = c.execute("""UPDATE sensor_certs SET revoked_at=%s WHERE serial=%s AND tenant_id=%s
                                   AND sensor_id=%s AND revoked_at IS NULL""",
                                (self.now(), old_serial, tenant_id, sensor_id)).rowcount
            if retired != 1:
                return False
            c.execute("INSERT INTO sensor_certs VALUES (%s,%s,%s,%s,NULL)", (serial, tenant_id, sensor_id, not_after))
            return True

    def revoke(self, tenant_id: str, sensor_id: str) -> int:
        """Revoca todos los certificados vigentes del sensor; efecto en la siguiente petición. La revocación
        queda en el registro de borrados para reaplicarla si se restaura una copia anterior."""
        with self.connect() as c, c.transaction():
            serials = sorted(r[0] for r in c.execute("""UPDATE sensor_certs SET revoked_at=%s
                                 WHERE tenant_id=%s AND sensor_id=%s AND revoked_at IS NULL RETURNING serial""",
                                                     (self.now(), tenant_id, sensor_id)))
            if serials:   # por serie: reaplicarla no toca un reingreso posterior
                self.journal_append(c, tenant_id, "revocación", "sensor_certs",
                                    {"sensor_id": sensor_id, "serials": serials}, "revocación del sensor", {})
            return len(serials)

    def journal_append(self, c: psycopg.Connection, tenant_id: str, klass: str, table: str, key: dict[str, Any],
                       reason: str, tombstone: dict[str, Any], at: datetime | None = None) -> None:
        """Añade una lápida al registro de borrados del tenant, encadenada a la anterior y firmada."""
        self._lock(c, "journal", tenant_id)
        last = c.execute("""SELECT n, entry_sha256 FROM deletion_journal WHERE tenant_id=%s
                            ORDER BY n DESC LIMIT 1""", (tenant_id,)).fetchone()
        entry = {"tenant_id": tenant_id, "n": (last[0] if last else 0) + 1, "at": rfc3339(at or self.now()),
                 "class": klass, "table": table, "key": key,
                 "object": table + "/" + ":".join(str(v) for v in key.values()), "reason": reason,
                 "tombstone": tombstone, "prev_sha256": last[1] if last else "0" * 64}
        digest = journal_digest(entry)
        insert_journal(c, entry | {"entry_sha256": digest, "key_id": key_id(self.public_key()),
                                   "sig": base64.b64encode(self.key.sign(digest.encode())).decode()})

    def cert_active(self, serial: str, tenant_id: str, sensor_id: str) -> bool:
        with self.connect() as c:
            return c.execute("""SELECT 1 FROM sensor_certs WHERE serial=%s AND tenant_id=%s AND sensor_id=%s
                                AND revoked_at IS NULL AND not_after > %s""",
                             (serial, tenant_id, sensor_id, self.now())).fetchone() is not None

    # -- rastro de administración (admin.action) --------------------------------------------------
    def record_admin_action(self, tenant_id: str, actor: str, operation: str, target: str | None,
                            mfa: dict[str, Any], outcome: str, reason: str | None = None,
                            before_ref: str | None = None, after_ref: str | None = None) -> None:
        with self.connect() as c:
            c.execute("""INSERT INTO admin_actions (at, tenant_id, actor, operation, target, mfa, outcome, reason,
                                                    before_ref, after_ref) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                      (self.now(), tenant_id, actor, operation, target, json.dumps(mfa), outcome, reason,
                       before_ref, after_ref))

    # -- monitor de red (contadores de la pasarela, fuera del guest) -------------------------------
    def record_network(self, tenant_id: str, sensor_id: str, reported_by: str, seen: dict[str, Any]) -> None:
        with self.connect() as c:
            c.execute("""INSERT INTO network_observations (tenant_id, sensor_id, reported_by, received_at,
                                                           from_sensor, to_sensor, dropped)
                         VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                      (tenant_id, sensor_id, reported_by, self.now(), seen["from_sensor"], seen["to_sensor"],
                       json.dumps(seen["dropped"])))

    def admin_actions(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.connect() as c:
            rows = c.execute("""SELECT at, actor, operation, target, mfa, outcome, reason, before_ref, after_ref
                                FROM admin_actions WHERE tenant_id=%s ORDER BY id""", (tenant_id,)).fetchall()
        return [dict(zip(("at", "actor", "operation", "target", "mfa", "outcome", "reason", "before_ref",
                          "after_ref"), r)) for r in rows]

    # -- perfil declarativo -------------------------------------------------------------------
    def profile_state(self, tenant_id: str, sensor_id: str) -> dict[str, Any]:
        with self.connect() as c:
            d = c.execute("""SELECT revision, plugins, document, signature, author, created_at FROM profile_revisions
                             WHERE tenant_id=%s AND sensor_id=%s ORDER BY revision DESC LIMIT 1""",
                          (tenant_id, sensor_id)).fetchone()
            st = c.execute("""SELECT applied_revision, applied_at, error_revision, error_reason, reported_at
                              FROM profile_status WHERE tenant_id=%s AND sensor_id=%s""",
                           (tenant_id, sensor_id)).fetchone()
        desired = dict(zip(("revision", "plugins", "document", "signature", "author", "created_at"), d)) if d else None
        applied = {"revision": st[0], "applied_at": st[1]} if st and st[0] is not None else None
        error = ({"revision": st[2], "reason": st[3]} if st and st[2] is not None
                 and (applied is None or st[2] > applied["revision"]) else None)
        # «aplicado» y «error» son declaraciones del sensor (diseño: un sensor válido puede mentir); el
        # contraste exterior es el monitor de red de la vista.
        return {"desired": desired, "applied": applied, "error": error, "reported_at": st[4] if st else None,
                "declared_by": "sensor"}

    def profile_revision(self, tenant_id: str, sensor_id: str, revision: int) -> dict[str, Any] | None:
        with self.connect() as c:
            row = c.execute("""SELECT plugins FROM profile_revisions WHERE tenant_id=%s AND sensor_id=%s
                               AND revision=%s""", (tenant_id, sensor_id, revision)).fetchone()
        return row[0] if row else None

    def profile_publish(self, tenant_id: str, sensor_id: str, expected: int, plugins: dict[str, Any],
                        author: str, sign: Any) -> int | None:
        """Publica la revisión expected+1 si la última sigue siendo expected; si no, None (If-Match falla).
        `sign(revision)` devuelve el documento firmado de esa revisión."""
        with self.connect() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"profile/{tenant_id}/{sensor_id}",))
            current = c.execute("""SELECT coalesce(max(revision), 0) FROM profile_revisions
                                   WHERE tenant_id=%s AND sensor_id=%s""", (tenant_id, sensor_id)).fetchone()[0]
            if current != expected:
                return None
            signed = sign(current + 1)
            c.execute("INSERT INTO profile_revisions VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                      (tenant_id, sensor_id, current + 1, json.dumps(plugins), signed["document"],
                       signed["signature"], author, self.now()))
        return current + 1

    def profile_report(self, tenant_id: str, sensor_id: str, revision: int, state: str, reason: str | None) -> bool:
        """El sensor informa de una revisión publicada: aplicada o con error. Revisiones inexistentes no cuentan."""
        with self.connect() as c:
            if c.execute("""SELECT 1 FROM profile_revisions WHERE tenant_id=%s AND sensor_id=%s AND revision=%s""",
                         (tenant_id, sensor_id, revision)).fetchone() is None:
                return False
            if state == "applied":
                c.execute("""INSERT INTO profile_status VALUES (%s,%s,%s,%s,NULL,NULL,%s)
                             ON CONFLICT (tenant_id, sensor_id) DO UPDATE SET applied_revision=EXCLUDED.applied_revision,
                             applied_at=EXCLUDED.applied_at, reported_at=EXCLUDED.reported_at""",
                          (tenant_id, sensor_id, revision, self.now(), self.now()))
            else:
                c.execute("""INSERT INTO profile_status VALUES (%s,%s,NULL,NULL,%s,%s,%s)
                             ON CONFLICT (tenant_id, sensor_id) DO UPDATE SET error_revision=EXCLUDED.error_revision,
                             error_reason=EXCLUDED.error_reason, reported_at=EXCLUDED.reported_at""",
                          (tenant_id, sensor_id, revision, reason, self.now()))
        return True

    # -- lectura -----------------------------------------------------------------------------
    def event(self, tenant_id: str, event_id: str) -> dict[str, Any] | None:
        with self.connect() as c:
            row = c.execute("SELECT raw, envelope, acquisition, receipt FROM originals WHERE tenant_id=%s AND event_id=%s",
                            (tenant_id, event_id)).fetchone()
        return row and {"raw": bytes(row[0]), "envelope": row[1], "acquisition": row[2], "receipt": row[3]}

    def count(self) -> int:
        with self.connect() as c:
            return c.execute("SELECT count(*) FROM originals").fetchone()[0]

    def incidents(self) -> list[dict[str, Any]]:
        with self.connect() as c:
            rows = c.execute("SELECT sensor_id, event_id, reason, detail FROM incidents ORDER BY id").fetchall()
        return [{"sensor_id": r[0], "event_id": r[1], "reason": r[2], "detail": r[3]} for r in rows]

    def rejections(self) -> dict[tuple[str, str], int]:
        with self.connect() as c:
            rows = c.execute("SELECT sensor_id, reason, sum(n) FROM rejections GROUP BY 1, 2").fetchall()
        return {(r[0], r[1]): int(r[2]) for r in rows}
