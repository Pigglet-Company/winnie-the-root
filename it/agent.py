"""Agente del sensor IT (H01; diseño §9, «Frontera de persistencia» y «Salud y control»).

Recibe registros ya minimizados del listener, asigna una sola vez event_id (UUID aleatorio),
boot_id (uno por arranque) y secuencia (creciente dentro del arranque) y guarda los bytes exactos
del original en una cola SQLite en modo WAL. Esa base debe vivir en un volumen cifrado:
`on_encrypted_volume()` lo comprueba al arrancar. Reintentar entrega los mismos bytes: nunca se
recodifican.

Límites heredados de V2, medidos aquí como valores iniciales de ensayo, no SLO: 64 KiB por ítem,
100 ítems y 1 MiB por lote, cola de 256 MiB, latido cada 10 s. Con la cola llena se cuenta la
pérdida y se reserva espacio para una incidencia; si ni el contador se puede escribir, la pérdida
pasa a magnitud desconocida.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import contract

log = logging.getLogger("winnie.it.agent")

MAX_ITEM = 64 * 1024
MAX_ITEMS = 100
MAX_BATCH_BYTES = 1024 * 1024
MAX_QUEUE_BYTES = 256 * 1024 * 1024
HEARTBEAT_S = 10
HELD_TTL = timedelta(days=7)   # lo apartado guarda el original: mismo plazo (diseño §10)
PRODUCER = {"producer": "it-http-listener", "version": "1.0.0", "build": "dev", "config_ref": "it-minimo-v1"}
COUNTERS = ("produced", "acked", "duplicate", "rejected", "conflict", "lost", "discarded")
UNKNOWN_CLOCK = {"state": "unknown", "offset_ms": None, "uncertainty_ms": None, "source": None}

# Esquema de la cola (PRAGMA user_version: el mayor esquema escrito en ella). Una versión escribe QUEUE_SCHEMA y
# sabe leer el rango QUEUE_READS. Un cambio de formato va en tres releases: expandir (lee N y N+1, escribe N),
# luego escribir N+1 (sólo se instala sobre una que ya lo lee) y contraer (deja de leer N). Así la versión
# anterior a cada paso siempre sabe leer lo que hay en disco y sigue siendo destino de reversión.
QUEUE_SCHEMA = 1
QUEUE_READS = (1, 1)             # (mínimo, máximo), con QUEUE_SCHEMA dentro


def can_read(found: int, reads: tuple[int, int] | list[int] = QUEUE_READS) -> bool:
    """Si una versión con ese rango de lectura sabe abrir una cola de esquema `found` (0: no hay cola)."""
    return found == 0 or reads[0] <= found <= reads[1]


class QueueSchemaError(Exception):
    """La cola en disco tiene un esquema que esta versión no sabe leer."""


def queue_schema(path: str | os.PathLike) -> int:
    """Esquema de una cola existente sin abrirla para escribir (0: no existe)."""
    if not os.path.exists(path):
        return 0
    db = sqlite3.connect(f"file:{os.fspath(path)}?mode=ro", uri=True)
    try:
        return db.execute("PRAGMA user_version").fetchone()[0] or QUEUE_READS[0]
    finally:
        db.close()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS counters (boot_id TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL,
                                     PRIMARY KEY (boot_id, name));   -- por arranque (diseño §9)
CREATE TABLE IF NOT EXISTS boots (boot_id TEXT PRIMARY KEY, started_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS queue (
  pk INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL,
  raw BLOB NOT NULL,
  size INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',   -- queued | rejected | conflict
  reason TEXT
);
"""


def rfc3339(t: datetime) -> str:
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + (f".{t.microsecond:06d}" if t.microsecond else "") + "Z"


class Agent:
    def __init__(self, path: str, tenant_id: str, sensor_id: str,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 clock_info: Callable[[], dict[str, Any]] = lambda: dict(UNKNOWN_CLOCK),
                 max_queue_bytes: int = MAX_QUEUE_BYTES, producer: Optional[dict[str, str]] = None):
        self.tenant_id, self.sensor_id = tenant_id, sensor_id
        self.now, self.clock_info = now, clock_info
        self.max_queue_bytes = max_queue_bytes
        self.reserve = min(64 * 1024, max_queue_bytes // 4)   # hueco para la incidencia de cola llena
        self.producer = producer or PRODUCER
        self.lock = threading.Lock()
        self.loss_unknown = False
        self.full = False
        self.health: Optional[Callable[[], dict[str, Any]]] = None   # salud de plugins para el latido
        found = queue_schema(path)
        if not can_read(found):
            raise QueueSchemaError(f"queue_schema:{found}")
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(_SCHEMA)
        self.db.execute(f"PRAGMA user_version={max(found, QUEUE_SCHEMA)}")
        self.boot_id = str(uuid.uuid4())
        self.seq = 0
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("INSERT INTO boots VALUES (?, ?)", (self.boot_id, rfc3339(self.now())))
            self.db.executemany("INSERT INTO counters VALUES (?, ?, 0)", [(self.boot_id, c) for c in COUNTERS])

    # -- escritura ---------------------------------------------------------------------------
    def emit(self, kind: str, data: dict[str, Any], session_id: Optional[str],
             parent_event_id: Optional[str] = None, producer: Optional[dict[str, str]] = None) -> Optional[str]:
        """Encola un registro minimizado. Devuelve su event_id, o None si se perdió o descartó.
        `producer` sustituye productor y versión de la procedencia, p. ej. para el plugin de un paquete."""
        raw = contract.original(kind, data)
        with self.lock:
            self.seq += 1
            env = {"schema_version": contract.SCHEMA_VERSION, "event_id": str(uuid.uuid4()),
                   "tenant_id": self.tenant_id, "sensor_id": self.sensor_id, "boot_id": self.boot_id,
                   "sequence": self.seq, "session_id": session_id, "parent_event_id": parent_event_id,
                   "kind": kind, "observed_at": rfc3339(self.now()), "clock": self.clock_info(),
                   "provenance": dict(self.producer) | (producer or {}), "raw_sha256": hashlib.sha256(raw).hexdigest()}
            try:
                return self._store(env, raw)
            except sqlite3.Error:
                self.loss_unknown = True   # ni siquiera el contador: magnitud desconocida
                return None

    def _store(self, env: dict[str, Any], raw: bytes) -> Optional[str]:
        envelope = json.dumps(env, separators=(",", ":"))
        size = len(envelope) + len(raw)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._bump("produced")
            if len(raw) > MAX_ITEM:
                self._bump("discarded")
                return None
            used = self._held_bytes()   # lo apartado (rechazado, conflicto) también ocupa disco
            if used + size > self.max_queue_bytes - self.reserve:
                self._bump("lost")
                opened = not self.full and self._insert_incident(used)
            else:
                opened = None
                self.db.execute("INSERT INTO queue (event_id, envelope, raw, size) VALUES (?, ?, ?, ?)",
                                (env["event_id"], envelope, raw, size))
        # Sólo tras el commit: si la transacción se deshace, el estado de cola llena no cambia.
        if opened is None:
            self.full = False
            return env["event_id"]
        self.full = self.full or opened
        return None

    def _insert_incident(self, used: int) -> bool:
        """Incidencia de cola llena en el espacio reservado (misma transacción que la pérdida).
        Cuenta como producida. Si ni la reserva alcanza, no se escribe: la pérdida ya está contada."""
        self.seq += 1
        raw = contract.original("sensor.lifecycle", {"event": "queue_full", "queued_bytes": used,
                                                     "limit_bytes": self.max_queue_bytes})
        env = {"schema_version": contract.SCHEMA_VERSION, "event_id": str(uuid.uuid4()),
               "tenant_id": self.tenant_id, "sensor_id": self.sensor_id, "boot_id": self.boot_id,
               "sequence": self.seq, "session_id": None, "parent_event_id": None,
               "kind": "sensor.lifecycle", "observed_at": rfc3339(self.now()), "clock": self.clock_info(),
               "provenance": dict(self.producer), "raw_sha256": hashlib.sha256(raw).hexdigest()}
        envelope = json.dumps(env, separators=(",", ":"))
        size = len(envelope) + len(raw)
        self._bump("produced")
        if used + size > self.max_queue_bytes:
            self._bump("lost")
            return False
        self.db.execute("INSERT INTO queue (event_id, envelope, raw, size) VALUES (?, ?, ?, ?)",
                        (env["event_id"], envelope, raw, size))
        return True

    def heartbeat(self) -> Optional[str]:
        self.expire_held()
        s = self.state()
        data = {"period_s": HEARTBEAT_S, **{k: s[k] for k in (*COUNTERS, "queued", "queued_bytes", "lost_unknown")}}
        if self.health is not None:
            data["plugins"] = self.health()
        return self.emit("sensor.heartbeat", data, None)

    def discard(self) -> None:
        """Un registro producido que la política (cuota) no deja entrar: se cuenta, no se encola."""
        with self.lock:
            try:
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    self._bump("produced")
                    self._bump("discarded")
            except sqlite3.Error:
                self.loss_unknown = True

    def start_heartbeat(self) -> threading.Event:
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(HEARTBEAT_S):
                self.heartbeat()
        threading.Thread(target=loop, daemon=True, name="heartbeat").start()
        return stop

    def start_delivery(self, post: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
                       idle_s: float = 1.0, backoff_s: float = 5.0) -> threading.Event:
        """Entrega en segundo plano: lote tras lote mientras haya cola; ante un fallo de transporte
        espera y reintenta los mismos bytes. Nada se pierde aquí: lo pendiente sigue en la cola."""
        stop = threading.Event()

        def loop() -> None:
            while not stop.is_set():
                try:
                    sent = self.deliver(post)
                except Exception as e:   # transporte o colector: reintentar más tarde
                    log.warning("entrega fallida, se reintenta: %s", type(e).__name__)
                    stop.wait(backoff_s)
                    continue
                if not sent:
                    stop.wait(idle_s)
        threading.Thread(target=loop, daemon=True, name="delivery").start()
        return stop

    # -- envío -------------------------------------------------------------------------------
    def batch(self, max_items: int = MAX_ITEMS, max_bytes: int = MAX_BATCH_BYTES) -> list[dict[str, Any]]:
        """Siguiente lote pendiente, en orden de encolado, con los bytes originales en base64."""
        out, total = [], 0
        with self.lock:
            rows = self.db.execute("SELECT envelope, raw FROM queue WHERE status='queued' ORDER BY pk LIMIT ?",
                                   (max_items,)).fetchall()
        for envelope, raw in rows:
            item = json.loads(envelope) | {"raw": base64.b64encode(raw).decode()}
            n = len(json.dumps(item, separators=(",", ":")))
            if out and total + n > max_bytes:
                break
            out.append(item)
            total += n
        return out

    def deliver(self, post: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> list[dict[str, Any]]:
        """Envía el siguiente lote y aplica el resultado por ítem. Un fallo de transporte deja la cola igual."""
        items = self.batch()
        if not items:
            return []
        results = post(items)
        self.settle(results)
        return results

    def settle(self, results: list[dict[str, Any]]) -> None:
        """Aplica el resultado por ítem del colector: accepted/duplicate liberan el ítem con su recibo,
        rejected y conflict lo apartan con su motivo, retry lo deja en cola."""
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for r in results:
                res, eid = r.get("result"), r.get("event_id")
                if res in ("accepted", "duplicate"):
                    if self.db.execute("DELETE FROM queue WHERE event_id=? AND status='queued'", (eid,)).rowcount:
                        self._bump("acked" if res == "accepted" else "duplicate")
                elif res in ("rejected", "conflict"):
                    if self.db.execute("UPDATE queue SET status=?, reason=? WHERE event_id=? AND status='queued'",
                                       (res, str(r.get("reason", ""))[:64], eid)).rowcount:
                        self._bump(res)

    def expire_held(self) -> int:
        """Lo apartado (rechazado, conflicto) guarda el original: caduca con su plazo, 7 d desde la
        observación (diseño §10). Lo pendiente no caduca aquí: o se entrega o cuenta como pérdida."""
        limit = rfc3339(self.now() - HELD_TTL)
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            return self.db.execute("""DELETE FROM queue WHERE status IN ('rejected', 'conflict')
                                      AND julianday(json_extract(envelope, '$.observed_at')) < julianday(?)""",
                                   (limit,)).rowcount

    # -- estado ------------------------------------------------------------------------------
    def state(self) -> dict[str, Any]:
        with self.lock:
            c = dict(self.db.execute("SELECT name, value FROM counters WHERE boot_id=?", (self.boot_id,)))
            queued = self.db.execute("SELECT count(*) FROM queue WHERE status='queued'").fetchone()[0]
            used = self._queued_bytes()
            held = self.db.execute("SELECT count(*) FROM queue WHERE status<>'queued'").fetchone()[0]
        return {**c, "queued": queued, "held": held, "queued_bytes": used, "lost_unknown": self.loss_unknown,
                "boot_id": self.boot_id, "sequence": self.seq}

    def _bump(self, name: str) -> None:
        self.db.execute("UPDATE counters SET value = value + 1 WHERE boot_id=? AND name=?", (self.boot_id, name))

    def _held_bytes(self) -> int:
        return self.db.execute("SELECT coalesce(sum(size), 0) FROM queue").fetchone()[0]

    def _queued_bytes(self) -> int:
        return self.db.execute("SELECT coalesce(sum(size), 0) FROM queue WHERE status='queued'").fetchone()[0]


def on_encrypted_volume(path: str, proc: str = "/proc/self/mountinfo", sys_block: str = "/sys/block") -> bool:
    """True si el directorio de la cola está en un dispositivo dm-crypt (LUKS)."""
    target = os.path.realpath(path)
    best, dev = "", None
    for line in Path(proc).read_text().splitlines():
        f = line.split()
        mnt, major_minor = f[4], f[2]
        if (target == mnt or target.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best):
            best, dev = mnt, major_minor
    if dev is None:
        return False
    for blk in Path(sys_block).glob("dm-*"):
        try:
            if (blk / "dev").read_text().strip() == dev:
                return (blk / "dm" / "uuid").read_text().startswith("CRYPT-")
        except OSError:
            continue
    return False
