"""Escritor de eventos JSON Lines.

- Un evento por línea, UTF-8, flush inmediato (StreamHandler vacía el buffer en cada emit).
- RotatingFileHandler (por defecto 50 MB x 5 ficheros).
- Escritura en un hilo aparte (QueueHandler + QueueListener) para no bloquear el bucle de eventos.
- Un fallo de logging NUNCA tumba la app: se informa por stderr y se sigue.
- Lo que se pierde (cola llena o error de escritura) se cuenta por event_type y se declara en un registro de pérdidas
  aparte (<nombre>.loss.jsonl, fuera del glob web.jsonl* del pipeline): alerta acumulada como mucho
  1/s y una final al cerrar. Escritas + perdidas declaradas = registradas.
- Si el proceso anterior murió sin cerrar (kill, OOM) o su cierre falló, lo que tenía en cola se perdió en
  cantidad desconocida: queda la marca <registro>.running y el siguiente arranque lo declara con
  magnitude = "unknown" en vez de callarlo. Cada alerta sale también por stderr (log del contenedor).
- Si no se puede abrir el fichero (permisos, volumen ausente...) se cae a stderr.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import os
import queue
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any


def _warn(msg: str) -> None:
    try:
        print(f"[event_logger] {msg}", file=sys.stderr, flush=True)
    except Exception:  # pragma: no cover - ni stderr debe tumbar la app
        pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _LossLedger:
    """Cuenta los eventos perdidos por motivo y event_type y los declara en un fichero aparte."""

    ALERTS = {"queue_full": "saturation", "write_error": "write_error", "serialize_error": "serialize_error"}

    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.source = source
        self._lock = threading.Lock()
        self._lost: dict[str, dict[str, int]] = {}
        self._first: dict[str, str] = {}
        self._last: dict[str, str] = {}
        self._dirty: set[str] = set()
        self._last_write = 0.0

    @property
    def _running(self) -> str:
        """Marca de «en marcha»: existe desde open() hasta un close() limpio, sea cual sea el tamaño
        del registro (bajo presión crece una alerta por segundo)."""
        return self.path + ".running"

    def open(self) -> None:
        """Marca el arranque; si el último arranque no llegó a cerrar, declara pérdida desconocida."""
        records = []
        try:
            with open(self._running, encoding="utf-8") as fh:
                previous_start: str | None = fh.read().strip() or None
            unclean = True
        except FileNotFoundError:
            unclean = False
        except OSError as exc:  # no se puede saber: se declara desconocida antes que callarla
            _warn(f"no puedo leer {self._running!r} ({exc})")
            previous_start, unclean = None, True
        if unclean:
            records.append({
                "@timestamp": _utc_now(), "alert": "unclean_stop", "reason": "unclean_stop",
                "source": self.source, "magnitude": "unknown", "lost": None, "lost_by_event_type": None,
                "previous_start": previous_start,
            })
        start = _utc_now()
        records.append({"@timestamp": start, "lifecycle": "start", "source": self.source})
        self._append(records)
        try:
            with open(self._running, "w", encoding="utf-8") as fh:
                fh.write(start + "\n")
        except OSError as exc:
            _warn(f"no puedo crear {self._running!r} ({exc}): una caída no se detectará")

    def close(self, clean: bool = True) -> None:
        """clean=False: el cierre falló y pudo quedar algo sin escribir ni contar."""
        with self._lock:
            self._write_locked()
            complete = clean and not self._dirty  # la última cifra quedó escrita
        self._append([{"@timestamp": _utc_now(), "lifecycle": "stop", "source": self.source}])
        if complete:  # si no, el próximo arranque la declara de magnitud desconocida
            try:
                os.remove(self._running)
            except OSError:
                pass

    def note(self, reason: str, event_type: str | None) -> None:
        with self._lock:
            by_type = self._lost.setdefault(reason, {})
            kind = event_type or "unknown"
            by_type[kind] = by_type.get(kind, 0) + 1
            now = _utc_now()
            self._first.setdefault(reason, now)
            self._last[reason] = now
            self._dirty.add(reason)
            if time.monotonic() - self._last_write >= 1.0:
                self._write_locked()

    def _write_locked(self) -> None:
        self._last_write = time.monotonic()
        lines = []
        for reason in sorted(self._dirty):
            by_type = self._lost[reason]
            # También al log del contenedor: un fichero que nadie vigila no es una alerta.
            _warn(f"ALERTA {self.ALERTS.get(reason, reason)}: {sum(by_type.values())} eventos perdidos "
                  f"desde el arranque {dict(sorted(by_type.items()))} (detalle en {self.path})")
            lines.append(json.dumps({
                "@timestamp": _utc_now(),
                "alert": self.ALERTS.get(reason, reason),
                "reason": reason,
                "source": self.source,
                "magnitude": "exact",
                "lost": sum(by_type.values()),
                "lost_by_event_type": dict(sorted(by_type.items())),
                "first_lost_at": self._first[reason],
                "last_lost_at": self._last[reason],
            }, separators=(",", ":")))
        if lines and self._append_lines(lines):
            self._dirty.clear()

    def _append(self, records: list[dict[str, Any]]) -> None:
        self._append_lines([json.dumps(r, separators=(",", ":")) for r in records])

    def _append_lines(self, lines: list[str]) -> bool:
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            return True
        except OSError as exc:
            _warn(f"no puedo escribir el registro de pérdidas {self.path!r} ({exc}): {lines[-1]}")
            return False


class _SafeQueueHandler(logging.handlers.QueueHandler):
    """QueueHandler acotado: si la cola se llena descarta el evento y lo declara en el registro de pérdidas."""

    def __init__(self, q: "queue.Queue[Any]", ledger: _LossLedger) -> None:
        super().__init__(q)
        self.ledger = ledger

    def enqueue(self, record: logging.LogRecord) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self.ledger.note("queue_full", getattr(record, "hp_event_type", None))


class _DrainingQueueListener(logging.handlers.QueueListener):
    """Al parar espera hueco para el centinela: con la cola llena, put_nowait fallaría y close()
    dejaría sin escribir lo encolado y sin declarar lo perdido. El propio hilo vacía la cola; si ese
    hilo hubiera muerto, el plazo evita que close() se cuelgue (y lo pendiente queda de magnitud desconocida)."""

    def enqueue_sentinel(self) -> None:
        self.queue.put(self._sentinel, timeout=30)


class EventLogger:
    def __init__(
        self,
        path: str,
        max_bytes: int = 50 * 1024 * 1024,
        backups: int = 5,
        use_queue: bool = True,
        queue_size: int = 10000,
        loss_path: str | None = None,
    ) -> None:
        self.path = path
        self._listener: logging.handlers.QueueListener | None = None
        # Logger independiente (fuera del registro global) para que cada instancia sea aislada.
        self._log = logging.Logger(f"hp-web-events-{id(self)}", level=logging.INFO)
        self._log.propagate = False
        stem = os.path.basename(path).split(".", 1)[0] or "events"
        self.loss_path = loss_path or os.path.join(os.path.dirname(path), f"{stem}.loss.jsonl")
        self._ledger = _LossLedger(self.loss_path, os.path.basename(path))
        self._ledger.open()

        target = self._make_target(path, max_bytes, backups)
        # Un evento que no llega al fichero (disco lleno, E/S) queda declarado como perdido.
        target.handleError = lambda record: self._ledger.note(  # type: ignore[method-assign]
            "write_error", getattr(record, "hp_event_type", None))
        if use_queue:
            q: "queue.Queue[Any]" = queue.Queue(maxsize=queue_size)
            self._log.addHandler(_SafeQueueHandler(q, self._ledger))
            self._listener = _DrainingQueueListener(q, target)
            self._listener.start()
            self._target = target
        else:
            self._log.addHandler(target)
            self._target = target

    @staticmethod
    def _make_target(path: str, max_bytes: int, backups: int) -> logging.Handler:
        handler: logging.Handler
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"
            )
        except OSError as exc:
            _warn(f"no puedo abrir {path!r} ({exc}); los eventos irán a stderr")
            handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        return handler

    def log(self, event: dict[str, Any]) -> None:
        """Serializa y encola el evento. No lanza nunca excepciones."""
        kind = event.get("event_type") if isinstance(event, dict) else None
        try:
            line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception as exc:
            _warn(f"no se pudo serializar un evento: {exc!r}")
            self._ledger.note("serialize_error", kind)
            return
        try:
            self._log.info(line, extra={"hp_event_type": kind})
        except Exception as exc:
            _warn(f"no se pudo registrar un evento: {exc!r}")

    def close(self) -> None:
        """Vacía la cola pendiente y cierra el fichero."""
        clean = False
        try:
            if self._listener is not None:
                self._listener.stop()
                self._listener = None
            for handler in list(self._log.handlers):
                self._log.removeHandler(handler)
                handler.close()
            self._target.close()
            clean = True
        except Exception as exc:  # pragma: no cover
            _warn(f"error al cerrar: {exc!r}")
        finally:
            self._ledger.close(clean)  # lo perdido se declara aunque el cierre falle
