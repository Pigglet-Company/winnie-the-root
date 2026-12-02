"""Tope de conexiones simultáneas para los servidores de un hilo por conexión (listener, buzón y gestión)."""
from __future__ import annotations

import logging
import threading

log = logging.getLogger("winnie.serving")


class Bounded:
    """Mezclar antes de ThreadingMixIn: por encima de `max_connections` la conexión se cierra sin crear hilo.

    Sin tope, un cliente que abre conexiones y no habla agota hilos y memoria del proceso."""
    max_connections = 64

    def __init__(self, *args, **kwargs):
        self._busy = 0
        self._busy_lock = threading.Lock()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        with self._busy_lock:
            full = self._busy >= self.max_connections
            if not full:
                self._busy += 1
        if full:
            log.warning("conexión rechazada: %d simultáneas", self.max_connections)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release()

    def _release(self):
        with self._busy_lock:
            self._busy -= 1
