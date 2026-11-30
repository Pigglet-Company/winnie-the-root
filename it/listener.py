#!/usr/bin/env python3
"""Listener HTTP mínimo del piloto IT (H01; diseño §9, «Frontera de persistencia»).

Señuelo separado de la intranet académica. Responde siempre 401 con desafío Basic: ninguna
credencial se acepta. Aplica límites antes de leer (cabecera, cuerpo declarado, chunked) y
minimiza antes de emitir: el registro es un esquema cerrado de clase, resultado, sesión técnica y
perfil. Nunca salen ruta, consulta, cabeceras, cuerpo ni credenciales, ni al sink ni a los logs.

Una conexión TCP es una sesión técnica; keep-alive la conserva. Con credencial, la petición
genera dos hechos: protocol.request y auth.result enlazado como hijo. Sin credencial, sólo el
primero: un probe no activa la regla de presentación.

    python3 it/listener.py --port 8443 --cert c.pem --key k.pem --queue /var/lib/winnie/queue.db
"""
from __future__ import annotations

import argparse
import logging
import socketserver
import ssl
import uuid
from typing import Callable, Optional

from serving import Bounded

MAX_HEADER = 8 * 1024        # cabecera completa
MAX_BODY = 64 * 1024         # cuerpo declarado; se descarta sin conservarlo
MAX_HEADERS = 64
IDLE_TIMEOUT_S = 10
PROFILE = "it-minimo"
METHODS = {"GET": "read", "HEAD": "read", "OPTIONS": "read", "POST": "write", "PUT": "write",
           "PATCH": "write", "DELETE": "write"}
REASONS = {401: "Unauthorized", 400: "Bad Request", 411: "Length Required", 413: "Content Too Large",
           431: "Request Header Fields Too Large"}

Emit = Callable[..., Optional[str]]   # emit(kind, data, session_id, parent_event_id=None) -> event_id o None si se perdió
log = logging.getLogger("winnie.it.listener")


# Quién cerró la conexión, según la causa observada; un error de red no lo deja saber.
CLOSED_BY = {"client_close": "client", "idle_timeout": "listener", "refused": "listener",
             "connection_error": "unknown"}


class _Refused(Exception):
    def __init__(self, status: int, outcome: str):
        self.status, self.outcome = status, outcome


class Handler(socketserver.StreamRequestHandler):
    timeout = IDLE_TIMEOUT_S
    emit: Emit

    def handle(self) -> None:
        """Una conexión es una sesión técnica: se registra al abrirse y su cierre sólo si se observa.
        Una conexión que sigue abierta, o un sensor que cae, no deja cierre: «sin cierre observado»."""
        session = str(uuid.uuid4())
        tls = isinstance(self.request, ssl.SSLSocket)
        self.start = self.emit("network.connection.start", {
            "src": _endpoint(self.client_address), "dst": _endpoint(self.request.getsockname()),
            "interface": self.server.interface, "transport": "tls" if tls else "tcp"}, session)
        self.end_reason, self.bytes_in, self.bytes_out = "client_close", 0, 0
        try:
            while self.one_request(session):
                pass
        except TimeoutError:
            self.end_reason = "idle_timeout"
        except (ConnectionError, ssl.SSLError):
            self.end_reason = "connection_error"
        self.emit("network.connection.end", {"reason": self.end_reason, "closed_by": CLOSED_BY[self.end_reason],
                                             "bytes_in": self.bytes_in, "bytes_out": self.bytes_out},
                  session, self.start)

    def read_head(self) -> Optional[tuple[str, dict[str, str]]]:
        budget, lines = MAX_HEADER, []
        while True:
            line = self.rfile.readline(budget + 1)
            self.bytes_in += len(line)
            if not line:
                if lines:
                    raise _Refused(400, "malformed")
                return None
            budget -= len(line)
            if budget < 0 or len(lines) > MAX_HEADERS:
                raise _Refused(431, "headers_too_large")
            if line in (b"\r\n", b"\n"):
                break
            lines.append(line)
        if not lines:
            raise _Refused(400, "malformed")
        parts = lines[0].split()
        if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
            raise _Refused(400, "malformed")
        headers: dict[str, str] = {}
        for raw in lines[1:]:
            name, sep, value = raw.decode("latin-1").partition(":")
            if not sep:
                raise _Refused(400, "malformed")
            headers[name.strip().lower()] = value.strip()
        return parts[0].decode("latin-1"), headers

    def one_request(self, session: str) -> bool:
        try:
            head = self.read_head()
            if head is None:
                return False
            method, headers = head
            if "transfer-encoding" in headers:
                raise _Refused(411, "unsupported_body")
            length = headers.get("content-length", "0")
            if not length.isdigit():
                raise _Refused(400, "malformed")
            if int(length) > MAX_BODY:
                raise _Refused(413, "too_large")
            self.bytes_in += len(self.rfile.read(int(length)))   # descartado: el perfil mínimo no conserva cuerpos
        except _Refused as r:
            self.emit("protocol.request", {"class": "unknown", "credential": "unknown", "outcome": r.outcome,
                                           "status": r.status, "profile": PROFILE}, session, self.start)
            self.end_reason = "refused"
            self.respond(r.status, close=True)
            return False
        cred = "present" if headers.get("authorization", "").lower().startswith("basic ") else (
            "other" if "authorization" in headers else "absent")
        req = self.emit("protocol.request", {"class": METHODS.get(method, "other"), "credential": cred,
                                             "outcome": "challenged", "status": 401, "profile": PROFILE}, session, self.start)
        if cred == "present":
            self.emit("auth.result", {"method": "basic", "outcome": "failed", "status": 401}, session, req)
        close = headers.get("connection", "").lower() == "close"
        self.respond(401, close=close)
        return not close

    def respond(self, status: int, close: bool) -> None:
        body = b"Unauthorized\n" if status == 401 else b""
        head = [f"HTTP/1.1 {status} {REASONS[status]}", f"Content-Length: {len(body)}",
                "Content-Type: text/plain; charset=utf-8"]
        if status == 401:
            head.append('WWW-Authenticate: Basic realm="intranet", charset="UTF-8"')
        if close:
            head.append("Connection: close")
        out = ("\r\n".join(head) + "\r\n\r\n").encode() + body
        self.wfile.write(out)
        self.bytes_out += len(out)
        self.wfile.flush()


class Server(Bounded, socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, tls: Optional[ssl.SSLContext], interface: Optional[str] = None):
        self.tls, self.interface = tls, interface
        super().__init__(addr, handler)

    def get_request(self):
        sock, addr = super().get_request()
        if self.tls is not None:
            sock.settimeout(IDLE_TIMEOUT_S)
            # Handshake diferido al hilo de la conexión: un cliente lento no bloquea la aceptación.
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def finish_request(self, request, client_address):
        if self.tls is not None:
            request.do_handshake()
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        # Sin traceback: podría arrastrar bytes del cliente al log.
        log.warning("conexión terminada con error")


def _endpoint(addr: tuple) -> str:
    host, port = addr[0], addr[1]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def serve(host: str, port: int, emit: Emit, tls: Optional[ssl.SSLContext] = None,
          interface: Optional[str] = None) -> Server:
    handler = type("BoundHandler", (Handler,), {"emit": staticmethod(emit)})
    return Server((host, port), handler, tls, interface)


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--interface", help="nombre de la interfaz señuelo, para la procedencia (p. ej. decoy0)")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--queue", required=True, help="cola SQLite del agente (en volumen cifrado)")
    ap.add_argument("--tenant", required=True, help="tenant declarado; el colector lo coteja con el certificado")
    ap.add_argument("--sensor", required=True, help="sensor declarado; el colector lo coteja con el certificado")
    ap.add_argument("--collector", help="URL del colector (https://…); sin ella la cola sólo se acumula")
    ap.add_argument("--sensor-dir", help="directorio con la clave y el certificado de alta (enroll.py)")
    ap.add_argument("--allow-unencrypted-queue", action="store_true",
                    help="sólo laboratorio y pruebas: acepta la cola fuera de un volumen dm-crypt")
    a = ap.parse_args()
    if bool(a.collector) != bool(a.sensor_dir):
        ap.error("--collector y --sensor-dir van juntos")
    if a.host not in ("127.0.0.1", "::1") and not (a.cert and a.key):
        ap.error("fuera de loopback el listener exige TLS (--cert y --key)")
    from agent import Agent, on_encrypted_volume
    if not (a.allow_unencrypted_queue or on_encrypted_volume(a.queue)):
        ap.error(f"la cola {a.queue} no está en un volumen cifrado (dm-crypt)")
    agent = Agent(a.queue, tenant_id=a.tenant, sensor_id=a.sensor)
    agent.start_heartbeat()
    if a.collector:
        from enroll import sender
        agent.start_delivery(sender(a.collector, a.sensor_dir))
    srv = serve(a.host, a.port, agent.emit, tls_context(a.cert, a.key) if a.cert else None, a.interface)
    log.info("escuchando en %s:%d perfil=%s", a.host, a.port, PROFILE)
    srv.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    main()
