#!/usr/bin/env python3
"""Plugin banner (ABI 1): saluda con una línea fija y espera a que el cliente cierre.

Segundo protocolo de prueba del contrato de plugin. Sólo usa la biblioteca estándar y no importa nada del
núcleo: registra la conexión al abrirse y su cierre observado, con bytes y causa; nunca lo que el cliente envía.
"""
import argparse
import json
import os
import socket
import socketserver
import sys
import threading
import time
import uuid

GREETING = b"220 servicio listo\r\n"
IDLE_TIMEOUT_S = 30
MAX_IN = 4096
CLOSED_BY = {"client_close": "client", "idle_timeout": "listener", "too_large": "listener",
             "connection_error": "unknown"}
out_lock = threading.Lock()


def send(msg):
    line = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
    try:
        with out_lock:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    except OSError:   # sin supervisor que lea: el plugin no sigue solo
        os._exit(0)


def emit(kind, data, session, parent=None):
    ref = str(uuid.uuid4())
    send({"kind": kind, "data": data, "session": session, "parent": parent, "ref": ref})
    return ref


def endpoint(addr):
    return f"[{addr[0]}]:{addr[1]}" if ":" in addr[0] else f"{addr[0]}:{addr[1]}"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        session = str(uuid.uuid4())
        start = emit("network.connection.start", {"src": endpoint(self.client_address),
                                                  "dst": endpoint(self.request.getsockname()),
                                                  "interface": None, "transport": "tcp"}, session)
        reason, bytes_in, bytes_out = "client_close", 0, 0
        self.request.settimeout(IDLE_TIMEOUT_S)
        try:
            self.request.sendall(GREETING)
            bytes_out = len(GREETING)
            while chunk := self.request.recv(1024):   # se cuenta y se descarta
                bytes_in += len(chunk)
                if bytes_in > MAX_IN:
                    reason = "too_large"
                    break
        except socket.timeout:
            reason = "idle_timeout"
        except OSError:
            reason = "connection_error"
        emit("network.connection.end", {"reason": reason, "closed_by": CLOSED_BY[reason],
                                        "bytes_in": bytes_in, "bytes_out": bytes_out}, session, start)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host, port):
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, port), Handler)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    srv = Server(a.host, a.port)

    def pulse():
        while True:
            send({"tick": 1})
            time.sleep(0.5)

    def orphan_guard():   # sin supervisor (stdin cerrado), el plugin no sigue solo
        sys.stdin.buffer.read()
        os._exit(0)

    threading.Thread(target=pulse, daemon=True).start()
    threading.Thread(target=orphan_guard, daemon=True).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
