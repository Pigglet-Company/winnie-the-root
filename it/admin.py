#!/usr/bin/env python3
"""API de gestión del piloto IT (H02; diseño §9 «Salud y control», §10 pantallas y permisos).

Servidor distinto del buzón de sensores (collector.py): otra dirección y otro puerto, que el perfil de red
no publica hacia la red de sensores. Autentica con un token OIDC del IdP del cliente (Authorization:
Bearer; sin cookies, así que no hay CSRF que proteger). El tenant sale siempre del token, nunca de la
petición. Un objeto de otro tenant responde igual que uno inexistente. Escribir exige MFA reciente.
Cada acción, permitida o denegada, queda en el rastro de administración.

    python3 it/admin.py --dsn … --jwks jwks.json --issuer https://idp --audience winnie-admin \\
        --tls-cert admin.crt --tls-key admin.key --pin <sha256 del colector> --port 9444
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import view
from oidc import AuthError, Verifier
from store import Store

log = logging.getLogger("winnie.it.admin")

MFA_MAX_AGE_S = 900          # «MFA reciente» para escribir
MFA_METHODS = {"mfa"}        # RFC 8176: el IdP declara la autenticación multifactor en amr
MAX_BODY = 16 * 1024
SENSOR_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

# Roles del IdP → permisos (diseño §10). Revocar es un permiso aparte del de configurar.
ROLES = {
    "operator": {"fleet.read"},
    "responder": {"fleet.read", "fleet.revoke"},
    "admin": {"fleet.read", "fleet.write"},
    "analyst": {"events.read"},
}


class Denied(Exception):
    def __init__(self, status: int, error: str):
        super().__init__(error)
        self.status, self.error = status, error


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10
    store: Store
    verifier: Verifier
    pin: str

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def reply(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # -- autenticación y autorización -----------------------------------------------------------
    def session(self) -> dict[str, Any]:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise Denied(401, "unauthenticated")
        try:
            claims = self.verifier.verify(auth[7:].strip())
        except AuthError:
            raise Denied(401, "unauthenticated") from None
        tenant = claims.get("tenant")
        if not isinstance(tenant, str) or not tenant:
            raise Denied(403, "no_tenant")
        roles = claims.get("roles") if isinstance(claims.get("roles"), list) else []
        perms = set().union(*(ROLES.get(r, set()) for r in roles if isinstance(r, str)))
        amr = claims.get("amr") if isinstance(claims.get("amr"), list) else []
        return {"actor": claims["sub"], "tenant": tenant, "perms": perms,
                "mfa": {"amr": amr, "auth_time": claims.get("auth_time")}}

    @staticmethod
    def need(s: dict[str, Any], perm: str, write: bool = False) -> None:
        if perm not in s["perms"]:
            raise Denied(403, "forbidden")
        if write:
            at = s["mfa"]["auth_time"]
            if not (MFA_METHODS & set(s["mfa"]["amr"]) and isinstance(at, (int, float))
                    and time.time() - at <= MFA_MAX_AGE_S):
                raise Denied(403, "mfa_required")

    def body(self) -> dict[str, Any]:
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit() or int(length) > MAX_BODY:
            raise Denied(413, "too_large")
        try:
            data = json.loads(self.rfile.read(int(length)) or b"{}")
        except ValueError:
            raise Denied(400, "malformed") from None
        if not isinstance(data, dict):
            raise Denied(400, "malformed")
        return data

    def sensor(self, s: dict[str, Any], sensor_id: str) -> dict[str, Any]:
        """El sensor dentro del tenant de la sesión; ajeno o inexistente responden lo mismo."""
        found = [x for x in view.sensors(self.store, s["tenant"]) if x["sensor_id"] == sensor_id]
        if not found:
            raise Denied(404, "not_found")
        return found[0]

    # -- rutas -------------------------------------------------------------------------------------
    ROUTES = [
        ("GET", re.compile(r"/api/v1/sensors"), "fleet.list"),
        ("GET", re.compile(r"/api/v1/sensors/([^/]+)"), "fleet.get"),
        ("POST", re.compile(r"/api/v1/sensors/([^/]+)/revoke"), "sensor.revoke"),
        ("POST", re.compile(r"/api/v1/enrolments"), "enrolment.create"),
        ("GET", re.compile(r"/api/v1/alerts"), "alerts.list"),
        ("GET", re.compile(r"/api/v1/sensors/([^/]+)/events"), "events.list"),
    ]

    def dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        for m, rx, op in self.ROUTES:
            match = rx.fullmatch(path)
            if m == method and match:
                break
        else:
            self.reply(404, {"error": "not_found"})
            return
        target = match.group(1) if match.groups() else None
        s = None
        try:
            s = self.session()
            status, obj = getattr(self, op.replace(".", "_"))(s, target)
        except Denied as d:
            status, obj = d.status, {"error": d.error}
        if s is not None and op in WRITES:
            self.store.record_admin_action(s["tenant"], s["actor"], op, target, s["mfa"],
                                           "allowed" if status < 400 else "denied", obj.get("error"))
        self.reply(status, obj)

    def do_GET(self) -> None:
        self.dispatch("GET")

    def do_POST(self) -> None:
        self.dispatch("POST")

    def fleet_list(self, s, _):
        self.need(s, "fleet.read")
        return 200, {"sensors": view.sensors(self.store, s["tenant"])}

    def fleet_get(self, s, sensor_id):
        self.need(s, "fleet.read")
        return 200, self.sensor(s, sensor_id)

    def sensor_revoke(self, s, sensor_id):
        self.need(s, "fleet.revoke", write=True)
        self.sensor(s, sensor_id)
        n = self.store.revoke(s["tenant"], sensor_id)
        log.info("revocación %s/%s por %s", s["tenant"], sensor_id, s["actor"])
        return 200, {"revoked_certificates": n}

    def enrolment_create(self, s, _):
        self.need(s, "fleet.write", write=True)
        sensor_id = self.body().get("sensor_id")
        if not isinstance(sensor_id, str) or not SENSOR_ID.fullmatch(sensor_id):
            raise Denied(400, "invalid_sensor_id")
        return 201, {"tenant_id": s["tenant"], "sensor_id": sensor_id, "pin_sha256": self.pin,
                     "token": self.store.create_token(s["tenant"], sensor_id)}

    def alerts_list(self, s, _):
        self.need(s, "events.read")
        return 200, {"alerts": view.alerts(self.store, s["tenant"])}

    def events_list(self, s, sensor_id):
        self.need(s, "events.read")
        self.sensor(s, sensor_id)
        return 200, {"events": view.events(self.store, s["tenant"], sensor_id)}


WRITES = {"sensor.revoke", "enrolment.create"}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], handler: type, tls: ssl.SSLContext | None):
        self.tls = tls
        super().__init__(addr, handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        if self.tls is not None:
            sock = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def finish_request(self, request, client_address):
        if self.tls is not None:
            request.do_handshake()
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        log.warning("gestión: error en una conexión")


def serve(host: str, port: int, store: Store, verifier: Verifier, pin: str,
          tls: ssl.SSLContext | None = None) -> Server:
    handler = type("BoundAdminHandler", (Handler,), {"store": store, "verifier": verifier, "pin": pin})
    return Server((host, port), handler, tls)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--jwks", required=True, help="JWKS del IdP (fichero JSON)")
    ap.add_argument("--issuer", required=True)
    ap.add_argument("--audience", required=True)
    ap.add_argument("--pin", required=True, help="huella del colector que se entrega con cada alta")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9444)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    a = ap.parse_args()
    if not (a.tls_cert and a.tls_key) and a.host not in ("127.0.0.1", "::1"):
        ap.error("fuera de loopback la API de gestión exige --tls-cert y --tls-key")
    tls = None
    if a.tls_cert and a.tls_key:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(a.tls_cert, a.tls_key)
    from store import new_signing_key   # la API no firma recibos; Store lo pide para ingerir
    st = Store(a.dsn, "admin", new_signing_key())
    st.migrate()
    with open(a.jwks) as f:
        verifier = Verifier(json.load(f), issuer=a.issuer, audience=a.audience)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    serve(a.host, a.port, st, verifier, a.pin, tls).serve_forever()


if __name__ == "__main__":
    main()
