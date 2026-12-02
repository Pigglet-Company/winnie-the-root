#!/usr/bin/env python3
"""API de gestión del piloto IT (H02; diseño §9 «Salud y control», §10 pantallas y permisos).

Servidor distinto del buzón de sensores (collector.py): otra dirección y otro puerto, que el perfil de red
no publica hacia la red de sensores. Autentica con un token OIDC del IdP del cliente (Authorization:
Bearer; sin cookies, así que no hay CSRF que proteger). El tenant sale siempre del token, nunca de la
petición. Un objeto de otro tenant responde igual que uno inexistente. Escribir exige MFA reciente.
Cada acción, permitida o denegada, queda en el rastro de administración.

    python3 it/admin.py --dsn … --jwks jwks.json --issuer https://idp --audience winnie-admin \\
        --tls-cert admin.crt --tls-key admin.key --pin <sha256 del colector> --port 9444 \\
        --journal-key gestion-registro.pem
"""
from __future__ import annotations

import argparse
import base64
import json
import logging
import re
import ssl
import time
from datetime import datetime
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import case
import evidence
import profile
import view
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from oidc import AuthError, Verifier
from serving import Bounded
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
    "analyst": {"events.read", "sessions.read", "graph.read", "case.write"},
    "original_reader": {"raw.read"},   # adicional al analista; sólo en los casos del claim raw_cases
    "custodian": {"events.read", "sessions.read", "graph.read", "raw.read", "export.create", "raw.export"},
    "monitor": {"network.report"},   # cuenta de servicio de la pasarela: informa contadores y nada más
}
SERVICE_PERMS = {"network.report"}   # las únicas que no piden sesión multifactor: no son de una persona


class Denied(Exception):
    def __init__(self, status: int, error: str, headers: dict[str, str] | None = None):
        super().__init__(error)
        self.status, self.error, self.headers = status, error, headers or {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10
    store: Store
    verifier: Verifier
    pin: str
    profile_key: Ed25519PrivateKey | None
    custodian_key: Ed25519PrivateKey | None   # firma los paquetes evidence/1; distinta de la de recibos
    receipt_key: Ed25519PublicKey | None      # pública de recibos del colector, para comprobarlos al sellar
    manifest: dict[str, Any]

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def reply(self, status: int, obj: Any, headers: dict[str, str] | None = None) -> None:
        headers = dict(headers or {})
        body = obj if isinstance(obj, bytes) else b"" if status == 204 else json.dumps(obj, default=str).encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        if "Content-Type" not in headers:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.headers.get("Content-Length", "0") != "0" and not getattr(self, "body_read", False):
            self.close_connection = True
        if self.close_connection:
            self.send_header("Connection", "close")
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
                "role": ",".join(sorted(r for r in roles if isinstance(r, str) and r in ROLES)),
                "raw_cases": {c for c in claims.get("raw_cases", []) if isinstance(c, str)}
                if isinstance(claims.get("raw_cases"), list) else set(),
                "mfa": {"amr": amr, "auth_time": claims.get("auth_time")}}

    @staticmethod
    def need(s: dict[str, Any], perm: str, write: bool = False) -> None:
        """Toda sesión humana es multifactor; escribir además la exige reciente."""
        if perm not in s["perms"]:
            raise Denied(403, "forbidden")
        if perm not in SERVICE_PERMS and not MFA_METHODS & set(s["mfa"]["amr"]):
            raise Denied(403, "mfa_required")
        if write:
            at = s["mfa"]["auth_time"]
            if not (isinstance(at, (int, float)) and time.time() - at <= MFA_MAX_AGE_S):
                raise Denied(403, "mfa_required")

    def body(self) -> dict[str, Any]:
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit() or int(length) > MAX_BODY:
            raise Denied(413, "too_large")
        try:
            raw = self.rfile.read(int(length))
            self.body_read = True
            data = json.loads(raw or b"{}")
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
        ("POST", re.compile(r"/api/v1/sensors/([^/]+)/network"), "network.report"),
        ("GET", re.compile(r"/api/v1/manifest"), "manifest.get"),
        ("POST", re.compile(r"/api/v1/cases"), "case.open"),
        ("GET", re.compile(r"/api/v1/cases/([^/]+)"), "case.get"),
        ("GET", re.compile(r"/api/v1/cases/([^/]+/events/[^/]+)"), "case.event"),
        ("POST", re.compile(r"/api/v1/cases/([^/]+/events/[^/]+)/original"), "case.original"),
        ("POST", re.compile(r"/api/v1/cases/([^/]+)/exports"), "case.export"),
        ("POST", re.compile(r"/api/v1/cases/([^/]+/exports/[^/]+)/delivery"), "case.deliver"),
        ("POST", re.compile(r"/api/v1/cases/([^/]+)/decisions"), "case.decide"),
        ("POST", re.compile(r"/api/v1/cases/([^/]+)/annotations"), "case.annotate"),
        ("GET", re.compile(r"/api/v1/sensors/([^/]+)/profile"), "profile.get"),
        ("PUT", re.compile(r"/api/v1/sensors/([^/]+)/profile"), "profile.write"),
        ("POST", re.compile(r"/api/v1/sensors/([^/]+)/profile/revert"), "profile.revert"),
    ]

    def dispatch(self, method: str) -> None:
        # Un cuerpo que no se llega a leer (petición denegada antes) se quedaría en la conexión y se
        # interpretaría como la siguiente petición: en ese caso, y con Transfer-Encoding, se cierra.
        self.body_read = False
        if "Transfer-Encoding" in self.headers:
            self.close_connection = True
            self.reply(411, {"error": "length_required"})
            return
        self.route(method)

    def route(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        for m, rx, op in self.ROUTES:
            match = rx.fullmatch(path)
            if m == method and match:
                break
        else:
            self.reply(404, {"error": "not_found"})
            return
        target = match.group(1) if match.groups() else None
        s, headers, self.refs = None, {}, (None, None)
        try:
            s = self.session()
            status, obj, *rest = getattr(self, op.replace(".", "_"))(s, target)
            headers = rest[0] if rest else {}
        except Denied as d:
            status, obj, headers = d.status, {"error": d.error}, d.headers
        except Exception:
            log.exception("fallo en %s", op)   # el detalle queda en el log del servidor, no en la respuesta
            status, obj, headers = 500, {"error": "internal"}, {}
        if s is not None and op in AUDITED:
            outcome = "allowed" if status < 400 else "failed" if status >= 500 else "denied"
            self.store.record_admin_action(s["tenant"], s["actor"], op, target, s["mfa"],
                                           outcome, obj.get("error") if isinstance(obj, dict) else None,
                                           *self.refs)
        self.reply(status, obj, headers)

    def do_GET(self) -> None:
        self.dispatch("GET")

    def do_POST(self) -> None:
        self.dispatch("POST")

    def do_PUT(self) -> None:
        self.dispatch("PUT")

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

    def network_report(self, s, sensor_id):
        self.need(s, "network.report")
        self.sensor(s, sensor_id)
        seen = self.body()
        counts = [seen.get("from_sensor"), seen.get("to_sensor")]
        dropped = seen.get("dropped")
        if not isinstance(dropped, dict) or len(dropped) > 16:
            raise Denied(400, "malformed")
        counts += list(dropped.values())
        if not all(isinstance(n, int) and not isinstance(n, bool) and 0 <= n < 2**63 for n in counts) or \
                not all(isinstance(k, str) and 0 < len(k) <= 64 for k in dropped):
            raise Denied(400, "malformed")
        self.store.record_network(s["tenant"], sensor_id, s["actor"], seen)
        return 204, None

    # -- caso (diseño §10, pantalla «Sesión» y «Grafo») ----------------------------------------------
    @staticmethod
    def case_call(fn, *args):
        try:
            return fn(*args)
        except case.CaseError as e:
            raise Denied(CASE_ERRORS.get(str(e), 422), str(e)) from None
        except evidence.EvidenceError as e:   # sin custodia anotada no hay lectura: 503, no 500
            raise Denied(EVIDENCE_ERRORS.get(str(e), 422), str(e)) from None

    def case_open(self, s, _):
        self.need(s, "case.write", write=True)
        b = self.body()
        try:
            cut = datetime.fromisoformat(b["cut"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            raise Denied(422, "invalid_cut") from None
        return 201, self.case_call(case.open_case, self.store, s["tenant"], b.get("case_id"), b.get("sensor_id"),
                                   cut, s["actor"])

    def case_get(self, s, case_id):
        """Pantalla «Sesión» con sessions.read; el grafo, además, con graph.read y events.read."""
        self.need(s, "sessions.read")
        q = parse_qs(self.path.partition("?")[2])
        inferred = q.get("inferred") == ["1"]
        graph = {"graph.read", "events.read"} <= s["perms"]
        if inferred or "budget" in q or "cursor" in q:
            self.need(s, "graph.read")
            self.need(s, "events.read")
        try:
            budget = int(q["budget"][0]) if "budget" in q else None
            cursor = int(q["cursor"][0]) if "cursor" in q else 0
        except ValueError:
            raise Denied(422, "invalid_page") from None
        return 200, self.case_call(case.reconstruct, self.store, s["tenant"], case_id, inferred, graph, budget,
                                   cursor)

    def case_event(self, s, ref):
        """Cada ID del caso abre su detalle con el recibo; el original, con raw.read (H03b)."""
        self.need(s, "events.read")
        case_id, _, event_id = ref.partition("/events/")
        return 200, self.case_call(case.event, self.store, s["tenant"], case_id, event_id)

    def case_decide(self, s, case_id):
        self.need(s, "case.write", write=True)
        b = self.body()
        return 201, self.case_call(case.decide, self.store, s["tenant"], case_id, s["actor"], b.get("decision"),
                                   b.get("justification"), b.get("evidence"))

    def case_annotate(self, s, case_id):
        self.need(s, "case.write", write=True)
        b = self.body()
        return 201, self.case_call(case.annotate, self.store, s["tenant"], case_id, s["actor"], b.get("source"),
                                   b.get("target"), b.get("justification"), b.get("alternative"), b.get("evidence"))

    # -- custodia (diseño §10, pantallas «Sesión» y «Exportación») ------------------------------------
    def custodied(self, s, operation: str, case_id: str, obj: str, purpose: Any, act):
        """Toda lectura sensible, intento de exportación y entrega entra en la cadena de custodia; los
        permitidos los anota `evidence` en su transacción y aquí se anotan los denegados."""
        try:
            return act()
        except Denied as d:
            if d.error == "expired":   # la entrega caducada ya quedó anotada por evidence.deliver
                raise
            evidence.refuse(self.store, s["tenant"], case_id, s["actor"], s["role"], operation, purpose, obj)
            raise

    def case_original(self, s, ref):
        case_id, _, event_id = ref.partition("/events/")
        purpose = self.body().get("purpose")

        def act():
            self.need(s, "raw.read")
            if case_id not in s["raw_cases"]:   # raw.read por caso (diseño §10, pantalla «Logs»)
                raise Denied(403, "case_not_granted")
            return 200, self.case_call(evidence.read_original, self.store, s["tenant"], case_id, event_id,
                                       s["actor"], s["role"], purpose)
        return self.custodied(s, "raw.read", case_id, event_id, purpose, act)

    def case_export(self, s, case_id):
        b = self.body()

        def act():
            self.need(s, "export.create", write=True)
            self.need(s, "raw.export", write=True)
            if self.custodian_key is None or self.receipt_key is None:
                raise Denied(503, "custody_not_configured")
            try:
                expires = datetime.fromisoformat(b["expires_at"].replace("Z", "+00:00"))
            except (KeyError, AttributeError, ValueError):
                raise Denied(422, "invalid_expiry") from None
            out = self.case_call(evidence.export, self.store, s["tenant"], case_id, self.custodian_key,
                                 self.receipt_key, s["actor"], s["role"], b.get("purpose"), b.get("recipient"),
                                 expires)
            self.refs = (None, f"manifest:{out['manifest_sha256']}")
            return 201, {k: v for k, v in out.items() if k != "archive"}
        return self.custodied(s, "export.create", case_id, "export", b.get("purpose"), act)

    def case_deliver(self, s, ref):
        case_id, _, export_id = ref.partition("/exports/")
        purpose = self.body().get("purpose")   # en el cuerpo: la finalidad no viaja en URLs ni logs de proxy

        def act():
            self.need(s, "raw.export", write=True)   # write: exige MFA reciente
            out = self.case_call(evidence.deliver, self.store, s["tenant"], export_id, s["actor"], s["role"],
                                 purpose, case_id)
            self.refs = (None, f"manifest:{out['manifest_sha256']}")
            return 200, out["archive"], {"Content-Type": "application/zip",
                                         "Content-Disposition": f'attachment; filename="{export_id}.zip"'}
        return self.custodied(s, "export.deliver", case_id, export_id, purpose, act)

    # -- perfil declarativo (deseado / aplicado / error) ------------------------------------------
    def manifest_get(self, s, _):
        self.need(s, "fleet.read")
        if self.profile_key is None:
            return 200, self.manifest
        sig = base64.b64encode(self.profile_key.sign(profile.canonical(self.manifest))).decode()
        return 200, self.manifest, {"Winnie-Signature": sig}

    def profile_get(self, s, sensor_id):
        self.need(s, "fleet.read")
        self.sensor(s, sensor_id)
        state = self.store.profile_state(s["tenant"], sensor_id)
        return 200, state, {"ETag": _etag(state)}

    def profile_write(self, s, sensor_id):
        self.need(s, "fleet.write", write=True)
        self.sensor(s, sensor_id)
        return self._publish(s, sensor_id, self.body().get("plugins"))

    def profile_revert(self, s, sensor_id):
        self.need(s, "fleet.write", write=True)
        self.sensor(s, sensor_id)
        rev = self.body().get("revision")
        plugins = self.store.profile_revision(s["tenant"], sensor_id, rev) if isinstance(rev, int) else None
        if plugins is None:
            raise Denied(422, "unknown_revision")
        return self._publish(s, sensor_id, plugins)

    def _publish(self, s, sensor_id, plugins):
        if self.profile_key is None:
            raise Denied(503, "profile_signing_disabled")
        match = self.headers.get("If-Match")
        if match is None:
            raise Denied(428, "if_match_required")
        expected = _revision_of(match)
        try:
            profile.validate(self.manifest, plugins)
        except profile.ProfileError as e:
            raise Denied(422, str(e)) from None
        rev = self.store.profile_publish(
            s["tenant"], sensor_id, expected, plugins, s["actor"],
            lambda r: profile.issue(self.profile_key, self.manifest, s["tenant"], sensor_id, r, plugins))
        if rev is None:
            state = self.store.profile_state(s["tenant"], sensor_id)
            raise Denied(412, "stale_revision", {"ETag": _etag(state)})
        self.refs = (f"profile:{expected}", f"profile:{rev}")
        return 200, {"revision": rev, "plugins": plugins}, {"ETag": f'"{rev}"'}


def _etag(state: dict[str, Any]) -> str:
    return f'"{state["desired"]["revision"] if state["desired"] else 0}"'


def _revision_of(etag: str) -> int:
    tag = etag.strip().removeprefix("W/").strip('"')
    return int(tag) if tag.isdigit() else -1


# Operaciones que dejan rastro en admin_actions, también cuando se deniegan: escrituras y lecturas
# sensibles (abrir un original, exportar y descargar).
AUDITED = {"sensor.revoke", "enrolment.create", "profile.write", "profile.revert", "case.open", "case.decide",
          "case.annotate", "case.original", "case.export", "case.deliver"}
CASE_ERRORS = {"not_found": 404, "exists": 409}   # el resto: 422
EVIDENCE_ERRORS = {"audit_unavailable": 503, "expired": 410, "signing_failed": 503, "receipt_key_mismatch": 503}


class Server(Bounded, ThreadingHTTPServer):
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


def serve(host: str, port: int, store: Store, verifier: Verifier, pin: str, tls: ssl.SSLContext | None = None,
          profile_key: Ed25519PrivateKey | None = None, manifest: dict[str, Any] | None = None,
          custodian_key: Ed25519PrivateKey | None = None, receipt_key: Ed25519PublicKey | None = None) -> Server:
    handler = type("BoundAdminHandler", (Handler,), {"store": store, "verifier": verifier, "pin": pin,
                                                     "profile_key": profile_key, "custodian_key": custodian_key,
                                                     "receipt_key": receipt_key,
                                                     "manifest": manifest or profile.load_manifest()})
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
    ap.add_argument("--profile-key", help="clave privada Ed25519 (PEM) con la que se firman los perfiles")
    ap.add_argument("--journal-key", required=True,
                    help="clave privada Ed25519 (PEM) propia de la gestión que firma sus revocaciones en el "
                         "registro de borrados; su pública se da, junto a la del colector, al restaurar")
    ap.add_argument("--custodian-key", help="clave privada Ed25519 (PEM) del custodio para evidence/1")
    ap.add_argument("--receipt-pub", help="clave pública (PEM) de recibos del colector")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    import plugin
    plugin.add_arguments(ap)
    a = ap.parse_args()
    manifest = plugin.extend(profile.load_manifest(), plugin.from_args(a, ap).packages)
    if not (a.tls_cert and a.tls_key) and a.host not in ("127.0.0.1", "::1"):
        ap.error("fuera de loopback la API de gestión exige --tls-cert y --tls-key")
    tls = None
    if a.tls_cert and a.tls_key:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(a.tls_cert, a.tls_key)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with open(a.journal_key, "rb") as f:   # la API no firma recibos: la clave sólo firma revocaciones
        jkey = serialization.load_pem_private_key(f.read(), None)
    if not isinstance(jkey, Ed25519PrivateKey):
        ap.error("--journal-key debe ser Ed25519")
    st = Store(a.dsn, "admin", jkey)
    st.migrate()
    with open(a.jwks) as f:
        verifier = Verifier(json.load(f), issuer=a.issuer, audience=a.audience)

    def private(path, what):
        if not path:
            return None
        with open(path, "rb") as f:
            k = serialization.load_pem_private_key(f.read(), None)
        if not isinstance(k, Ed25519PrivateKey):
            ap.error(f"la clave {what} debe ser Ed25519")
        return k
    pkey, ckey, rkey = private(a.profile_key, "de perfiles"), private(a.custodian_key, "del custodio"), None
    if a.receipt_pub:
        with open(a.receipt_pub, "rb") as f:
            rkey = serialization.load_pem_public_key(f.read())
        if not isinstance(rkey, Ed25519PublicKey):
            ap.error("la clave de recibos debe ser Ed25519")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    serve(a.host, a.port, st, verifier, a.pin, tls, profile_key=pkey, manifest=manifest, custodian_key=ckey,
          receipt_key=rkey).serve_forever()


if __name__ == "__main__":
    main()
