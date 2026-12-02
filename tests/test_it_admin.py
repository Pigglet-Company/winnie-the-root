"""Plano de gestión del piloto IT (H02; diseño §9 «Salud y control», §10 tabla de pantallas y permisos).

La API de gestión es otro servidor que el buzón de sensores. Autentica con un token OIDC del IdP del
cliente, exige MFA reciente para escribir, autoriza por permiso y por objeto dentro del tenant del token
y deja rastro de cada acción, también de las denegadas.
"""
import base64
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    admin = None
else:
    import admin
    import collector
    import oidc
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

ISS, AUD = "https://idp.example", "winnie-admin"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Idp:
    """IdP de prueba: firma tokens ES256 con su clave y publica el JWKS."""

    def __init__(self, kid="k1"):
        self.key, self.kid = ec.generate_private_key(ec.SECP256R1()), kid
        n = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{"kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256", "use": "sig",
                               "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}

    def token(self, header=None, **claims):
        now = int(time.time())
        body = {"iss": ISS, "aud": AUD, "sub": "ana", "exp": now + 300, "iat": now, "auth_time": now - 10,
                "amr": ["pwd", "mfa"], "tenant": "T1", "roles": ["operator"]} | claims
        head = {"alg": "ES256", "kid": self.kid, "typ": "JWT"} | (header or {})
        signing = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(body).encode())}"
        r, s = utils.decode_dss_signature(self.key.sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
        return f"{signing}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@unittest.skipIf(admin is None, "sin dependencias del colector")
class OidcTest(unittest.TestCase):
    def setUp(self):
        self.idp = Idp()
        self.v = oidc.Verifier(self.idp.jwks, issuer=ISS, audience=AUD)

    def test_a_token_signed_by_the_idp_yields_its_claims(self):
        self.assertEqual(self.v.verify(self.idp.token())["sub"], "ana")

    def test_tokens_that_must_not_authenticate(self):
        other = Idp()
        head, body, _ = self.idp.token().split(".")
        cases = {
            "otra clave": other.token(),
            "caducado": self.idp.token(exp=int(time.time()) - oidc.LEEWAY_S - 1),
            "otra audiencia": self.idp.token(aud="otra-app"),
            "otro emisor": self.idp.token(iss="https://evil.example"),
            "alg none": f"{b64(json.dumps({'alg': 'none', 'kid': 'k1'}).encode())}.{body}.",
            "alg HS256": self.idp.token(header={"alg": "HS256"}),
            "firma recortada": f"{head}.{body}.AAAA",
            "basura": "no-es-un-jwt",
        }
        for name, tok in cases.items():
            with self.subTest(name), self.assertRaises(oidc.AuthError):
                self.v.verify(tok)


@unittest.skipIf(admin is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class AdminApiTest(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        self.pki = collector.Pki.create(d / "pki", hostnames=["localhost"])
        self.store = collector.Store(fresh_db(), collector_id="C1", signing_key=collector.new_signing_key())
        self.store.migrate()
        self.idp = Idp()
        self.srv = admin.serve("127.0.0.1", 0, self.store, oidc.Verifier(self.idp.jwks, issuer=ISS, audience=AUD),
                               pin=self.pki.server_fingerprint())
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        for tenant, sensor in (("T1", "S1"), ("T1", "S9"), ("T2", "S1")):
            self.store.record_cert(f"{tenant}{sensor}", tenant, sensor, self.store.now() + __import__(
                "datetime").timedelta(days=1))

    def call(self, method, path, token=None, body=None, **claims):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        self.addCleanup(c.close)
        headers = {"Content-Type": "application/json"}
        if token is not False:
            headers["Authorization"] = "Bearer " + (token or self.idp.token(**claims))
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")

    def test_without_a_valid_token_nothing_is_answered(self):
        self.assertEqual(self.call("GET", "/api/v1/sensors", token=False)[0], 401)
        self.assertEqual(self.call("GET", "/api/v1/sensors", token=Idp().token())[0], 401)

    def test_a_refused_body_is_never_read_as_the_next_request(self):
        import socket
        hidden = b"GET /api/v1/manifest HTTP/1.1\r\nHost: x\r\n\r\n"
        for extra in ({"Content-Length": str(len(hidden))}, {"Transfer-Encoding": "chunked"}):
            with self.subTest(extra=extra), socket.create_connection(self.srv.server_address, timeout=5) as s:
                head = "".join(f"{k}: {v}\r\n" for k, v in extra.items())
                s.sendall(f"POST /api/v1/sensors/S1/revoke HTTP/1.1\r\nHost: x\r\n{head}\r\n".encode() + hidden)
                got = b""
                while chunk := s.recv(4096):
                    got += chunk
                self.assertEqual(got.count(b"HTTP/1.1 "), 1, got)

    def test_an_operator_sees_only_the_sensors_of_its_tenant(self):
        status, body = self.call("GET", "/api/v1/sensors")
        self.assertEqual(status, 200)
        self.assertEqual(sorted(s["sensor_id"] for s in body["sensors"]), ["S1", "S9"])
        status, body = self.call("GET", "/api/v1/sensors", tenant="T2")
        self.assertEqual([s["sensor_id"] for s in body["sensors"]], ["S1"])

    def test_a_foreign_object_looks_exactly_like_a_missing_one(self):
        foreign = self.call("GET", "/api/v1/sensors/S9", tenant="T2")
        missing = self.call("GET", "/api/v1/sensors/NOPE", tenant="T2")
        self.assertEqual(foreign, missing)
        self.assertEqual(foreign[0], 404)
        self.assertEqual(self.call("GET", "/api/v1/sensors/S9")[0], 200)

    def test_a_role_without_the_permission_is_refused(self):
        self.assertEqual(self.call("GET", "/api/v1/sensors", roles=["analyst"])[0], 403)
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/revoke", roles=["operator"])[0], 403)

    def test_reading_also_needs_a_multifactor_session(self):
        self.assertEqual(self.call("GET", "/api/v1/sensors", amr=["pwd"]), (403, {"error": "mfa_required"}))
        self.assertEqual(self.call("GET", "/api/v1/alerts", roles=["analyst"], amr=["pwd"])[0], 403)
        stale = int(time.time()) - admin.MFA_MAX_AGE_S - 60
        self.assertEqual(self.call("GET", "/api/v1/sensors", auth_time=stale)[0], 200,
                         "leer pide MFA en la sesión; sólo escribir la pide reciente")

    def test_revocation_needs_its_own_permission_and_recent_mfa(self):
        stale = int(time.time()) - admin.MFA_MAX_AGE_S - 60
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"], auth_time=stale),
                         (403, {"error": "mfa_required"}))
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"], amr=["pwd"])[0], 403)
        self.assertTrue(self.store.cert_active("T1S1", "T1", "S1"))
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"])[0], 200)
        self.assertFalse(self.store.cert_active("T1S1", "T1", "S1"))
        self.assertTrue(self.store.cert_active("T2S1", "T2", "S1"), "el S1 del otro tenant sigue activo")
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1")[1]["credencial"], "revocada")
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1", tenant="T2")[1]["credencial"], "activa")

    def test_an_enrolment_token_is_bound_to_the_tenant_of_the_session(self):
        status, body = self.call("POST", "/api/v1/enrolments", body={"sensor_id": "S5", "tenant_id": "T2"},
                                 roles=["admin"])
        self.assertEqual(status, 201)
        self.assertEqual(body["pin_sha256"], self.pki.server_fingerprint())
        self.assertEqual(self.store.redeem_token(body["token"]), ("T1", "S5"))

    def test_every_action_leaves_an_audit_record_including_denials(self):
        self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"])
        self.call("POST", "/api/v1/sensors/S1/revoke", roles=["operator"])
        self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"], tenant="T2", sub="eve")
        trail = self.store.admin_actions("T1")
        self.assertEqual([(a["actor"], a["operation"], a["target"], a["outcome"]) for a in trail],
                         [("ana", "sensor.revoke", "S1", "allowed"), ("ana", "sensor.revoke", "S1", "denied")])
        self.assertEqual(trail[0]["mfa"]["amr"], ["pwd", "mfa"])
        self.assertEqual(len(self.store.admin_actions("T2")), 1, "cada tenant ve sólo su rastro")

    def test_a_write_that_fails_unexpectedly_is_audited_and_says_nothing_inside(self):
        def broken(*args):
            raise RuntimeError("detalle interno que no debe salir")
        self.store.revoke = broken
        with self.assertLogs("winnie.it.admin", "ERROR"):   # el detalle va al log del servidor
            status, body = self.call("POST", "/api/v1/sensors/S1/revoke", roles=["responder"])
        self.assertEqual((status, body), (500, {"error": "internal"}))
        trail = self.store.admin_actions("T1")
        self.assertEqual([(a["operation"], a["outcome"]) for a in trail], [("sensor.revoke", "failed")])

    def test_the_network_monitor_is_a_separate_source_of_health(self):
        status, _ = self.call("GET", "/api/v1/sensors/S1")
        self.assertEqual(_["red"], {"state": "sin_fuente"})
        seen = {"from_sensor": 120, "to_sensor": 80, "dropped": {"salida no aprobada": 3}}
        monitor = {"roles": ["monitor"], "sub": "pasarela-1", "amr": []}   # cuenta de servicio, sin MFA
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/network", body=seen, **monitor)[0], 204)
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/network", body=seen | {"from_sensor": 150},
                                   **monitor)[0], 204)
        red = self.call("GET", "/api/v1/sensors/S1")[1]["red"]
        self.assertEqual((red["state"], red["from_sensor"], red["dropped"]), ("trafico", 30, {"salida no aprobada": 0}))
        import view
        from datetime import datetime, timedelta, timezone
        red_at = lambda minutes: view.sensors(self.store, "T1", now=datetime.now(timezone.utc)   # noqa: E731
                                              + timedelta(minutes=minutes))[0]["red"]["state"]
        self.assertEqual(red_at(2), "trafico", "una lectura por minuto no es silencio")
        self.assertEqual(red_at(4), "silencio")
        self.assertEqual(self.call("GET", "/api/v1/sensors", **monitor)[0], 403, "el monitor sólo informa")
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/network", body=seen, roles=["admin"])[0], 403)
        self.assertEqual(self.call("POST", "/api/v1/sensors/S1/network", body={"from_sensor": -1}, **monitor)[0], 400)
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1", tenant="T2")[1]["red"], {"state": "sin_fuente"})

    def test_the_gateway_reports_its_reading_with_the_monitor_account(self):
        import containment
        token = self.idp.token(roles=["monitor"], sub="pasarela-1", amr=[])
        containment.report(f"http://127.0.0.1:{self.srv.server_address[1]}", "S1",
                           {"from_sensor": 5, "to_sensor": 2, "dropped": {}}, token, None)
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1")[1]["red"]["state"], "primera_lectura")

    def test_the_sensor_mailbox_does_not_expose_the_management_api(self):
        srv = collector.serve("127.0.0.1", 0, self.store, self.pki)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        import ssl
        ctx = ssl.create_default_context(cafile=str(self.pki.ca_cert_path))
        c = http.client.HTTPSConnection("localhost", srv.server_address[1], context=ctx, timeout=5)
        self.addCleanup(c.close)
        c.request("POST", "/api/v1/sensors/S1/revoke", headers={"Authorization": "Bearer " + self.idp.token(
            roles=["responder"])})
        self.assertEqual(c.getresponse().status, 404)
        self.assertTrue(self.store.cert_active("T1S1", "T1", "S1"))


if __name__ == "__main__":
    unittest.main()
