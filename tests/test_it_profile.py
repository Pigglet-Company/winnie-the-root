"""Perfil declarativo firmado: revisiones deseado/aplicado/error con If-Match (H02; diseño §9 «Salud y control»)."""
import base64
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    profile = None
else:
    import admin
    import collector
    import enroll
    import oidc
    import profile
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from test_it_admin import AUD, ISS, Idp

ON = {"http-basic": {"enabled": True, "port": 8080, "capture": "it-minimo"}}


@unittest.skipIf(profile is None, "sin dependencias del colector")
class ApplierTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.manifest = profile.load_manifest()
        self.applier = profile.Applier(Path(tempfile.mkdtemp()), "T1", "S1", self.key.public_key(), self.manifest)

    def issue(self, revision, plugins=ON, sensor="S1", key=None):
        return profile.issue(key or self.key, self.manifest, "T1", sensor, revision, plugins)

    def test_a_signed_newer_revision_for_this_sensor_is_applied(self):
        self.applier.apply(self.issue(1))
        self.assertEqual(self.applier.applied()["revision"], 1)

    def test_what_the_sensor_refuses_and_why(self):
        self.applier.apply(self.issue(2))
        tampered = self.issue(3)
        tampered["document"] = tampered["document"].replace("8080", "2222")
        cases = {
            "stale_revision": self.issue(1),
            "bad_signature": tampered,
            "not_for_this_sensor": self.issue(3, sensor="S9"),
        }
        cases["bad_signature_other_key"] = self.issue(3, key=Ed25519PrivateKey.generate())
        for reason, signed in cases.items():
            with self.subTest(reason), self.assertRaises(profile.ProfileError) as e:
                self.applier.apply(signed)
            self.assertEqual(str(e.exception), reason.removesuffix("_other_key"))
        self.assertEqual(self.applier.applied()["revision"], 2, "lo aplicado no cambia")

    def test_the_manifest_is_the_only_vocabulary(self):
        for plugins in ({"shell": {"cmd": "id"}}, {"http-basic": {"exec": "id"}},
                        {"http-basic": {"port": 70000}}, {"http-basic": {"enabled": "yes"}},
                        {"http-basic": {"capture": "forense"}}):
            with self.subTest(plugins), self.assertRaises(profile.ProfileError):
                self.issue(1, plugins)

    def test_two_active_plugins_never_share_a_port(self):
        with self.assertRaises(profile.ProfileError) as e:
            self.issue(1, {"http-basic": {"enabled": True, "port": 8443}, "http-basic-tls": {"enabled": True}})
        self.assertEqual(str(e.exception), "port_taken:http-basic-tls")

    def test_a_plugin_only_one_side_offers_blocks_only_the_profiles_that_name_it(self):
        """La gestión ofrece un paquete que el sensor rechazó: el perfil que lo usa se rechaza, el que no, se aplica."""
        entry = self.manifest["plugins"]["http-basic"]
        self.manifest = {**self.manifest, "plugins": {**self.manifest["plugins"], "banner": entry}}
        with self.assertRaises(profile.ProfileError) as e:
            self.applier.apply(self.issue(1, {"banner": {"enabled": True, "port": 2121}}))
        self.assertEqual(str(e.exception), "unknown_plugin:banner")
        self.applier.apply(self.issue(2))
        self.assertEqual(self.applier.applied()["revision"], 2)


@unittest.skipIf(profile is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class ProfileApiTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.pki = collector.Pki.create(self.dir / "pki", hostnames=["localhost"])
        self.store = collector.Store(fresh_db(), collector_id="C1", signing_key=collector.new_signing_key())
        self.store.migrate()
        self.idp = Idp()
        self.pkey = Ed25519PrivateKey.generate()
        self.admin = admin.serve("127.0.0.1", 0, self.store, oidc.Verifier(self.idp.jwks, issuer=ISS, audience=AUD),
                                 pin=self.pki.server_fingerprint(), profile_key=self.pkey)
        self.mailbox = collector.serve("127.0.0.1", 0, self.store, self.pki, profile_key=self.pkey.public_key())
        for srv in (self.admin, self.mailbox):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.url = f"https://localhost:{self.mailbox.server_address[1]}"
        self.sdir = self.dir / "S1"
        enroll.enroll(self.url, self.store.create_token("T1", "S1"), self.pki.server_fingerprint(), self.sdir)

    def call(self, method, path, body=None, headers=None, **claims):
        c = http.client.HTTPConnection("127.0.0.1", self.admin.server_address[1], timeout=5)
        self.addCleanup(c.close)
        h = {"Authorization": "Bearer " + self.idp.token(**({"roles": ["admin"]} | claims)),
             "Content-Type": "application/json"} | (headers or {})
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        return r.status, r.getheader("ETag"), json.loads(r.read() or b"{}")

    def put(self, plugins, etag):
        return self.call("PUT", "/api/v1/sensors/S1/profile", {"plugins": plugins}, {"If-Match": etag})

    def test_the_form_comes_from_the_manifest(self):
        status, _, body = self.call("GET", "/api/v1/manifest")
        self.assertEqual(status, 200)
        self.assertEqual(body["plugins"]["http-basic"]["fields"]["port"]["type"], "int")

    def test_the_manifest_comes_signed_with_the_profile_key(self):
        c = http.client.HTTPConnection("127.0.0.1", self.admin.server_address[1], timeout=5)
        self.addCleanup(c.close)
        c.request("GET", "/api/v1/manifest", headers={"Authorization": "Bearer " + self.idp.token(roles=["admin"])})
        r = c.getresponse()
        body = json.loads(r.read())
        sig = r.getheader("Winnie-Signature")
        self.assertIsNotNone(sig, "el formulario puede comprobar que el vocabulario es el firmado")
        self.pkey.public_key().verify(base64.b64decode(sig), profile.canonical(body))
        self.assertEqual(profile.manifest_digest(body), profile.manifest_digest(profile.load_manifest()))

    def test_writing_a_profile_needs_the_current_etag(self):
        status, etag, body = self.call("GET", "/api/v1/sensors/S1/profile")
        self.assertEqual((status, etag, body["desired"], body["applied"]), (200, '"0"', None, None))
        self.assertEqual(self.call("PUT", "/api/v1/sensors/S1/profile", {"plugins": ON})[0], 428)
        status, etag1, body = self.put(ON, '"0"')
        self.assertEqual((status, etag1, body["revision"]), (200, '"1"', 1))
        status, current, _ = self.put(ON, '"0"')
        self.assertEqual((status, current), (412, '"1"'), "otra escritura ganó: no se pisa")
        self.assertEqual(self.put({"shell": {"cmd": "id"}}, '"1"')[0], 422)
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1/profile")[1], '"1"')

    def test_only_fleet_write_with_recent_mfa_inside_the_tenant(self):
        self.assertEqual(self.call("PUT", "/api/v1/sensors/S1/profile", {"plugins": ON}, {"If-Match": '"0"'},
                                   roles=["operator"])[0], 403)
        self.assertEqual(self.call("PUT", "/api/v1/sensors/S1/profile", {"plugins": ON}, {"If-Match": '"0"'},
                                   amr=["pwd"])[0], 403)
        self.assertEqual(self.call("GET", "/api/v1/sensors/S1/profile", tenant="T2")[0], 404)
        self.assertEqual(self.call("PUT", "/api/v1/sensors/S1/profile", {"plugins": ON}, {"If-Match": '"0"'},
                                   tenant="T2")[0], 404)

    def test_the_sensor_pulls_applies_and_reports_through_the_mailbox(self):
        self.put(ON, '"0"')
        applier = profile.Applier(self.sdir, "T1", "S1", enroll.profile_key(self.sdir), profile.load_manifest())
        self.assertEqual(enroll.sync_profile(self.url, self.sdir, applier), ("applied", 1))
        self.put({"http-basic": {"enabled": False}}, '"1"')
        _, _, state = self.call("GET", "/api/v1/sensors/S1/profile")
        self.assertEqual((state["desired"]["revision"], state["applied"]["revision"]), (2, 1),
                         "deseado pendiente frente a lo aplicado")
        enroll.sync_profile(self.url, self.sdir, applier)
        _, _, state = self.call("GET", "/api/v1/sensors/S1/profile")
        self.assertEqual((state["applied"]["revision"], state["error"]), (2, None))
        self.assertEqual(state["declared_by"], "sensor", "aplicado y error los declara el guest, que puede mentir")

    def test_a_profile_the_sensor_refuses_shows_as_error_and_keeps_what_was_applied(self):
        self.put(ON, '"0"')
        good = profile.Applier(self.sdir, "T1", "S1", enroll.profile_key(self.sdir), profile.load_manifest())
        enroll.sync_profile(self.url, self.sdir, good)
        self.put({"http-basic": {"port": 9090}}, '"1"')
        wrong_key = profile.Applier(self.sdir, "T1", "S1", Ed25519PrivateKey.generate().public_key(),
                                    profile.load_manifest())
        self.assertEqual(enroll.sync_profile(self.url, self.sdir, wrong_key), ("error", 2))
        _, _, state = self.call("GET", "/api/v1/sensors/S1/profile")
        self.assertEqual((state["applied"]["revision"], state["error"]), (1, {"revision": 2,
                                                                                "reason": "bad_signature"}))

    def test_revert_publishes_a_new_revision_with_an_earlier_signed_body(self):
        self.put(ON, '"0"')
        self.put({"http-basic": {"enabled": False}}, '"1"')
        status, etag, body = self.call("POST", "/api/v1/sensors/S1/profile/revert", {"revision": 1},
                                       {"If-Match": '"2"'})
        self.assertEqual((status, etag, body["plugins"]), (200, '"3"', ON))
        trail = [(a["operation"], a["outcome"]) for a in self.store.admin_actions("T1")]
        self.assertEqual(trail, [("profile.write", "allowed")] * 2 + [("profile.revert", "allowed")])


if __name__ == "__main__":
    unittest.main()
