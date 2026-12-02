"""Colector IT con mTLS y alta inicial (H01; diseño §9 «Salud y control», «Frontera de persistencia»)."""
import http.client
import json
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    collector = None
else:
    import collector
    import enroll
import agent as agent_mod  # noqa: E402

AUTH = {"method": "basic", "outcome": "failed", "status": 401}


@unittest.skipIf(collector is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.pki = collector.Pki.create(self.dir / "pki", hostnames=["localhost", "127.0.0.1"])
        self.store = collector.Store(fresh_db(), collector_id="C1", signing_key=collector.new_signing_key())
        self.store.migrate()
        self.srv = collector.serve("127.0.0.1", 0, self.store, self.pki)
        self.url = f"https://localhost:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.pin = self.pki.server_fingerprint()

    def enrolled(self, sensor="S1"):
        token = self.store.create_token("T1", sensor)
        d = self.dir / sensor
        enroll.enroll(self.url, token, self.pin, d)
        return d

    def enrolled_as(self, tenant, sensor):
        token = self.store.create_token(tenant, sensor)
        d = self.dir / f"{tenant}-{sensor}"
        enroll.enroll(self.url, token, self.pin, d)
        return d

    def agent(self, sensor="S1", claimed=None):
        return agent_mod.Agent(str(self.dir / f"{sensor}-q.db"), tenant_id="T1", sensor_id=claimed or sensor)

    def test_one_use_token_enrolls_once(self):
        token = self.store.create_token("T1", "S1")
        enroll.enroll(self.url, token, self.pin, self.dir / "a")
        with self.assertRaises(enroll.EnrollError):
            enroll.enroll(self.url, token, self.pin, self.dir / "b")

    def test_wrong_fingerprint_aborts_before_sending_the_token(self):
        token = self.store.create_token("T1", "S1")
        with self.assertRaises(enroll.EnrollError):
            enroll.enroll(self.url, token, "00" * 32, self.dir / "a")
        enroll.enroll(self.url, token, self.pin, self.dir / "a")   # el token sigue sin usar

    def test_enrolled_sensor_delivers_and_gets_receipts(self):
        d = self.enrolled()
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        a.heartbeat()
        sent = a.deliver(enroll.sender(self.url, d))
        self.assertEqual([r["result"] for r in sent], ["accepted", "accepted"])
        self.assertEqual((a.state()["queued"], a.state()["acked"]), (0, 2))
        self.assertEqual(self.store.count(), 2)

    def test_lost_ack_redelivery_is_a_duplicate_and_frees_the_queue(self):
        d = self.enrolled()
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        post = enroll.sender(self.url, d)
        first = post(a.batch())   # el colector hace commit, el agente nunca ve la respuesta
        res = a.deliver(post)
        self.assertEqual((res[0]["result"], res[0]["receipt_id"]), ("duplicate", first[0]["receipt_id"]))
        self.assertEqual(a.state()["queued"], 0)

    def test_without_client_certificate_batches_are_refused(self):
        ctx = ssl.create_default_context(cafile=str(self.pki.ca_cert_path))
        c = http.client.HTTPSConnection("localhost", self.srv.server_address[1], context=ctx, timeout=5)
        c.request("POST", "/v1/batches", body=b'{"items":[]}', headers={"Content-Type": "application/json"})
        self.assertEqual(c.getresponse().status, 401)

    def test_revocation_takes_effect_on_the_next_request(self):
        d = self.enrolled()
        a = self.agent()
        post = enroll.sender(self.url, d)
        a.emit("auth.result", AUTH, "A")
        a.deliver(post)
        self.store.revoke("T1", "S1")
        a.emit("auth.result", AUTH, "A")
        with self.assertRaises(enroll.DeliveryError):
            a.deliver(post)
        self.assertEqual(a.state()["queued"], 1)

    def test_sensor_cannot_speak_for_another_sensor(self):
        d = self.enrolled("S1")
        a = self.agent("S1", claimed="S2")
        a.emit("auth.result", AUTH, "A")
        (r,) = a.deliver(enroll.sender(self.url, d))
        self.assertEqual((r["result"], r["reason"]), ("rejected", "identity_mismatch"))
        self.assertEqual(a.state()["rejected"], 1)

    def test_oversized_batch_is_refused_before_reading(self):
        d = self.enrolled()
        ctx = enroll.client_context(d)
        c = http.client.HTTPSConnection("localhost", self.srv.server_address[1], context=ctx, timeout=5)
        c.putrequest("POST", "/v1/batches")
        c.putheader("Content-Length", str(collector.MAX_REQUEST + 1))
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)

    def test_more_than_100_items_is_refused(self):
        d = self.enrolled()
        a = self.agent()
        for _ in range(agent_mod.MAX_ITEMS + 1):
            a.emit("auth.result", AUTH, "A")
        items = a.batch(max_items=agent_mod.MAX_ITEMS + 1)
        with self.assertRaises(enroll.DeliveryError):
            enroll.sender(self.url, d)(items)

    def test_a_client_stalling_the_tls_handshake_does_not_block_enrolment(self):
        import socket
        import time
        staller = socket.create_connection(("127.0.0.1", self.srv.server_address[1]))
        self.addCleanup(staller.close)
        time.sleep(0.2)
        t = time.monotonic()
        self.enrolled()
        self.assertLess(time.monotonic() - t, 5)

    def test_renewal_issues_a_new_certificate_and_retires_the_previous_one(self):
        import shutil
        d = self.enrolled()
        old = self.dir / "old"
        shutil.copytree(d, old)
        enroll.renew(self.url, d)
        self.assertNotEqual((d / enroll.IDENTITY).read_bytes(), (old / enroll.IDENTITY).read_bytes())
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        with self.assertRaises(enroll.DeliveryError):
            a.deliver(enroll.sender(self.url, old))
        self.assertEqual(a.deliver(enroll.sender(self.url, d))[0]["result"], "accepted")

    def test_a_renewal_cut_short_while_installing_keeps_a_working_identity(self):
        d = self.enrolled()
        real, calls = enroll.os.replace, []

        def dies_on_the_second_rename(*args):
            calls.append(args)
            if len(calls) == 2:
                raise OSError("el proceso se corta aquí")
            return real(*args)
        enroll.os.replace = dies_on_the_second_rename
        try:
            enroll.renew(self.url, d)
        except OSError:
            pass
        finally:
            enroll.os.replace = real
        enroll.client_context(d)   # la pareja clave-certificado casa: la vieja o la nueva, nunca mezcladas

    def test_a_revoked_sensor_cannot_renew(self):
        d = self.enrolled()
        self.store.revoke("T1", "S1")
        with self.assertRaises(enroll.EnrollError):
            enroll.renew(self.url, d)

    def test_a_revocation_during_renewal_wins(self):
        d = self.enrolled()
        checked = self.store.cert_active

        def revoked_right_after_the_check(*args):
            ok = checked(*args)
            self.store.revoke("T1", "S1")   # la revocación llega mientras se firma el certificado nuevo
            return ok
        self.store.cert_active = revoked_right_after_the_check
        with self.assertRaises(enroll.EnrollError):
            enroll.renew(self.url, d)
        self.store.cert_active = checked
        import view
        self.assertEqual([s["credencial"] for s in view.sensors(self.store, "T1")], ["revocada"])

    def test_revocation_applies_to_the_next_batch_on_an_open_connection(self):
        d = self.enrolled()
        a = self.agent()
        c = http.client.HTTPSConnection("localhost", self.srv.server_address[1],
                                        context=enroll.client_context(d), timeout=5)
        self.addCleanup(c.close)

        def post():
            a.emit("auth.result", AUTH, "A")
            c.request("POST", "/v1/batches", body=json.dumps({"items": a.batch()}),
                      headers={"Content-Type": "application/json"})
            r = c.getresponse()
            r.read()
            return r.status
        self.assertEqual(post(), 200)
        self.assertIsNotNone(c.sock, "la conexión TLS sigue abierta: el siguiente lote va por ella")
        self.store.revoke("T1", "S1")
        self.assertEqual(post(), 403)

    def test_two_tenants_with_the_same_sensor_id_are_separate_identities(self):
        d1, d2 = self.enrolled("S1"), self.enrolled_as("T2", "S1")
        a1 = self.agent()
        a2 = agent_mod.Agent(str(self.dir / "T2-q.db"), tenant_id="T2", sensor_id="S1")
        a1.emit("auth.result", AUTH, "A")
        (item,) = a1.batch()
        twin = item | {"tenant_id": "T2"}   # mismo event_id, boot y secuencia en el otro tenant
        self.assertEqual(enroll.sender(self.url, d2)([twin])[0]["result"], "accepted")
        self.assertEqual(enroll.sender(self.url, d2)([item])[0]["reason"], "identity_mismatch")
        self.store.revoke("T2", "S1")
        self.assertEqual(a1.deliver(enroll.sender(self.url, d1))[0]["result"], "accepted",
                         "revocar T2/S1 no toca T1/S1")
        del a2

    def test_issued_certificate_is_short_lived(self):
        d = self.enrolled()
        from cryptography import x509
        cert = x509.load_pem_x509_certificate((d / enroll.IDENTITY).read_bytes())
        life = cert.not_valid_after_utc - datetime.now(timezone.utc)
        self.assertLessEqual(life.days, collector.CERT_DAYS)
        names = {a.oid._name: a.value for a in cert.subject}
        self.assertEqual((names["organizationName"], names["commonName"]), ("T1", "S1"))


if __name__ == "__main__":
    unittest.main()
