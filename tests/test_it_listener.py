"""Listener HTTP mínimo del piloto IT (H01; diseño §9 «Frontera de persistencia», adaptación web)."""
import base64
import http.client
import io
import logging
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "it"))
import listener  # noqa: E402

CANARY = "canario-7f3c9e-NO-DEBE-SALIR"


class Sink:
    def __init__(self):
        self.records, self.n = [], 0

    def __call__(self, kind, data, session_id, parent_event_id=None):
        self.n += 1
        self.records.append({"kind": kind, "data": data, "session_id": session_id,
                             "parent_event_id": parent_event_id, "id": f"L{self.n}"})
        return f"L{self.n}"

    @property
    def requests(self):
        """Lo que trae cada petición, sin el inicio y el cierre de la conexión."""
        return [r for r in self.records if not r["kind"].startswith("network.connection.")]


def wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class ListenerTest(unittest.TestCase):
    def setUp(self):
        self.sink = Sink()
        self.log = io.StringIO()
        handler = logging.StreamHandler(self.log)
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        self.srv = listener.serve("127.0.0.1", 0, self.sink)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def conn(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        return c

    def get(self, c, headers=None):
        c.request("GET", "/admin?token=" + CANARY, headers=headers or {})
        r = c.getresponse()
        r.read()
        return r

    def test_probe_without_credentials_gets_401_but_is_not_a_presentation(self):
        r = self.get(self.conn())
        self.assertEqual(r.status, 401)
        self.assertIn("Basic", r.getheader("WWW-Authenticate"))
        self.assertEqual([x["kind"] for x in self.sink.requests], ["protocol.request"])
        self.assertEqual(self.sink.requests[0]["data"]["credential"], "absent")

    def test_basic_credentials_are_always_denied_and_recorded_as_auth_result(self):
        token = base64.b64encode(f"admin:{CANARY}".encode()).decode()
        r = self.get(self.conn(), {"Authorization": "Basic " + token})
        self.assertEqual(r.status, 401)
        req, auth = self.sink.requests
        self.assertEqual(req["data"]["credential"], "present")
        self.assertEqual(auth["kind"], "auth.result")
        self.assertEqual(auth["data"], {"method": "basic", "outcome": "failed", "status": 401})
        self.assertEqual(auth["parent_event_id"], req["id"])

    def test_minimal_profile_never_lets_free_text_or_the_secret_out(self):
        token = base64.b64encode(f"{CANARY}:{CANARY}".encode()).decode()
        self.get(self.conn(), {"Authorization": "Basic " + token, "User-Agent": CANARY, "X-Forwarded-For": CANARY})
        self.assertNotIn(CANARY, repr(self.sink.requests))
        self.assertNotIn(CANARY, self.log.getvalue())
        self.assertEqual(set(self.sink.requests[0]["data"]),
                         {"class", "credential", "outcome", "status", "profile"})

    def test_keep_alive_keeps_the_session_and_a_new_connection_opens_another(self):
        c = self.conn()
        self.get(c)
        self.get(c)
        self.get(self.conn())
        s = [x["session_id"] for x in self.sink.requests]
        self.assertEqual(s[0], s[1])
        self.assertNotEqual(s[1], s[2])

    def test_each_connection_is_recorded_from_its_start_and_its_end_only_when_seen(self):
        a, b = self.conn(), socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(b.close)
        self.get(a, {"Authorization": "Basic " + base64.b64encode(b"x:y").decode(), "Connection": "close"})
        self.assertTrue(wait(lambda: any(r["kind"] == "network.connection.end" for r in self.sink.records)))
        starts = [r for r in self.sink.records if r["kind"] == "network.connection.start"]
        self.assertEqual(len(starts), 2, "B abre conexión aunque nunca pida nada")
        (sa,) = [r for r in starts if r["session_id"] == self.sink.records[-1]["session_id"]]
        self.assertEqual(sa["data"]["dst"], f"127.0.0.1:{self.port}")
        self.assertRegex(sa["data"]["src"], r"^127\.0\.0\.1:\d+$")
        self.assertEqual(sa["data"]["transport"], "tcp")
        req = [r for r in self.sink.records if r["kind"] == "protocol.request" and r["session_id"] == sa["session_id"]]
        self.assertEqual(req[0]["parent_event_id"], sa["id"], "la petición cuelga de su conexión")
        ends = [r for r in self.sink.records if r["kind"] == "network.connection.end"]
        self.assertEqual([(e["session_id"], e["parent_event_id"], e["data"]["reason"]) for e in ends],
                         [(sa["session_id"], sa["id"], "client_close")], "B sigue abierta: sin cierre observado")
        end = ends[0]["data"]
        self.assertEqual(end["closed_by"], "client")
        self.assertGreater(end["bytes_in"], 40, "la petición leída cuenta, aunque no se conserve")
        self.assertGreater(end["bytes_out"], 40)

    def test_a_refusal_is_a_close_by_the_listener(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
            s.recv(256)
        self.assertTrue(wait(lambda: any(r["kind"] == "network.connection.end" for r in self.sink.records)))
        (end,) = [r["data"] for r in self.sink.records if r["kind"] == "network.connection.end"]
        self.assertEqual((end["reason"], end["closed_by"]), ("refused", "listener"))

    def test_oversized_body_is_refused_before_reading_it(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (listener.MAX_BODY + 1))
            head = s.recv(256)
        self.assertTrue(head.startswith(b"HTTP/1.1 413"), head)
        self.assertEqual(self.sink.requests[0]["data"]["outcome"], "too_large")

    def test_oversized_headers_are_refused(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nX: " + b"a" * (listener.MAX_HEADER + 10) + b"\r\n\r\n")
            head = s.recv(256)
        self.assertTrue(head.startswith(b"HTTP/1.1 431"), head)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(__import__("shutil").which("openssl"), "sin openssl")
class ListenerTlsTest(unittest.TestCase):
    def test_tls_segment_answers_401_over_tls(self):
        import ssl
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem"],
                       check=True, capture_output=True)
        sink = Sink()
        srv = listener.serve("127.0.0.1", 0, sink, listener.tls_context(f"{d}/c.pem", f"{d}/k.pem"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        ctx = ssl.create_default_context(cafile=f"{d}/c.pem")
        c = http.client.HTTPSConnection("localhost", srv.server_address[1], context=ctx, timeout=5)
        self.addCleanup(c.close)
        c.request("GET", "/")
        self.assertEqual(c.getresponse().status, 401)
        self.assertEqual(sink.requests[0]["kind"], "protocol.request")

    def test_a_client_stalling_the_tls_handshake_does_not_block_others(self):
        import ssl
        import subprocess
        import tempfile
        import time
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem"],
                       check=True, capture_output=True)
        srv = listener.serve("127.0.0.1", 0, Sink(), listener.tls_context(f"{d}/c.pem", f"{d}/k.pem"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        staller = socket.create_connection(("127.0.0.1", srv.server_address[1]))   # no envía ClientHello
        self.addCleanup(staller.close)
        time.sleep(0.2)
        ctx = ssl.create_default_context(cafile=f"{d}/c.pem")
        c = http.client.HTTPSConnection("localhost", srv.server_address[1], context=ctx, timeout=3)
        self.addCleanup(c.close)
        t = time.monotonic()
        c.request("GET", "/")
        self.assertEqual(c.getresponse().status, 401)
        self.assertLess(time.monotonic() - t, 2)

    def test_connections_beyond_the_cap_are_closed_and_a_freed_slot_serves_again(self):
        srv = listener.serve("127.0.0.1", 0, Sink())
        srv.max_connections = 2
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        held = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]   # ocupan hilo sin pedir
        for s in held:
            self.addCleanup(s.close)
        extra = socket.create_connection(("127.0.0.1", port), timeout=2)
        self.addCleanup(extra.close)
        self.assertEqual(extra.recv(1), b"", "por encima del tope se cierra sin crear hilo")
        held[0].close()
        deadline = time.monotonic() + 3
        while True:   # el hilo liberado tarda un instante en devolver su plaza
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                c.request("GET", "/")
                self.assertEqual(c.getresponse().status, 401)
                break
            except (ConnectionError, http.client.HTTPException):
                if time.monotonic() > deadline:
                    raise
            finally:
                c.close()


class ListenerToQueueTest(unittest.TestCase):
    def test_secret_never_reaches_the_queue_files(self):
        import glob
        import tempfile
        import agent
        d = tempfile.mkdtemp()
        a = agent.Agent(f"{d}/queue.db", tenant_id="T1", sensor_id="S1")
        srv = listener.serve("127.0.0.1", 0, a.emit)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        self.addCleanup(c.close)
        token = base64.b64encode(f"admin:{CANARY}".encode()).decode()
        c.request("POST", "/login?q=" + CANARY, body=CANARY, headers={"Authorization": "Basic " + token})
        self.assertEqual(c.getresponse().status, 401)
        self.assertEqual([i["kind"] for i in a.batch()], ["network.connection.start", "protocol.request", "auth.result"])
        files = glob.glob(f"{d}/queue.db*")
        self.assertGreaterEqual(len(files), 2)
        for f in files:
            self.assertNotIn(CANARY.encode(), Path(f).read_bytes(), f)
