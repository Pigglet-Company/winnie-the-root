"""Aceptación H01 de extremo a extremo (ENTREGAS H01 «Aceptar»; diseño §9).

Un solo escenario con TLS y PostgreSQL reales: listener → agente → colector mTLS → custodia → vista.
"""
import base64
import copy
import glob
import hashlib
import http.client
import io
import json
import logging
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import it_support
from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    collector = None
else:
    import collector
    import enroll
    import view
import agent as agent_mod  # noqa: E402
import listener  # noqa: E402

CANARY = "canario-h01-5d2a-NO-DEBE-SALIR"
T0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def start(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@unittest.skipIf(collector is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class H01AcceptanceTest(unittest.TestCase):
    def test_h01_end_to_end(self):
        d = Path(tempfile.mkdtemp())
        log = io.StringIO()
        handler = logging.StreamHandler(log)
        logging.getLogger().addHandler(handler)
        logging.getLogger().setLevel(logging.INFO)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        cc, sc = Clock(T0), Clock(T0)   # reloj del colector y del sensor
        dsn = fresh_db()
        pki = collector.Pki.create(d / "pki", ["localhost"])
        st = collector.Store(dsn, "C1", collector.new_signing_key(), now=cc)
        st.migrate()
        col = start(collector.serve("127.0.0.1", 0, st, pki))
        url = f"https://localhost:{col.server_address[1]}"
        enroll.enroll(url, st.create_token("T1", "S1"), pki.server_fingerprint(), d / "sensor")
        post = enroll.sender(url, d / "sensor")
        queue = str(d / "q" / "queue.db")
        Path(queue).parent.mkdir()
        ag = agent_mod.Agent(queue, "T1", "S1", now=sc, max_queue_bytes=20_000)

        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-keyout", f"{d}/lk.pem", "-out", f"{d}/lc.pem"], check=True, capture_output=True)
        closed = threading.Semaphore(0)

        def emit(kind, *args):   # el cierre de conexión llega tras la respuesta: se espera antes de leer la cola
            event_id = ag.emit(kind, *args)
            if kind == "network.connection.end":
                closed.release()
            return event_id
        lis = start(listener.serve("127.0.0.1", 0, emit, listener.tls_context(f"{d}/lc.pem", f"{d}/lk.pem")))
        self.addCleanup(lis.shutdown)
        lctx = ssl.create_default_context(cafile=f"{d}/lc.pem")

        def http_get(headers):
            c = http.client.HTTPSConnection("localhost", lis.server_address[1], context=lctx, timeout=5)
            c.request("GET", "/intranet?k=" + CANARY, headers=headers)
            r = c.getresponse()
            r.read()
            c.close()
            self.assertTrue(closed.acquire(timeout=5))
            return r.status

        # 1. GET sin credencial y Basic ficticia: ambos 401, sólo el segundo es presentación.
        basic = "Basic " + base64.b64encode(f"admin:{CANARY}".encode()).decode()
        self.assertEqual(http_get({}), 401)
        self.assertEqual(http_get({"Authorization": basic, "User-Agent": CANARY}), 401)
        probe, presented_req, presented = [i for i in ag.batch() if not i["kind"].startswith("network.connection.")]
        self.assertEqual([i["kind"] for i in (probe, presented_req, presented)],
                         ["protocol.request", "protocol.request", "auth.result"])

        # 2. ACK perdido tras commit, bytes repetidos, dos ocurrencias legítimas y un conflicto.
        first = post(ag.batch())                       # commit sin que el agente lo vea
        again = ag.deliver(post)
        self.assertEqual({r["result"] for r in again}, {"duplicate"})
        self.assertEqual([r["receipt_id"] for r in again], [r["receipt_id"] for r in first])
        http_get({"Authorization": basic})
        two = [i for i in ag.batch() if i["kind"] == "auth.result"]
        self.assertEqual(len(two), 1)
        accepted_auth = next(r for r in first if r["event_id"] == presented["event_id"])
        ag.deliver(post)
        stored = st.event("T1", accepted_auth["event_id"])["raw"]
        self.assertEqual(stored, base64.b64decode(two[0]["raw"]), "dos ocurrencias con los mismos bytes")
        forged = copy.deepcopy(two[0])
        raw = b'{"kind":"auth.result","method":"basic","outcome":"success","status":200}'
        forged |= {"raw": base64.b64encode(raw).decode(), "raw_sha256": hashlib.sha256(raw).hexdigest()}
        self.assertEqual(post([forged])[0]["result"], "conflict")
        self.assertEqual(st.event("T1", two[0]["event_id"])["raw"], stored)

        # 3. Corte de ingesta, cola llena, reinicio con reloj desplazado y reanudación.
        ag.heartbeat()
        ag.deliver(post)
        col.shutdown()
        col.server_close()
        cc.t += timedelta(seconds=120)
        while ag.state()["lost"] == 0:
            http_get({"Authorization": basic})
        with self.assertRaises(enroll.DeliveryError):
            ag.deliver(post)
        lost_boot1 = ag.state()["lost"]
        sc.t = cc.t + timedelta(seconds=300)              # reloj del sensor +300 s
        ag2 = agent_mod.Agent(queue, "T1", "S1", now=sc, max_queue_bytes=20_000)
        self.assertNotEqual(ag2.boot_id, ag.boot_id)
        col2 = start(collector.serve("127.0.0.1", 0, st, pki))
        self.addCleanup(col2.shutdown)
        post2 = enroll.sender(f"https://localhost:{col2.server_address[1]}", d / "sensor")
        http_get({})                                        # el listener sigue con el agente viejo
        while ag2.deliver(post2):                           # reanuda: vacía lo que quedó del arranque 1
            pass
        ag2.emit("auth.result", {"method": "basic", "outcome": "failed", "status": 401}, "Z")
        ag2.heartbeat()
        while ag2.deliver(post2):
            pass
        self.assertEqual(ag2.state()["queued"], 0)

        (s,) = view.sensors(st, "T1", now=cc.t)
        boots = {b["boot_id"]: b for b in s["boots"]}
        self.assertEqual(set(boots), {ag.boot_id, ag2.boot_id})
        b1, old = boots[ag.boot_id], ag.state()   # el listener aún escribe en el agente viejo
        self.assertGreater(old["lost"], lost_boot1 - 1)
        missing = sum(b - a + 1 for a, b in b1["faltas"]) + (old["sequence"] - b1["last_sequence"])
        self.assertEqual(missing, old["lost"], "pérdida acotada: las faltas de secuencia cuadran con lo contado")
        self.assertIn("queue_full", s["lifecycle"])
        self.assertEqual(s["latido"]["lost"], 0, "el arranque nuevo empieza su propia cuenta")
        self.assertEqual(s["colector"]["huecos"][0][1] - s["colector"]["huecos"][0][0], timedelta(seconds=120))
        shifted = [e for e in view.events(st, "T1", "S1", 1000) if e["boot_id"] == ag2.boot_id and e["kind"] == "auth.result"]
        self.assertEqual(shifted[0]["apparent_skew_s"], 300, "hora original conservada, desfase visible")

        alerted = [al for al in view.alerts(st, "T1") if presented["event_id"] in al["evidence"]]
        self.assertEqual(alerted[0]["evidence"], [presented["event_id"], presented_req["event_id"]],
                         "la presentación abre la alerta de la regla con sus evidencias")
        self.assertFalse([al for al in view.alerts(st, "T1") if probe["event_id"] in al["evidence"]],
                         "el sondeo sin credencial no satisface la regla")

        # 4. El canario no está en ninguna salida: logs, cola, originales, vista y copia de seguridad.
        dump = ""
        pg_bin = it_support._pg_bin()
        if pg_bin:
            dump = subprocess.run([f"{pg_bin}/pg_dump", "-d", dsn], capture_output=True, text=True, check=True).stdout
            self.assertIn("originals", dump)
        outputs = {"log": log.getvalue(), "backup": dump,
                   "vista": json.dumps([view.sensors(st, "T1", now=cc.t), view.alerts(st, "T1"),
                                        view.events(st, "T1", "S1", 1000)], default=str)}
        for f in glob.glob(queue + "*"):
            outputs[f] = Path(f).read_bytes().decode("latin-1")
        with st.connect() as c:
            outputs["originales"] = "".join(bytes(r[0]).decode() + json.dumps(r[1]) for r in
                                            c.execute("SELECT raw, envelope FROM originals"))
        for where, text in outputs.items():
            with self.subTest(salida=where):
                self.assertNotIn(CANARY, text)


if __name__ == "__main__":
    unittest.main()
