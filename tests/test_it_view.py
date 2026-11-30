"""Vista mínima del piloto IT (H01; diseño §9 «Salud y control», «Tiempo y orden», «Evento tardío»)."""
import base64
import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import store
    import view
import agent as agent_mod  # noqa: E402

T0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)
ID = {"tenant_id": "T1", "sensor_id": "S1", "peer_cert_sha256": "ab" * 32}
AUTH = {"method": "basic", "outcome": "failed", "status": 401}


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class ViewTest(unittest.TestCase):
    def setUp(self):
        self.cc = Clock(T0)          # reloj del colector
        self.sc = Clock(T0)          # reloj del sensor
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.q = str(Path(tempfile.mkdtemp()) / "q.db")

    def agent(self):
        return agent_mod.Agent(self.q, tenant_id="T1", sensor_id="S1", now=self.sc)

    def push(self, a):
        a.settle(self.st.ingest(ID, a.batch()))

    def tick(self, a, seconds=10, beats=1):
        for _ in range(beats):
            self.sc.t += timedelta(seconds=seconds)
            self.cc.t += timedelta(seconds=seconds)
            a.heartbeat()
            self.push(a)

    def test_heartbeat_collector_timer_and_network_monitor_are_separate_sources(self):
        a = self.agent()
        self.tick(a, beats=3)
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertEqual(s["latido"]["produced"], 2, "cada latido cuenta lo producido antes que él")
        self.assertEqual(s["colector"]["state"], "activo")
        self.assertEqual(s["red"]["state"], "sin_fuente")

    def test_collector_timer_sees_silence_and_then_a_closed_hueco(self):
        a = self.agent()
        self.tick(a, beats=2)
        last = self.cc.t
        self.cc.t += timedelta(seconds=45)
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertEqual((s["colector"]["state"], s["colector"]["since"]), ("silencio", last))
        self.sc.t = self.cc.t
        self.tick(a)
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertEqual(s["colector"]["state"], "activo")
        self.assertEqual(s["colector"]["huecos"], [(last, self.cc.t)])

    def test_restart_shows_a_new_boot_and_declared_loss_shows_as_a_sequence_falta(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        a.emit("auth.result", AUTH, "A")
        items = a.batch()
        a.settle(self.st.ingest(ID, items[1:]))   # el 1 nunca llega
        self.cc.t += timedelta(seconds=1)
        self.q = str(Path(tempfile.mkdtemp()) / "q.db")   # restaurado sin su cola: el 1 se pierde
        b = self.agent()
        b.emit("auth.result", AUTH, "B")
        self.push(b)
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertEqual(len(s["boots"]), 2)
        self.assertEqual(s["boots"][0]["faltas"], [(1, 1)])
        self.assertEqual(s["boots"][1]["faltas"], [])

    def test_shifted_clock_keeps_original_time_and_shows_apparent_skew(self):
        a = self.agent()
        self.sc.t = T0 + timedelta(seconds=300)
        a.emit("auth.result", AUTH, "A")
        self.push(a)
        (e,) = view.events(self.st, "T1", "S1")
        self.assertEqual(e["observed_at"], "2026-11-25T10:05:00Z")
        self.assertEqual(e["received_at"], "2026-11-25T10:00:00Z")
        self.assertEqual(e["apparent_skew_s"], 300)
        self.assertEqual(e["clock"]["state"], "unknown")
        self.assertTrue(e["receipt_id"])

    def test_event_received_after_a_higher_sequence_is_marked_late(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        a.emit("auth.result", AUTH, "A")
        first, second = a.batch()
        self.st.ingest(ID, [second])
        self.cc.t += timedelta(seconds=5)
        self.st.ingest(ID, [first])
        ev = {e["sequence"]: e for e in view.events(self.st, "T1", "S1")}
        self.assertEqual((ev[1]["late"], ev[2]["late"]), (True, False))

    def test_only_a_credential_presentation_opens_an_alert_citing_its_evidence(self):
        a = self.agent()
        a.emit("protocol.request", {"class": "read", "credential": "absent", "outcome": "challenged",
                                    "status": 401, "profile": "it-minimo"}, "A")
        req = a.emit("protocol.request", {"class": "read", "credential": "present", "outcome": "challenged",
                                          "status": 401, "profile": "it-minimo"}, "B")
        auth = a.emit("auth.result", AUTH, "B", req)
        self.push(a)
        (al,) = view.alerts(self.st, "T1")
        self.assertEqual((al["rule"], al["sensor_id"], al["session_id"]), (view.RULE, "S1", "B"))
        self.assertEqual(al["evidence"], [auth, req])
        self.assertTrue(al["receipt_id"])

    def test_a_relation_never_crosses_tenants(self):
        a = self.agent()
        req = a.emit("protocol.request", {"class": "read", "credential": "present", "outcome": "challenged",
                                          "status": 401, "profile": "it-minimo"}, "A")
        self.push(a)
        other = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T2", sensor_id="S1", now=self.sc)
        auth = other.emit("auth.result", AUTH, "A", req)   # el sensor de T2 cita un evento de T1
        other.settle(self.st.ingest(ID | {"tenant_id": "T2"}, other.batch()))
        (al,) = view.alerts(self.st, "T2")
        self.assertEqual((al["evidence"], al["parent"]), ([auth], "pendiente"),
                         "el padre sólo se resuelve dentro del tenant: uno ajeno es como uno que no llegó")
        self.assertEqual(view.alerts(self.st, "T1"), [])

    def test_a_conflict_impugns_its_source(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        (item,) = a.batch()
        self.st.ingest(ID, [item])
        self.assertFalse(view.sensors(self.st, "T1", now=self.cc.t)[0]["impugnada"])
        raw = b'{"kind":"auth.result","method":"basic","outcome":"success","status":200}'
        forged = item | {"raw": base64.b64encode(raw).decode(), "raw_sha256": hashlib.sha256(raw).hexdigest()}
        self.assertEqual(self.st.ingest(ID, [forged])[0]["result"], "conflict")
        self.assertTrue(view.sensors(self.st, "T1", now=self.cc.t)[0]["impugnada"])

    def test_queue_state_comes_from_the_last_heartbeat(self):
        a = agent_mod.Agent(self.q, tenant_id="T1", sensor_id="S1", now=self.sc, max_queue_bytes=4000)
        for _ in range(20):
            a.emit("auth.result", AUTH, "A")
        self.push(a)
        a.heartbeat()   # tras vaciar la cola: lleva la pérdida contada
        self.push(a)
        (s,) = view.sensors(self.st, "T1", now=self.cc.t)
        self.assertGreater(s["latido"]["lost"], 0)
        self.assertEqual(s["incidents"], 0)
        self.assertIn("queue_full", s["lifecycle"])
