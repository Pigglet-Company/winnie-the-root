"""Caso DEMO-1: vigilancia del colector y reconstrucción del caso (H03; diseño §10 «Eventos», «Grafo»)."""
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from it_support import fresh_db
from test_it_view import ID, T0, Clock

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import store
import agent as agent_mod  # noqa: E402


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class WatchdogTest(unittest.TestCase):
    """E5 y E7: el colector produce sus propios originales con recibo, como productor C1."""

    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.a = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T1", sensor_id="S1",
                                 now=self.cc)

    def at(self, seconds):
        self.cc.t = T0 + timedelta(seconds=seconds)

    def push(self):
        return self.a.settle(self.st.ingest(ID, self.a.batch()))

    def own(self):
        with self.st.connect() as c:
            rows = c.execute("""SELECT envelope, raw, receipt FROM originals WHERE tenant_id='T1' AND sensor_id='C1'
                                ORDER BY sequence""").fetchall()
        return [(env, json.loads(bytes(raw)), receipt) for env, raw, receipt in rows]

    def test_overdue_heartbeat_and_first_reception_after_it_are_collector_originals(self):
        self.at(5)
        e4 = self.a.heartbeat()
        self.at(6)
        self.push()
        self.at(35)
        self.assertEqual(self.st.watch(), [], "a los 29 s aún no vence")
        self.at(36)
        (e5_id,) = self.st.watch()
        self.assertEqual(self.st.watch(), [], "un vencimiento se registra una sola vez")
        self.at(61)
        e6 = self.a.emit("sensor.lifecycle", {"event": "start"}, None)
        self.push()
        (e5, e7) = self.own()
        self.assertEqual(e5[0]["event_id"], e5_id)
        self.assertEqual([(env["sensor_id"], env["sequence"], env["kind"], env["observed_at"])
                          for env, _, _ in (e5, e7)],
                         [("C1", 1, "collector.visibility", "2026-11-25T10:00:36Z"),
                          ("C1", 2, "collector.visibility", "2026-11-25T10:01:01Z")])
        self.assertEqual(e5[0]["boot_id"], e7[0]["boot_id"])
        self.assertEqual(e5[1], {"kind": "collector.visibility", "event": "heartbeat_overdue", "sensor_id": "S1",
                                 "last_event_id": e4, "last_received_at": "2026-11-25T10:00:06Z",
                                 "deadline_s": 30})
        self.assertEqual(e7[1], {"kind": "collector.visibility", "event": "reception_resumed", "sensor_id": "S1",
                                 "event_id": e6, "after_event_id": e5_id})
        self.assertEqual(e7[0]["parent_event_id"], e5_id)
        for _, _, receipt in (e5, e7):
            self.assertTrue(store.verify_receipt(self.st.public_key(), receipt))
        self.at(62)
        self.a.emit("sensor.lifecycle", {"event": "ready"}, None)
        self.push()
        self.assertEqual(len(self.own()), 2, "sólo la primera recepción tras el aviso")


if __name__ == "__main__":
    unittest.main()
