"""Agente del sensor IT (H01; diseño §9 «Frontera de persistencia», «Salud y control», TIME-001)."""
import base64
import hashlib
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "it"))
import agent as agent_mod  # noqa: E402
import contract  # noqa: E402

T0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)
AUTH = {"method": "basic", "outcome": "failed", "status": 401}


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


class AgentTest(unittest.TestCase):
    def setUp(self):
        self.db = str(Path(tempfile.mkdtemp()) / "queue.db")
        self.clock = Clock()

    def agent(self, **kw):
        return agent_mod.Agent(self.db, tenant_id="T1", sensor_id="S1", now=self.clock, **kw)

    def test_each_event_gets_identity_once_and_exact_original_bytes(self):
        a = self.agent()
        eid = a.emit("auth.result", AUTH, "A")
        (item,) = a.batch()
        raw = base64.b64decode(item["raw"])
        self.assertEqual(raw, b'{"kind":"auth.result","method":"basic","outcome":"failed","status":401}')
        self.assertEqual(item["raw_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((item["event_id"], item["sequence"], item["observed_at"]),
                         (eid, 1, "2026-11-25T10:00:00Z"))
        self.assertEqual(contract.problems(item), [])
        self.assertEqual(a.batch()[0], item, "reintentar no recodifica ni reasigna identidad")

    def test_sequence_grows_within_a_boot_and_a_restart_opens_a_new_boot(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        a.emit("auth.result", AUTH, "A")
        b = self.agent()
        b.emit("auth.result", AUTH, "B")
        items = b.batch()
        self.assertEqual([i["sequence"] for i in items], [1, 2, 1])
        self.assertEqual(items[0]["boot_id"], items[1]["boot_id"])
        self.assertNotEqual(items[1]["boot_id"], items[2]["boot_id"])

    def test_delivery_loop_retries_after_a_transport_failure_and_drains_the_queue(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        calls = []

        def post(items):
            calls.append(len(items))
            if len(calls) == 1:
                raise OSError("colector caído")
            return [{"event_id": i["event_id"], "result": "accepted"} for i in items]
        stop = a.start_delivery(post, idle_s=0.01, backoff_s=0.01)
        for _ in range(200):
            if a.state()["queued"] == 0:
                break
            threading.Event().wait(0.01)
        stop.set()
        self.assertEqual((a.state()["queued"], a.state()["acked"]), (0, 1))
        self.assertGreaterEqual(len(calls), 2)

    def test_counters_balance_after_filling_and_draining_the_queue(self):
        a = self.agent(max_queue_bytes=4000)
        for _ in range(20):
            a.emit("auth.result", AUTH, "A")
        a.settle([{"event_id": i["event_id"], "result": "accepted"} for i in a.batch()])
        a.settle([{"event_id": i["event_id"], "result": "duplicate"} for i in a.batch()])
        s = a.state()
        self.assertGreater(s["lost"], 0)
        self.assertEqual(s["produced"], s["acked"] + s["duplicate"] + s["lost"] + s["queued"])

    def test_items_set_aside_still_count_against_the_queue_limit(self):
        a = self.agent(max_queue_bytes=4000)
        for _ in range(20):
            a.emit("auth.result", AUTH, "A")
        a.settle([{"event_id": i["event_id"], "result": "rejected", "reason": "x"} for i in a.batch()])
        self.assertIsNone(a.emit("auth.result", AUTH, "A"), "lo apartado sigue ocupando disco")

    def test_items_set_aside_expire_with_the_original_term_and_queued_items_stay(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        kept = a.emit("auth.result", AUTH, "A")
        a.settle([{"event_id": i["event_id"], "result": "rejected", "reason": "x"} for i in a.batch()
                  if i["event_id"] != kept])
        self.clock.now = T0 + timedelta(days=7)
        a.heartbeat()
        self.assertEqual(a.state()["held"], 1, "antes del plazo lo apartado sigue")
        self.clock.now = T0 + timedelta(days=7, seconds=1)
        a.heartbeat()
        s = a.state()
        self.assertEqual((s["held"], s["queued"]), (0, 3), "caduca lo apartado; lo pendiente (y los latidos) siguen")

    def test_counters_belong_to_their_boot(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        b = self.agent()
        self.assertEqual((a.state()["produced"], b.state()["produced"]), (1, 0))

    def test_batches_respect_item_and_byte_limits(self):
        a = self.agent()
        for _ in range(agent_mod.MAX_ITEMS + 5):
            a.emit("auth.result", AUTH, "A")
        self.assertEqual(len(a.batch()), agent_mod.MAX_ITEMS)
        self.assertLessEqual(len(a.batch(max_bytes=1000)), 3)

    def test_settle_keeps_retry_rejection_duplicate_and_conflict_apart(self):
        a = self.agent()
        ids = [a.emit("auth.result", AUTH, "A") for _ in range(4)]
        a.settle([{"event_id": ids[0], "result": "accepted", "receipt_id": "R1"},
                  {"event_id": ids[1], "result": "duplicate", "receipt_id": "R0"},
                  {"event_id": ids[2], "result": "conflict", "reason": "content_mismatch"},
                  {"event_id": ids[3], "result": "retry", "reason": "busy"}])
        self.assertEqual([i["event_id"] for i in a.batch()], [ids[3]])
        s = a.state()
        self.assertEqual((s["acked"], s["duplicate"], s["rejected"], s["conflict"], s["queued"]), (1, 1, 0, 1, 1))

    def test_full_queue_counts_loss_and_reserves_one_incident(self):
        a = self.agent(max_queue_bytes=4000)
        for _ in range(20):
            a.emit("auth.result", AUTH, "A")
        s = a.state()
        self.assertGreater(s["lost"], 0)
        self.assertEqual(s["produced"], 21, "las 20 ocurrencias más la incidencia")
        kinds = [i["kind"] for i in a.batch()]
        self.assertEqual(kinds.count("sensor.lifecycle"), 1, "una incidencia de cola llena, no una por pérdida")

    def test_shifted_sensor_clock_keeps_the_original_time(self):
        a = self.agent()
        self.clock.now = T0 + timedelta(seconds=300)
        a.emit("auth.result", AUTH, "A")
        self.assertEqual(a.batch()[0]["observed_at"], "2026-11-25T10:05:00Z")

    def test_heartbeat_is_global_health_with_counters(self):
        a = self.agent()
        a.emit("auth.result", AUTH, "A")
        a.heartbeat()
        hb = a.batch()[-1]
        self.assertEqual((hb["kind"], hb["session_id"]), ("sensor.heartbeat", None))
        self.assertEqual(contract.problems(hb), [])
        data = json_data(hb)
        self.assertEqual(data["produced"], 1)
        self.assertEqual(data["period_s"], 10)


def json_data(item):
    import json
    return json.loads(base64.b64decode(item["raw"]))


if __name__ == "__main__":
    unittest.main()


class EncryptedVolumeTest(unittest.TestCase):
    def fake(self, dm_uuid):
        d = Path(tempfile.mkdtemp())
        (d / "mountinfo").write_text(
            "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
            f"40 22 253:0 / {d}/q rw - ext4 /dev/mapper/q rw\n")
        (d / "q").mkdir()
        (d / "sys" / "dm-0" / "dm").mkdir(parents=True)
        (d / "sys" / "dm-0" / "dev").write_text("253:0\n")
        (d / "sys" / "dm-0" / "dm" / "uuid").write_text(dm_uuid)
        return d

    def test_queue_on_luks_mapping_is_accepted(self):
        d = self.fake("CRYPT-LUKS2-abc-q\n")
        self.assertTrue(agent_mod.on_encrypted_volume(f"{d}/q/queue.db", f"{d}/mountinfo", f"{d}/sys"))

    def test_plain_disk_or_plain_device_mapper_is_refused(self):
        d = self.fake("LVM-xyz\n")
        self.assertFalse(agent_mod.on_encrypted_volume(f"{d}/q/queue.db", f"{d}/mountinfo", f"{d}/sys"))
        self.assertFalse(agent_mod.on_encrypted_volume(f"{d}/other.db", f"{d}/mountinfo", f"{d}/sys"))
