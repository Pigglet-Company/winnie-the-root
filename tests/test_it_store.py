"""Custodia del colector IT (H01; diseño §9 «Frontera de persistencia», «Evento tardío», «Errores»)."""
import base64
import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from it_support import fresh_db

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:   # sin dependencias del colector (it/requirements.txt)
    store = None
else:
    import store
import agent as agent_mod  # noqa: E402

T0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)
AUTH = {"method": "basic", "outcome": "failed", "status": 401}
ID = {"tenant_id": "T1", "sensor_id": "S1", "peer_cert_sha256": "ab" * 32}


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class StoreTest(unittest.TestCase):
    def setUp(self):
        self.store = store.Store(fresh_db(), collector_id="C1", signing_key=store.new_signing_key(),
                                 now=lambda: T0 + timedelta(seconds=3))
        self.store.migrate()
        self.agent = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T1", sensor_id="S1",
                                     now=lambda: T0)

    def items(self, n=1):
        for _ in range(n):
            self.agent.emit("auth.result", AUTH, "A")
        return self.agent.batch()

    def test_accepted_item_keeps_exact_bytes_and_a_verifiable_receipt(self):
        (item,) = self.items()
        (r,) = self.store.ingest(ID, [item])
        self.assertEqual(r["result"], "accepted")
        self.assertEqual(r["received_at"], "2026-11-25T10:00:03Z")
        ev = self.store.event(ID["tenant_id"], item["event_id"])
        self.assertEqual(ev["raw"], base64.b64decode(item["raw"]))
        self.assertEqual(ev["envelope"]["observed_at"], "2026-11-25T10:00:00Z")
        self.assertEqual((ev["envelope"]["policy"], ev["envelope"]["expires_at"]),
                         ("IT-7d-v1", "2026-12-02T10:00:03Z"))
        self.assertTrue(store.verify_receipt(self.store.public_key(), ev["receipt"]))

    def test_lost_ack_then_same_bytes_returns_the_first_receipt(self):
        (item,) = self.items()
        first = self.store.ingest(ID, [item])[0]
        again = self.store.ingest(ID, [item])[0]
        self.assertEqual((again["result"], again["receipt_id"]), ("duplicate", first["receipt_id"]))
        self.assertEqual(self.store.count(), 1)

    def test_two_legitimate_occurrences_with_equal_bytes_are_two_events(self):
        a, b = self.items(2)
        self.assertEqual(a["raw"], b["raw"])
        res = self.store.ingest(ID, [a, b])
        self.assertEqual([r["result"] for r in res], ["accepted", "accepted"])
        self.assertNotEqual(res[0]["receipt_id"], res[1]["receipt_id"])

    def test_same_identity_with_other_bytes_is_a_conflict_that_keeps_the_first(self):
        (item,) = self.items()
        self.store.ingest(ID, [item])
        forged = copy.deepcopy(item)
        raw = b'{"kind":"auth.result","method":"basic","outcome":"success","status":200}'
        forged["raw"] = base64.b64encode(raw).decode()
        forged["raw_sha256"] = __import__("hashlib").sha256(raw).hexdigest()
        (r,) = self.store.ingest(ID, [forged])
        self.assertEqual(r["result"], "conflict")
        self.assertEqual(self.store.event("T1", item["event_id"])["raw"], base64.b64decode(item["raw"]))
        self.assertEqual(self.store.incidents()[0]["reason"], "content_mismatch")

    def test_reused_sequence_under_a_new_identity_is_a_conflict(self):
        (item,) = self.items()
        self.store.ingest(ID, [item])
        twin = copy.deepcopy(item) | {"event_id": "11111111-1111-4111-8111-111111111111"}
        self.assertEqual(self.store.ingest(ID, [twin])[0]["result"], "conflict")
        self.assertEqual(self.store.incidents()[0]["reason"], "sequence_reused")

    def test_another_sensor_replaying_an_identity_is_a_conflict_not_the_first_receipt(self):
        (item,) = self.items()
        self.store.ingest(ID, [item])
        other = {**ID, "sensor_id": "S2"}
        (r,) = self.store.ingest(other, [item | {"sensor_id": "S2"}])
        self.assertEqual(r["result"], "conflict")
        self.assertNotIn("receipt_id", r)

    def test_a_failure_while_storing_one_item_asks_to_retry_that_item_only(self):
        a, b = self.items(2)
        with psycopg.connect(self.store.dsn, autocommit=True) as c:
            c.execute("ALTER TABLE originals ADD CONSTRAINT t_only_seq1 CHECK (sequence = 1)")
        results = self.store.ingest(ID, [a, b])
        self.assertEqual([r["result"] for r in results], ["accepted", "retry"])
        self.assertEqual(self.store.count(), 1)

    def test_identity_mismatch_and_bad_hash_are_rejected_without_keeping_payload(self):
        a, b = self.items(2)
        b["raw_sha256"] = "0" * 64
        res = self.store.ingest({**ID, "sensor_id": "S2"}, [a]) + self.store.ingest(ID, [b])
        self.assertEqual([(r["result"], r["reason"]) for r in res],
                         [("rejected", "identity_mismatch"), ("rejected", "hash_mismatch")])
        self.assertEqual(self.store.count(), 0)
        self.assertEqual(self.store.rejections(), {("S2", "identity_mismatch"): 1, ("S1", "hash_mismatch"): 1})

    def test_oversized_original_is_rejected(self):
        (item,) = self.items()
        big = b"x" * (agent_mod.MAX_ITEM + 1)
        item |= {"raw": base64.b64encode(big).decode(), "raw_sha256": __import__("hashlib").sha256(big).hexdigest()}
        self.assertEqual(self.store.ingest(ID, [item])[0]["reason"], "too_large")

    def test_receipt_covers_context_original_and_reception_clock(self):
        (item,) = self.items()
        self.store.ingest(ID, [item])
        rec = self.store.event("T1", item["event_id"])["receipt"]
        body = json.loads(rec["body"])
        self.assertEqual(body["raw_sha256"], item["raw_sha256"])
        self.assertEqual(body["received_at"], "2026-11-25T10:00:03Z")
        self.assertEqual(len(body["context_sha256"]), 64)
        rec["body"] = rec["body"].replace("10:00:03", "10:00:04")
        self.assertFalse(store.verify_receipt(self.store.public_key(), rec))


@unittest.skipIf(store is None or fresh_db() is None, "sin PostgreSQL o dependencias del colector")
class ConsoleSchemaTest(unittest.TestCase):
    """Esquema de la consola (H04d; diseño §12, Consola: expandir→leer ambas→contraer)."""

    def console(self, dsn):
        return store.Store(dsn, collector_id="C1", signing_key=store.new_signing_key())

    def test_a_console_records_its_schema_and_refuses_one_it_cannot_read(self):
        dsn = fresh_db()
        self.console(dsn).migrate()
        with psycopg.connect(dsn) as c:
            self.assertEqual(store.console_schema(c), store.CONSOLE_SCHEMA)
            c.execute("UPDATE schema_meta SET version = %s", (store.CONSOLE_READS[1] + 1,))   # la escribió otra
        with self.assertRaises(store.ConsoleSchemaError) as e:
            self.console(dsn).migrate()
        self.assertEqual(str(e.exception), f"console_schema:{store.CONSOLE_READS[1] + 1}")
        with psycopg.connect(dsn) as c:
            self.assertEqual(store.console_schema(c), store.CONSOLE_READS[1] + 1, "no la rebaja")

    def test_a_console_from_before_the_schema_record_is_read_as_schema_1(self):
        dsn = fresh_db()
        self.console(dsn).migrate()
        with psycopg.connect(dsn) as c:
            c.execute("DROP TABLE schema_meta")
            self.assertEqual(store.console_schema(c), 1)
        with psycopg.connect(fresh_db()) as c:
            self.assertEqual(store.console_schema(c), 0, "consola vacía")


if __name__ == "__main__":
    unittest.main()
