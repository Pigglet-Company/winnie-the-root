"""Contrato IT v1.0 (H01; diseño §9 «Fixture de conformidad y contrato de lectura»)."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "it"))
import contract  # noqa: E402

FIX = ROOT / "contracts" / "it-v1" / "fixtures"
E2 = json.loads((FIX / "E2.json").read_text())


class ContractTest(unittest.TestCase):
    def test_design_fixture_e2_is_a_valid_v1_event(self):
        self.assertEqual(contract.problems(E2), [])

    def test_e2_original_bytes_match_their_hash(self):
        raw = (FIX / E2["raw_ref"]).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), E2["raw_sha256"])

    def test_original_is_the_minimal_record_the_listener_emits(self):
        raw = contract.original("auth.result", {"method": "basic", "outcome": "failed", "status": 401})
        self.assertEqual(raw, (FIX / "raw" / "E2.json").read_bytes())

    def test_unknown_kind_missing_identity_and_bad_hash_are_rejected(self):
        for field, value, reason in [("kind", "shell.exec", "kind"), ("sensor_id", "", "sensor_id"),
                                     ("raw_sha256", "abc", "raw_sha256"), ("sequence", 0, "sequence"),
                                     ("observed_at", "25/11/2026", "observed_at")]:
            with self.subTest(field=field):
                ev = copy.deepcopy(E2)
                ev[field] = value
                self.assertTrue(any(reason in p for p in contract.problems(ev)))

    def test_interaction_events_need_a_session_but_global_health_does_not(self):
        ev = copy.deepcopy(E2)
        ev["session_id"] = None
        self.assertTrue(contract.problems(ev))
        hb = copy.deepcopy(E2) | {"kind": "sensor.heartbeat", "session_id": None, "parent_event_id": None}
        self.assertEqual(contract.problems(hb), [])

    def test_observed_at_may_be_null_only_with_a_reason(self):
        ev = copy.deepcopy(E2) | {"observed_at": None}
        self.assertTrue(contract.problems(ev))
        ev["observed_at_reason"] = "clock_unavailable"
        self.assertEqual(contract.problems(ev), [])


if __name__ == "__main__":
    unittest.main()
