"""Diagnóstico de visibilidad (W06, GRAPH-GAP-001): silencio frente a cero eventos, huecos y reanudación."""
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

PIPE = Path(__file__).resolve().parents[1] / "modules" / "pipeline"
spec = importlib.util.spec_from_file_location("visibility", PIPE / "tools" / "visibility.py")
vis = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vis)

T0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)


def buckets(pattern):
    """'x' = hubo latido en ese periodo de 10 s, '.' = ninguno."""
    return [(T0 + timedelta(seconds=10 * i), 1 if c == "x" else 0) for i, c in enumerate(pattern)]


class DiagnoseTest(unittest.TestCase):
    def test_sensor_alive_without_attacks_is_zero_events_not_silence(self):
        d = vis.diagnose(buckets("xxxxxxxx"), events=0, ever_seen=True, container="healthy")
        self.assertEqual(d["state"], "cero_eventos")
        self.assertEqual(d["gaps"], [])

    def test_sensor_down_is_silence_since_its_last_heartbeat(self):
        d = vis.diagnose(buckets("xxxx....."), events=5, ever_seen=True, container="exited")
        self.assertEqual(d["state"], "silencio")
        self.assertEqual(d["since"], T0 + timedelta(seconds=30))
        self.assertIn("señuelo", d["cause"])

    def test_silence_with_a_healthy_sensor_points_at_the_pipeline(self):
        d = vis.diagnose(buckets("xxxx....."), events=5, ever_seen=True, container="healthy")
        self.assertEqual(d["state"], "silencio")
        self.assertIn("pipeline", d["cause"])

    def test_outage_then_resume_shows_a_closed_gap_not_continuity(self):
        d = vis.diagnose(buckets("xxx.....xxx"), events=2, ever_seen=True, container="healthy")
        self.assertEqual(d["state"], "activo")
        self.assertEqual(d["gaps"], [(T0 + timedelta(seconds=20), T0 + timedelta(seconds=80))])

    def test_two_missed_heartbeats_are_jitter_not_a_gap(self):
        d = vis.diagnose(buckets("xx..xxxx"), events=0, ever_seen=True, container="healthy")
        self.assertEqual(d["gaps"], [])
        self.assertEqual(d["state"], "cero_eventos")

    def test_source_with_no_data_ever_is_never_seen(self):
        d = vis.diagnose(buckets("......"), events=0, ever_seen=False, container="absent")
        self.assertEqual(d["state"], "nunca_visto")

    def test_unknown_container_state_does_not_invent_a_cause(self):
        d = vis.diagnose(buckets("xx......"), events=0, ever_seen=True, container=None)
        self.assertEqual(d["state"], "silencio")
        self.assertIn("desconocid", d["cause"])


class HeartbeatPanelTest(unittest.TestCase):
    def setUp(self):
        import json
        lines = (PIPE / "dashboards" / "honeypot.ndjson").read_text().splitlines()
        self.objs = {o["id"]: o for o in map(json.loads, lines)}
        self.json = json

    def query(self, vid):
        meta = self.objs[vid]["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
        return self.json.loads(meta)["query"]["query"]

    def test_dashboard_has_a_heartbeat_panel_per_source(self):
        self.assertIn("hp-heartbeat", self.objs)
        self.assertEqual(self.query("hp-heartbeat"), vis.HEALTH_KQL)

    def test_event_counts_and_series_leave_heartbeats_out(self):
        for vid in ("hp-total", "hp-by-service", "hp-ts-hour", "hp-ts-day"):
            with self.subTest(panel=vid):
                self.assertEqual(self.query(vid), f"not {vis.HEALTH_KQL}")


if __name__ == "__main__":
    unittest.main()
