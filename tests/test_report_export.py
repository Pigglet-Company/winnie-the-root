"""Export para el informe y paneles sensibles (W06): sólo campos autorizados, texto inerte, clase de procedencia visible."""
import importlib.util
import json
import unittest
from pathlib import Path

PIPE = Path(__file__).resolve().parents[1] / "modules" / "pipeline"


def load(name):
    spec = importlib.util.spec_from_file_location(name, PIPE / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


exp = load("export_events")

EVENT = {
    "@timestamp": "2026-11-24T14:09:49Z", "event_id": "e1", "honeypot": "cowrie", "service": "ssh",
    "event_type": "auth_attempt", "src_ip": "203.0.113.7", "session_id": "s1",
    "auth": {"username": "root", "password": "hunter2", "success": False},
    "command": "=HYPERLINK(\"http://x\")", "http": {"query": "+cmd|' /C calc'!A0"},
    "ingest": {"run_id": "synthetic-1", "profile": "synthetic", "provenance": "synthetic",
               "raw_sha256": "ab" * 32},
    "raw": "línea original completa",
}


class ReportExportTest(unittest.TestCase):
    def test_tested_credentials_never_leave_in_the_report(self):
        # Diseño, tabla de privacidad: usuario y contraseña probados, «Salida sólo en evidence/1».
        self.assertNotIn("auth.password", exp.COLUMNS)
        self.assertNotIn("auth.username", exp.COLUMNS)
        out = json.dumps(exp.project(EVENT))
        self.assertNotIn("hunter2", out)
        self.assertNotIn('"root"', out)

    def test_ndjson_carries_only_authorized_fields(self):
        rec = exp.project(EVENT)
        self.assertEqual(set(rec), set(exp.COLUMNS))
        self.assertNotIn("raw", rec)
        self.assertIs(rec["auth.success"], False)

    def test_each_row_says_whether_it_is_synthetic(self):
        self.assertEqual(exp.project(EVENT)["ingest.provenance"], "synthetic")

    def test_payloads_are_exported_as_inert_text_not_formulas(self):
        row = exp.csv_row(EVENT)
        cells = dict(zip(exp.COLUMNS, row))
        self.assertEqual(cells["command"], "'=HYPERLINK(\"http://x\")")
        self.assertEqual(cells["http.query"], "'+cmd|' /C calc'!A0")
        self.assertEqual(cells["src_ip"], "203.0.113.7")


class SensitivePanelsTest(unittest.TestCase):
    def setUp(self):
        lines = (PIPE / "dashboards" / "honeypot.ndjson").read_text().splitlines()
        self.objs = {o["id"]: o for o in map(json.loads, lines)}

    def fields(self, vid):
        state = json.loads(self.objs[vid]["attributes"]["visState"])
        return [a["params"].get("field") for a in state["aggs"]]

    def test_sensitive_panels_split_real_from_synthetic(self):
        for vid in ("hp-top-passwords", "hp-top-commands", "hp-top-payloads"):
            with self.subTest(panel=vid):
                self.assertIn("ingest.provenance", self.fields(vid))

    def test_event_detail_shows_provenance(self):
        self.assertIn("ingest.provenance", self.objs["hp-search-events"]["attributes"]["columns"])


if __name__ == "__main__":
    unittest.main()
