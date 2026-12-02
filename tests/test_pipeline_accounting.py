"""Contabilidad por fuente del pipeline (modules/pipeline/tools/accounting.py) y manifiesto v2."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PIPE = Path(__file__).resolve().parents[1] / "modules" / "pipeline"
FIXTURE = PIPE / "tests" / "fixtures" / "vector_metrics.prom"
MANIFEST = PIPE / "sample-logs" / "manifest.json"


def load(name):
    spec = importlib.util.spec_from_file_location(name, PIPE / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


acc = load("accounting")
gen = load("generate_sample_data")


class AccountingTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(MANIFEST.read_text())
        self.indexed = {s: v["indexed"] for s, v in self.manifest["sources"].items()}

    def table(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".prom", delete=False) as f:
            f.write(text)
        self.addCleanup(Path(f.name).unlink)
        return acc.table(acc.load_metrics(f.name))

    def test_prometheus_snapshot_matches_frozen_manifest_exactly(self):
        t = acc.table(acc.load_metrics(str(FIXTURE)))
        self.assertEqual(acc.check(self.manifest, t, self.indexed), [])
        self.assertEqual(t["sources"]["cowrie"], {"read": 4947, "invalid": 3, "ignored": 806, "to_sink": 4138})

    def test_metric_to_log_keeps_last_value_of_each_series(self):
        rows = []
        for value in (10, 4947):   # dos lecturas de la misma serie: cuenta la última, no la suma
            rows.append({"name": "component_sent_events_total", "kind": "absolute", "counter": {"value": value},
                         "tags": {"component_id": "src_cowrie", "output": "_default"}})
        t = self.table("\n".join(json.dumps(r) for r in rows))
        self.assertEqual(t["sources"]["cowrie"]["read"], 4947)

    def test_one_line_less_is_a_difference_not_a_tolerance(self):
        text = FIXTURE.read_text().replace(
            'component_id="src_web",component_kind="source",component_type="file",host="ci",output="_default"} 1173',
            'component_id="src_web",component_kind="source",component_type="file",host="ci",output="_default"} 1172')
        problems = acc.check(self.manifest, self.table(text), self.indexed)
        self.assertEqual(problems, ["web: read=1172 esperado 1173"])

    def test_indexed_short_by_one_source_is_reported_for_that_source(self):
        t = acc.table(acc.load_metrics(str(FIXTURE)))
        problems = acc.check(self.manifest, t, {**self.indexed, "opencanary": 691})
        self.assertEqual(problems, ["opencanary: indexed=691 esperado 692"])

    def test_sink_rejections_make_per_source_loss_unknown(self):
        text = FIXTURE.read_text() + (
            'vector_component_discarded_events_total{component_id="opensearch",intentional="false"} 5\n')
        t = self.table(text)
        self.assertIn("sink opensearch: rechazados=5 errores=0", acc.check(self.manifest, t, None))
        self.assertIn("DESCONOCIDA", acc.render(t, self.manifest, None))

    def ledger(self, *records):
        with tempfile.NamedTemporaryFile("w", suffix=".loss.jsonl", delete=False) as f:
            f.write("".join(json.dumps(r) + "\n" for r in records))
        self.addCleanup(Path(f.name).unlink)
        return Path(f.name)

    def test_producer_declared_loss_is_counted_for_its_source(self):
        # Dos vidas del proceso: cada alerta es acumulada dentro de su vida; se suman las últimas.
        start, stop = {"lifecycle": "start", "source": "web.jsonl"}, {"lifecycle": "stop", "source": "web.jsonl"}
        sat = {"alert": "saturation", "reason": "queue_full", "source": "web.jsonl", "magnitude": "exact"}
        led = self.ledger(start, {**sat, "lost": 3}, {**sat, "lost": 10}, stop,
                          start, {**sat, "lost": 2},
                          {**sat, "reason": "write_error", "alert": "write_error", "lost": 1}, stop)
        t = acc.table(acc.load_metrics(str(FIXTURE)))
        losses = acc.producer_losses(led)
        self.assertEqual(losses, {"web": {"lost": 13, "unknown": False}})
        self.assertEqual(acc.check(self.manifest, t, self.indexed, losses),
                         ["web: el productor declaró 13 eventos perdidos"])

    def test_two_ledgers_of_the_same_source_add_up(self):
        # p. ej. dos réplicas o un registro rotado: ninguna pérdida declarada pisa a otra.
        start = {"lifecycle": "start", "source": "web.jsonl"}
        sat = {"alert": "saturation", "reason": "queue_full", "source": "web.jsonl", "magnitude": "exact"}
        a, b = self.ledger(start, {**sat, "lost": 4}), self.ledger(start, {**sat, "lost": 5})
        self.assertEqual(acc.producer_losses(a, b), {"web": {"lost": 9, "unknown": False}})

    def test_missing_ledger_makes_its_source_loss_unknown(self):
        # El señuelo lo crea al arrancar: si no está, la ruta es otra o el registro se perdió.
        missing = Path(tempfile.gettempdir()) / "no-existe-winnie" / "web.loss.jsonl"
        self.assertEqual(acc.producer_losses(missing), {"web": {"lost": 0, "unknown": True}})

    def test_unclean_producer_stop_makes_its_loss_unknown(self):
        led = self.ledger({"lifecycle": "start", "source": "web.jsonl"},
                          {"alert": "unclean_stop", "source": "web.jsonl", "magnitude": "unknown", "lost": None},
                          {"lifecycle": "start", "source": "web.jsonl"}, {"lifecycle": "stop", "source": "web.jsonl"})
        losses = acc.producer_losses(led)
        self.assertEqual(losses, {"web": {"lost": 0, "unknown": True}})
        t = acc.table(acc.load_metrics(str(FIXTURE)))
        self.assertEqual(acc.check(self.manifest, t, self.indexed, losses),
                         ["web: pérdida en el productor de magnitud DESCONOCIDA (parada no limpia)"])

    def test_v1_manifest_is_rejected(self):
        t = acc.table(acc.load_metrics(str(FIXTURE)))
        self.assertEqual(len(acc.check({"expected_indexed": 6001}, t, None)), 1)


class ManifestV2Test(unittest.TestCase):
    def test_frozen_manifest_describes_its_files(self):
        m = json.loads(MANIFEST.read_text())
        self.assertEqual(m["manifest_version"], 2)
        self.assertEqual(m["provenance_class"], "synthetic")
        for src in m["sources"].values():
            data = (MANIFEST.parent / src["file"]).read_bytes()
            self.assertEqual(src["lines"], data.count(b"\n"))
            self.assertEqual(src["lines"], src["indexed"] + src["ignored"] + src["invalid"])
        self.assertEqual(sum(s["indexed"] for s in m["sources"].values()), m["expected_indexed"])

    def test_same_as_of_reproduces_frozen_bytes(self):
        m = json.loads(MANIFEST.read_text())
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, str(PIPE / "tools" / "generate_sample_data.py"),
                            "--as-of", m["as_of"], "--out", out], check=True, capture_output=True)
            got = json.loads((Path(out) / "manifest.json").read_text())
            self.assertEqual(got, m)
            for src in m["sources"].values():
                self.assertEqual((Path(out) / src["file"]).read_bytes(), (MANIFEST.parent / src["file"]).read_bytes())

    def test_run_id_depends_on_profile_time_and_parameters(self):
        as_of = gen.parse_as_of("2026-11-24T14:09:49Z")
        a = gen.run_id("synthetic", as_of, {"seed": 1})
        self.assertNotEqual(a, gen.run_id("synthetic", as_of, {"seed": 2}))
        self.assertTrue(a.startswith("synthetic-20261124T140949Z-"))
        with self.assertRaises(gen.argparse.ArgumentTypeError):
            gen.parse_as_of("2026-11-24T14:09:49")   # sin zona: ambiguo


if __name__ == "__main__":
    unittest.main()
