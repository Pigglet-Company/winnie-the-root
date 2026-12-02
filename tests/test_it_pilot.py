"""H05: instrumentación del piloto (preacuerdo, asignación, mediciones, ejercicio PSIRT y acta).

Lo que se prueba es la instrumentación entregable en el repositorio. Las mediciones del cliente, su
autorización y las firmas del acta son evidencia del cliente y quedan fuera (ENTREGAS H05).
"""
import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "it"))
import pilot  # noqa: E402

PLAN = {
    "pilot_id": "P1", "tenant_id": "T1", "version": "sha256:" + "a" * 64,
    "use_case": "Credencial denegada en la intranet señuelo",
    "segment": "VLAN 120 (servidores de usuarios), donde no se espera tráfico hacia el señuelo",
    "expected_scanners": [{"source": "10.0.9.5", "window": "lunes 02:00-04:00", "owner": "equipo de vulnerabilidades"}],
    "population": {"sensors": 3, "consoles": 1},
    "operators": [{"id": "op-a", "role": "analista SOC"}, {"id": "op-b", "role": "analista SOC"}],
    "windows": [{"from": "2027-01-11T08:00:00Z", "to": "2027-02-05T18:00:00Z"}],
    "allowed_data": "perfil mínimo",
    "comparison": "contrabalanceada",
    "network_owner": "responsable de red del cliente",
    "data_owner": "responsable de datos del cliente",
    "stop_mechanism": "update.py retire en el sensor y corte de la zona en la pasarela",
}


class PlanTest(unittest.TestCase):
    def test_a_complete_pre_agreement_has_no_gaps(self):
        self.assertEqual(pilot.check_plan(PLAN), [])

    def test_each_missing_piece_of_the_pre_agreement_is_named(self):
        plan = copy.deepcopy(PLAN)
        for k in ("segment", "stop_mechanism", "data_owner"):
            del plan[k]
        plan["operators"] = plan["operators"][:1]
        plan["comparison"] = "a ojo"
        plan["windows"] = [{"from": "2027-02-05T18:00:00Z", "to": "2027-01-11T08:00:00Z"}]
        self.assertEqual(sorted(pilot.check_plan(plan)),
                         ["comparison", "data_owner", "operators", "segment", "stop_mechanism", "windows"])

    def test_expected_scanners_must_be_declared_even_if_there_are_none(self):
        plan = copy.deepcopy(PLAN)
        del plan["expected_scanners"]
        self.assertEqual(pilot.check_plan(plan), ["expected_scanners"])
        plan["expected_scanners"] = []
        self.assertEqual(pilot.check_plan(plan), [])


SCENARIOS = [f"E{i}" for i in range(1, 9)]


class AssignTest(unittest.TestCase):
    def test_each_operator_triages_every_scenario_once_with_half_of_them_on_each_arm(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=7)
        for op in ("op-a", "op-b"):
            mine = [t for t in a["tasks"] if t["operator"] == op]
            self.assertEqual(sorted(t["scenario"] for t in mine), SCENARIOS)
            self.assertEqual(sum(t["arm"] == "consola" for t in mine), 4)
            self.assertEqual(sorted(t["order"] for t in mine), list(range(1, 9)))
        for sc in SCENARIOS:   # cada escenario pasa por los dos brazos: su dificultad no favorece a ninguno
            self.assertEqual(sorted(t["arm"] for t in a["tasks"] if t["scenario"] == sc), ["consola", "logs"])

    def test_the_seed_is_recorded_and_reproduces_the_order(self):
        a, b, c = pilot.assign(PLAN, SCENARIOS, seed=7), pilot.assign(PLAN, SCENARIOS, seed=7), pilot.assign(PLAN, SCENARIOS, seed=8)
        self.assertEqual(a, b)
        self.assertEqual(a["seed"], 7)
        self.assertNotEqual([t["scenario"] for t in a["tasks"]], [t["scenario"] for t in c["tasks"]])

    def test_the_adjudicator_sees_codes_and_scenarios_but_neither_arm_nor_operator(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=7)
        self.assertEqual({frozenset(x) for x in a["adjudication"]}, {frozenset({"code", "scenario"})})
        self.assertEqual(sorted(x["code"] for x in a["adjudication"]), sorted(t["code"] for t in a["tasks"]))
        self.assertEqual(len({t["code"] for t in a["tasks"]}), 16)
        for t in a["tasks"]:
            self.assertNotIn(t["arm"], t["code"])
            self.assertNotIn(t["operator"], t["code"])

    def test_scenarios_that_cannot_be_balanced_are_refused(self):
        for scenarios in (["E1"], SCENARIOS[:3], SCENARIOS + ["E1"]):
            with self.assertRaises(pilot.PilotError):
                pilot.assign(PLAN, scenarios, seed=1)
        bad = copy.deepcopy(PLAN)
        del bad["comparison"]
        with self.assertRaisesRegex(pilot.PilotError, "plan_incomplete:comparison"):
            pilot.assign(bad, SCENARIOS, seed=1)


def obs(metric, value, **kw):
    return {"metric": metric, "value": value, "tenant_id": "T1", "provenance": "live", **kw}


class MeasureTest(unittest.TestCase):
    def test_a_quantile_comes_with_its_sample_size_and_a_distribution_free_interval(self):
        m = pilot.measure(PLAN, [obs("install_s", float(v)) for v in range(1, 21)])["metrics"]["install_s"]
        p50 = m["p50"]
        self.assertEqual((p50["value"], p50["n"], p50["ci95"], p50["status"]), (10.0, 20, [6.0, 15.0], "medido"))

    def test_a_quantile_the_sample_cannot_bound_stays_pending_and_says_how_many_are_needed(self):
        m = pilot.measure(PLAN, [obs("install_s", float(v)) for v in range(1, 21)])["metrics"]["install_s"]
        self.assertEqual((m["p90"]["status"], m["p90"]["ci95"], m["p90"]["need_n"]), ("pendiente", None, 36))
        none = pilot.measure(PLAN, [])["metrics"]["search_ms"]["p95"]
        self.assertEqual((none["status"], none["n"]), ("pendiente", 0))

    def test_failed_attempts_are_kept_and_counted_apart_from_the_durations(self):
        o = [obs("install_s", 100.0 + v) for v in range(8)] + [obs("install_s", None, ok=False) for _ in range(2)]
        m = pilot.measure(PLAN, o)["metrics"]["install_s"]
        self.assertEqual((m["attempts"], m["failed"], m["p50"]["n"]), (10, 2, 8))
        self.assertEqual([round(x, 3) for x in m["success"]["ci95"]], [0.49, 0.943])   # Wilson, 8 de 10

    def test_a_proportion_carries_its_wilson_interval(self):
        o = [obs("session_resolved", v) for v in [True] * 8 + [False] * 2]
        m = pilot.measure(PLAN, o)["metrics"]["session_resolved"]
        self.assertEqual((m["value"], m["n"]), (0.8, 10))
        self.assertEqual([round(x, 3) for x in m["ci95"]], [0.49, 0.943])

    def test_synthetic_and_foreign_observations_never_count(self):
        o = [obs("install_s", 1.0, provenance="synthetic"), obs("install_s", 1.0, tenant_id="T2"),
             obs("install_s", 1.0, provenance="historical")]
        r = pilot.measure(PLAN, o)
        self.assertEqual(r["metrics"]["install_s"]["attempts"], 0)
        self.assertEqual(r["rejected"], {"synthetic": 1, "otro tenant": 1, "historical": 1})

    def test_a_loss_of_unknown_size_makes_the_loss_unknown_not_zero(self):
        o = [obs("events_produced", 1000), obs("events_lost", 3)]
        self.assertEqual(pilot.measure(PLAN, o)["metrics"]["loss"]["value"], 0.003)
        lost = pilot.measure(PLAN, o + [obs("events_lost", None)])["metrics"]["loss"]
        self.assertEqual((lost["value"], lost["status"]), (None, "desconocida"))
        self.assertEqual(pilot.measure(PLAN, [])["metrics"]["loss"]["status"], "pendiente")


def ev(step, at, by="ana", ack=True):
    e = {"step": step, "at": at, "by": by}
    if ack and step in pilot.SUBMISSIONS:
        e["ack"] = {"from": "CSIRT coordinador (ensayo)", "at": at}
    return e


VULN = {
    "exercise_id": "X1", "situation": "vulnerabilidad explotada activamente", "holder": "ana", "deputy": "luis",
    "applicability": {"decided_by": "responsable de aplicabilidad", "as_of": "2027-03-01", "applies": True,
                      "basis": "producto con elementos digitales comercializado en la UE"},
    "events": [ev("recepcion_cvd", "2027-01-12T08:00:00Z"), ev("conocimiento", "2027-01-12T10:00:00Z"),
               ev("triaje", "2027-01-12T12:00:00Z", by="luis"),
               ev("aviso_inicial", "2027-01-13T09:00:00Z", by="luis"),
               ev("notificacion", "2027-01-15T09:59:00Z"), ev("mitigacion", "2027-01-16T10:00:00Z"),
               ev("medida_correctora", "2027-01-20T10:00:00Z"), ev("informe_final", "2027-02-03T10:00:00Z")],
}


class PsirtTest(unittest.TestCase):
    def test_an_exercise_within_the_article_14_clock_with_both_people_and_acks_passes(self):
        r = pilot.psirt(VULN)
        self.assertEqual(r["result"], "superado", r)
        self.assertEqual({k: (v["due"], v["status"]) for k, v in r["deadlines"].items()},
                         {"aviso_inicial": ("2027-01-13T10:00:00Z", "cumplido"),
                          "notificacion": ("2027-01-15T10:00:00Z", "cumplido"),
                          "informe_final": ("2027-02-03T10:00:00Z", "cumplido")})

    def test_a_late_notification_fails_the_exercise(self):
        x = copy.deepcopy(VULN)
        x["events"][4] = ev("notificacion", "2027-01-15T10:01:00Z")
        r = pilot.psirt(x)
        self.assertEqual((r["deadlines"]["notificacion"]["status"], r["result"]), ("incumplido", "no superado"))

    def test_a_severe_incident_closes_one_month_after_its_notification(self):
        x = copy.deepcopy(VULN)
        x["situation"] = "incidente grave"
        x["events"] = [ev("conocimiento", "2027-01-30T09:00:00Z"), ev("triaje", "2027-01-30T10:00:00Z", by="luis"),
                       ev("aviso_inicial", "2027-01-31T08:00:00Z"), ev("notificacion", "2027-01-31T09:00:00Z"),
                       ev("mitigacion", "2027-02-01T09:00:00Z"), ev("informe_final", "2027-02-28T09:00:00Z")]
        r = pilot.psirt(x)
        self.assertEqual(r["deadlines"]["informe_final"]["due"], "2027-02-28T09:00:00Z")
        self.assertEqual(r["result"], "superado", r)

    def test_a_missing_ack_step_or_deputy_fails_the_exercise(self):
        x = copy.deepcopy(VULN)
        del x["events"][3]["ack"]
        self.assertEqual(pilot.psirt(x)["missing_acks"], ["aviso_inicial"])
        self.assertEqual(pilot.psirt(x)["result"], "no superado")
        x = copy.deepcopy(VULN)
        for e in x["events"]:
            e["by"] = "ana"
        self.assertEqual((pilot.psirt(x)["participants"], pilot.psirt(x)["result"]),
                         ({"holder": True, "deputy": False}, "no superado"))
        x = copy.deepcopy(VULN)
        del x["events"][0]                     # sin recepción CVD
        self.assertEqual(pilot.psirt(x)["missing_steps"], ["recepcion_cvd"])

    def test_without_an_applicability_decision_the_exercise_stays_pending(self):
        x = copy.deepcopy(VULN)
        del x["applicability"]
        self.assertEqual(pilot.psirt(x)["result"], "pendiente")
        x["applicability"] = {"decided_by": "responsable de aplicabilidad", "as_of": "2027-03-01", "applies": False,
                              "basis": "fuera del ámbito"}
        r = pilot.psirt(x)
        self.assertEqual((r["result"], r["deadlines"]["aviso_inicial"]["status"]), ("no aplicable", "no aplicable"))


def full_pilot(skip=()):
    """Observaciones en vivo suficientes para acotar cada cuantil (p99 necesita 368)."""
    n = {"install_s": 36, "first_event_s": 36, "search_ms": 72, "ingest_eps": 368, "queue_bytes": 72, "recovery_s": 36}
    o = [obs(m, float(i + 1)) for m, k in n.items() if m not in skip for i in range(k)]
    o += [obs(m, True) for m in pilot.PROPORTIONS if m not in skip for _ in range(20)]
    o += [obs("events_produced", 10000), obs("events_lost", 2), obs("cost_eur", 900.0), obs("support_h", 12.5)]
    return o


PROPOSAL = {"decision": "promover", "slo": {"install_s.p90": 1800, "search_ms.p95": 2000},
            "support": "8x5 con respuesta en 1 día laborable, financiado por la cuota anual",
            "repeat_findings": []}


class RecordTest(unittest.TestCase):
    def test_a_measured_pilot_with_a_passed_psirt_exercise_records_its_promotion_unsigned(self):
        a = pilot.record(PLAN, pilot.measure(PLAN, full_pilot()), [pilot.psirt(VULN)], PROPOSAL)
        self.assertEqual((a["decision"], a["pending"], a["version"]), ("promover", [], PLAN["version"]))
        self.assertEqual(a["targets"]["slo"], {"install_s.p90": 1800, "search_ms.p95": 2000})
        self.assertEqual(a["observed"]["install_s.p90"]["value"], 33.0)
        self.assertEqual(a["status"], "borrador sin firmar")
        self.assertIn("cliente", a["signatures_pending"])

    def test_missing_data_leaves_the_promotion_pending_and_names_the_observation_that_resolves_it(self):
        o = full_pilot(skip=("install_s",)) + [obs("install_s", float(v)) for v in range(1, 21)]
        a = pilot.record(PLAN, pilot.measure(PLAN, o), [pilot.psirt(VULN)], dict(PROPOSAL, slo={"search_ms.p95": 2000}))
        self.assertEqual((a["decision"], a["requested"]), ("pendiente", "promover"))
        self.assertIn({"what": "install_s.p90", "have_n": 20, "need_n": 36}, a["pending"])

    def test_a_synthetic_benchmark_never_stands_in_for_the_pilot(self):
        o = [dict(x, provenance="synthetic") for x in full_pilot()]
        a = pilot.record(PLAN, pilot.measure(PLAN, o), [pilot.psirt(VULN)], dict(PROPOSAL, slo={}))
        self.assertEqual(a["decision"], "pendiente")
        self.assertEqual(a["excluded"], {"synthetic": len(o)})

    def test_an_slo_is_only_fixed_on_something_measured(self):
        o = full_pilot(skip=("search_ms",))
        with self.assertRaisesRegex(pilot.PilotError, "slo_unmeasured:search_ms.p95"):
            pilot.record(PLAN, pilot.measure(PLAN, o), [pilot.psirt(VULN)], PROPOSAL)

    def test_without_a_passed_psirt_exercise_promotion_stays_pending(self):
        x = copy.deepcopy(VULN)
        del x["applicability"]
        a = pilot.record(PLAN, pilot.measure(PLAN, full_pilot()), [pilot.psirt(x)], PROPOSAL)
        self.assertEqual(a["decision"], "pendiente")
        self.assertIn({"what": "psirt", "need": "un ejercicio superado o no aplicable por decisión de su responsable"},
                      a["pending"])

    def test_repeating_needs_the_finding_that_demands_it_and_suspending_needs_no_data(self):
        m = pilot.measure(PLAN, [])
        with self.assertRaisesRegex(pilot.PilotError, "repeat_without_finding"):
            pilot.record(PLAN, m, [], dict(PROPOSAL, decision="corregir_repetir", slo={}))
        a = pilot.record(PLAN, m, [], dict(PROPOSAL, decision="corregir_repetir", slo={},
                                           repeat_findings=["pérdida desconocida tras el corte del día 14"]))
        self.assertEqual((a["decision"], a["repeat_findings"]), ("corregir_repetir", ["pérdida desconocida tras el corte del día 14"]))
        self.assertEqual(pilot.record(PLAN, m, [], dict(PROPOSAL, decision="suspender", slo={}))["decision"], "suspender")
        with self.assertRaisesRegex(pilot.PilotError, "unknown_decision"):
            pilot.record(PLAN, m, [], dict(PROPOSAL, decision="aprobar"))


class CliTest(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = pilot.main([str(a) for a in argv])
        return rc, out.getvalue()

    def test_the_pilot_runs_from_files_and_the_adjudicator_file_carries_no_arm(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "plan.json").write_text(json.dumps(PLAN))
            (d / "escenarios.txt").write_text("\n".join(SCENARIOS) + "\n")
            (d / "obs.jsonl").write_text("".join(json.dumps(o) + "\n" for o in full_pilot()))
            (d / "x1.json").write_text(json.dumps(VULN))
            (d / "propuesta.json").write_text(json.dumps(PROPOSAL))
            self.assertEqual(self.run_cli("plan", d / "plan.json")[0], 0)
            rc, _ = self.run_cli("assign", d / "plan.json", "--scenarios", d / "escenarios.txt", "--seed", 7,
                                 "--out", d / "asignacion.json", "--adjudication", d / "adjudicacion.json")
            self.assertEqual(rc, 0)
            self.assertNotIn("consola", (d / "adjudicacion.json").read_text())
            self.assertIn("consola", (d / "asignacion.json").read_text())
            rc, _ = self.run_cli("record", d / "plan.json", d / "obs.jsonl", "--psirt", d / "x1.json",
                                 "--proposal", d / "propuesta.json", "--out", d / "acta.json")
            self.assertEqual((rc, json.loads((d / "acta.json").read_text())["decision"]), (0, "promover"))
            bad = dict(PLAN)
            del bad["segment"]
            (d / "plan.json").write_text(json.dumps(bad))
            rc, out = self.run_cli("plan", d / "plan.json")
            self.assertEqual((rc, out.strip()), (1, "falta en el preacuerdo: segment"))


if __name__ == "__main__":
    unittest.main()
