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
    "profile": "IT on-prem sin salida al proveedor, perfil mínimo de datos",
    "topology": "3 sensores en VLAN 120 tras la pasarela; 1 consola en la red de gestión",
    "expected_scanners": [{"source": "10.0.9.5", "window": "lunes 02:00-04:00", "owner": "equipo de vulnerabilidades"}],
    "population": {"sensors": 3, "consoles": 1},
    "operators": [{"id": "op-a", "role": "analista SOC"}, {"id": "op-b", "role": "analista SOC"}],
    "windows": [{"from": "2027-01-11T08:00:00Z", "to": "2027-02-05T18:00:00Z"}],
    "allowed_data": "perfil mínimo",
    "comparison": "ciega",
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
SEED = "semilla-secreta-del-coordinador-7"


class AssignTest(unittest.TestCase):
    def test_each_operator_triages_every_scenario_once_with_half_of_them_on_each_arm(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=SEED)
        for op in ("op-a", "op-b"):
            mine = [t for t in a["tasks"] if t["operator"] == op]
            self.assertEqual(sorted(t["scenario"] for t in mine), SCENARIOS)
            self.assertEqual(sum(t["arm"] == "consola" for t in mine), 4)
            self.assertEqual(sorted(t["order"] for t in mine), list(range(1, 9)))
        for sc in SCENARIOS:   # cada escenario pasa por los dos brazos: su dificultad no favorece a ninguno
            self.assertEqual(sorted(t["arm"] for t in a["tasks"] if t["scenario"] == sc), ["consola", "logs"])

    def test_the_seed_is_recorded_and_reproduces_the_order(self):
        a, b, c = pilot.assign(PLAN, SCENARIOS, seed=SEED), pilot.assign(PLAN, SCENARIOS, seed=SEED), pilot.assign(PLAN, SCENARIOS, seed=SEED + "x")
        self.assertEqual(a, b)
        self.assertEqual(a["seed"], SEED)
        self.assertNotEqual([t["scenario"] for t in a["tasks"]], [t["scenario"] for t in c["tasks"]])

    def test_the_adjudicator_sees_codes_and_scenarios_but_neither_arm_nor_operator(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=SEED)
        self.assertEqual({frozenset(x) for x in a["adjudication"]}, {frozenset({"code", "scenario"})})
        self.assertEqual(sorted(x["code"] for x in a["adjudication"]), sorted(t["code"] for t in a["tasks"]))
        self.assertEqual(len({t["code"] for t in a["tasks"]}), 16)
        for t in a["tasks"]:
            self.assertNotIn(t["arm"], t["code"])
            self.assertNotIn(t["operator"], t["code"])

    def test_the_order_alternates_arms_and_each_operator_starts_with_a_different_one(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=SEED)
        starts = []
        for op in ("op-a", "op-b"):
            arms = [t["arm"] for t in sorted((t for t in a["tasks"] if t["operator"] == op), key=lambda t: t["order"])]
            self.assertTrue(all(x != y for x, y in zip(arms, arms[1:])), arms)
            starts.append(arms[0])
        self.assertEqual(sorted(starts), ["consola", "logs"])

    def test_an_open_comparison_shows_the_arm_to_the_adjudicator_but_never_the_operator(self):
        a = pilot.assign(dict(PLAN, comparison="contrabalanceada"), SCENARIOS, seed=SEED)
        self.assertEqual({frozenset(x) for x in a["adjudication"]}, {frozenset({"code", "scenario", "arm"})})

    def test_a_short_seed_is_refused_because_it_could_be_guessed_to_unblind_the_codes(self):
        with self.assertRaisesRegex(pilot.PilotError, "weak_seed"):
            pilot.assign(PLAN, SCENARIOS, seed="7")

    def test_operators_must_be_distinct_and_named(self):
        for ops in ([{"id": "op-a"}, {"id": "op-a"}], [{"id": "op-a"}, {"role": "analista"}], [{"id": "op-a"}, "op-b"]):
            self.assertEqual(pilot.check_plan(dict(PLAN, operators=ops)), ["operators"])
        self.assertEqual(pilot.check_plan(["no es un preacuerdo"]), ["plan"])

    def test_scenarios_that_cannot_be_balanced_are_refused(self):
        for scenarios in (["E1"], SCENARIOS[:3], SCENARIOS + ["E1"]):
            with self.assertRaises(pilot.PilotError):
                pilot.assign(PLAN, scenarios, seed=SEED)
        bad = copy.deepcopy(PLAN)
        del bad["comparison"]
        with self.assertRaisesRegex(pilot.PilotError, "plan_incomplete:comparison"):
            pilot.assign(bad, SCENARIOS, seed=SEED)


def obs(metric, value, **kw):
    return {"metric": metric, "value": value, "tenant_id": "T1", "provenance": "live", "at": "2027-01-20T10:00:00Z",
            **kw}


class MeasureTest(unittest.TestCase):
    def test_a_quantile_comes_with_its_sample_size_and_a_distribution_free_interval(self):
        m = pilot.measure(PLAN, [obs("install_s", float(v)) for v in range(1, 21)])["metrics"]["install_s"]
        p50 = m["quantiles"]["p50"]
        self.assertEqual((p50["value"], p50["n"], p50["ci95"], p50["status"]), (10.0, 20, [6.0, 15.0], "medido"))

    def test_a_quantile_the_sample_cannot_bound_stays_pending_and_says_how_many_are_needed(self):
        m = pilot.measure(PLAN, [obs("install_s", float(v)) for v in range(1, 21)])["metrics"]["install_s"]
        p90 = m["quantiles"]["p90"]
        self.assertEqual((p90["status"], p90["ci95"], p90["need_n"]), ("pendiente", None, 36))
        none = pilot.measure(PLAN, [])["metrics"]["search_ms"]["quantiles"]["p95"]
        self.assertEqual((none["status"], none["n"]), ("pendiente", 0))

    def test_failed_attempts_are_kept_and_counted_apart_from_the_durations(self):
        o = [obs("install_s", 100.0 + v) for v in range(8)] + [obs("install_s", None, ok=False) for _ in range(2)]
        m = pilot.measure(PLAN, o)["metrics"]["install_s"]
        self.assertEqual((m["attempts"], m["failed"], m["quantiles"]["p50"]["n"]), (10, 2, 8))
        self.assertEqual([round(x, 3) for x in m["success"]["ci95"]], [0.49, 0.943])   # Wilson, 8 de 10

    def test_a_proportion_carries_its_wilson_interval(self):
        o = [obs("session_resolved", v) for v in [True] * 8 + [False] * 2]
        m = pilot.measure(PLAN, o)["metrics"]["session_resolved"]
        self.assertEqual((m["value"], m["n"]), (0.8, 10))
        self.assertEqual([round(x, 3) for x in m["ci95"]], [0.49, 0.943])

    def test_synthetic_and_foreign_observations_never_count(self):
        o = [obs("install_s", 1.0, provenance="synthetic"), obs("install_s", 1.0, tenant_id="T2"),
             obs("install_s", 1.0, provenance="historical"), obs("install_s", 1.0, at="2027-03-01T10:00:00Z"),
             obs("install_s", 1.0, at="2027-01-20T10:00:00")]   # fuera de ventana; sin zona horaria
        r = pilot.measure(PLAN, o)
        self.assertEqual(r["metrics"]["install_s"]["attempts"], 0)
        self.assertEqual(r["rejected"], {"synthetic": 1, "otro tenant": 1, "historical": 1, "fuera de ventana": 2})

    def test_a_malformed_observation_is_refused_not_interpreted(self):
        for bad in ([1], obs("install_s", True), obs("install_s", float("nan")), obs("events_lost", -3),
                    obs("events_lost", "5"), obs("decision_ok", 1), obs("cost_eur", 10.0)):
            with self.assertRaisesRegex(pilot.PilotError, "invalid_observation:1"):
                pilot.measure(PLAN, [bad])

    def test_load_is_also_summarised_per_sensor_and_protocol(self):
        o = [obs("ingest_eps", float(v), sensor="s1", protocol="ssh") for v in range(1, 7)] + \
            [obs("ingest_eps", 50.0, sensor="s2", protocol="http")]
        g = pilot.measure(PLAN, o)["metrics"]["ingest_eps"]["by_sensor_protocol"]
        self.assertEqual(sorted(g), ["s1/ssh", "s2/http"])
        self.assertEqual((g["s1/ssh"]["p50"]["n"], g["s1/ssh"]["p50"]["value"], g["s1/ssh"]["p50"]["status"]),
                         (6, 3.0, "medido"))
        self.assertEqual(g["s2/http"]["p99"]["need_n"], 368)

    def test_triage_results_are_compared_per_arm_through_the_task_codes(self):
        a = pilot.assign(PLAN, SCENARIOS, seed=SEED)
        o = [obs("decision_ok", t["arm"] == "consola", code=t["code"]) for t in a["tasks"]]
        r = pilot.measure(PLAN, o + [obs("decision_ok", True, code="inventado")], a)
        self.assertEqual((r["by_arm"]["consola"]["decision_ok"]["value"], r["by_arm"]["logs"]["decision_ok"]["value"]),
                         (1.0, 0.0))
        self.assertEqual((r["by_arm"]["logs"]["decision_ok"]["n"], r["tasks"]), (8, 16))
        self.assertEqual(r["rejected"], {"código de tarea desconocido": 1})
        self.assertIsNone(pilot.measure(PLAN, o)["by_arm"])

    def test_cost_is_per_sensor_and_month_and_broken_down(self):
        o = [obs("cost_eur", 300.0, month="2027-01", item="hardware"), obs("cost_eur", 60.0, month="2027-02", item="horas")]
        c = pilot.measure(PLAN, o)["metrics"]["cost_per_sensor_month"]
        self.assertEqual((c["value"], c["months"], c["by_item"]), (60.0, ["2027-01", "2027-02"],
                                                                   {"hardware": 300.0, "horas": 60.0}))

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
                      "release": PLAN["version"],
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
                              "basis": "fuera del ámbito", "release": PLAN["version"]}
        del x["events"][-3:]               # sin plazos que ensayar, los pasos que falten no suspenden
        r = pilot.psirt(x)
        self.assertEqual((r["result"], r["deadlines"]["aviso_inicial"]["status"]), ("no aplicable", "no aplicable"))
        x["applicability"] = dict(x["applicability"], release="")
        self.assertEqual(pilot.psirt(x)["result"], "pendiente")   # la decisión es para una release concreta

    def test_the_decision_date_says_whether_the_article_14_obligations_were_in_force(self):
        self.assertTrue(pilot.psirt(VULN)["reporting_obligations_in_force"])
        x = copy.deepcopy(VULN)
        x["applicability"]["as_of"] = "2026-09-10"
        self.assertFalse(pilot.psirt(x)["reporting_obligations_in_force"])

    def test_a_time_without_time_zone_is_refused_because_the_deadline_cannot_be_judged(self):
        x = copy.deepcopy(VULN)
        x["events"][4]["at"] = "2027-01-15T09:59:00"
        with self.assertRaisesRegex(pilot.PilotError, "invalid_event:5"):
            pilot.psirt(x)


ASSIGNMENT = pilot.assign(PLAN, SCENARIOS, seed=SEED)


def full_pilot(skip=()):
    """Observaciones en vivo suficientes para acotar cada cuantil (p99 necesita 368)."""
    need = {"p50": 6, "p90": 36, "p95": 72, "p99": 368}
    o = [obs(m, float(i + 1)) for m, qs in pilot.QUANTILES.items() if m not in skip
         for i in range(max(need[f"p{round(q * 100)}"] for q in qs))]
    o += [obs(m, True, code=t["code"]) for m in pilot.TASK_PROPORTIONS if m not in skip for t in ASSIGNMENT["tasks"]]
    o += [obs(m, True) for m in ("export_verified", "source_covered") if m not in skip for _ in range(20)]
    o += [obs("events_produced", 10000), obs("events_lost", 2), obs("support_h", 12.5),
          obs("cost_eur", 900.0, month="2027-01", item="hardware y horas")]
    return o


def measured(o):
    return pilot.measure(PLAN, o, ASSIGNMENT)


PROPOSAL = {"decision": "promover", "slo": {"install_s.p90": 1800, "search_ms.p95": 2000},
            "support": "8x5 con respuesta en 1 día laborable, financiado por la cuota anual",
            "repeat_findings": []}


class RecordTest(unittest.TestCase):
    def test_a_measured_pilot_with_a_passed_psirt_exercise_records_its_promotion_unsigned(self):
        a = pilot.record(PLAN, measured(full_pilot()), [pilot.psirt(VULN)], PROPOSAL)
        self.assertEqual((a["decision"], a["pending"], a["version"]), ("promover", [], PLAN["version"]))
        self.assertEqual(a["targets"]["slo"], {"install_s.p90": 1800, "search_ms.p95": 2000})
        self.assertEqual(a["observed"]["install_s.p90"]["value"], 33.0)
        self.assertEqual(a["status"], "borrador sin firmar")
        self.assertEqual((a["comparison"]["method"], a["comparison"]["tasks"]), ("ciega", 16))
        self.assertEqual(a["limits"]["topology"], PLAN["topology"])
        self.assertIn("cliente", a["signatures_pending"])

    def test_missing_data_leaves_the_promotion_pending_and_names_the_observation_that_resolves_it(self):
        o = full_pilot(skip=("install_s",)) + [obs("install_s", float(v)) for v in range(1, 21)]
        a = pilot.record(PLAN, measured(o), [pilot.psirt(VULN)], dict(PROPOSAL, slo={"search_ms.p95": 2000}))
        self.assertEqual((a["decision"], a["requested"]), ("pendiente", "promover"))
        self.assertIn({"what": "install_s.p90", "have_n": 20, "need_n": 36}, a["pending"])

    def test_a_synthetic_benchmark_never_stands_in_for_the_pilot(self):
        o = [dict(x, provenance="synthetic") for x in full_pilot()]
        a = pilot.record(PLAN, measured(o), [pilot.psirt(VULN)], dict(PROPOSAL, slo={}))
        self.assertEqual(a["decision"], "pendiente")
        self.assertEqual(a["excluded"], {"synthetic": len(o)})

    def test_an_slo_is_only_fixed_on_something_measured(self):
        o = full_pilot(skip=("search_ms",))
        with self.assertRaisesRegex(pilot.PilotError, "slo_unmeasured:search_ms.p95"):
            pilot.record(PLAN, measured(o), [pilot.psirt(VULN)], PROPOSAL)

    def test_without_a_passed_psirt_exercise_promotion_stays_pending(self):
        x = copy.deepcopy(VULN)
        del x["applicability"]
        a = pilot.record(PLAN, measured(full_pilot()), [pilot.psirt(x)], PROPOSAL)
        self.assertEqual(a["decision"], "pendiente")
        self.assertIn("psirt", [p["what"] for p in a["pending"]])

    def test_a_psirt_exercise_decided_for_another_release_does_not_count(self):
        x = copy.deepcopy(VULN)
        x["applicability"]["release"] = "sha256:" + "b" * 64
        a = pilot.record(PLAN, measured(full_pilot()), [pilot.psirt(x)], PROPOSAL)
        self.assertEqual((a["decision"], [p["what"] for p in a["pending"]]), ("pendiente", ["psirt"]))

    def test_without_the_triage_assignment_there_is_no_comparison_and_promotion_stays_pending(self):
        a = pilot.record(PLAN, pilot.measure(PLAN, full_pilot()), [pilot.psirt(VULN)], PROPOSAL)
        self.assertEqual((a["decision"], [p["what"] for p in a["pending"]]), ("pendiente", ["comparación por brazo"]))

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
            rc, _ = self.run_cli("assign", d / "plan.json", "--scenarios", d / "escenarios.txt", "--seed", SEED,
                                 "--out", d / "asignacion.json", "--adjudication", d / "adjudicacion.json")
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads((d / "asignacion.json").read_text())["tasks"], ASSIGNMENT["tasks"])
            self.assertNotIn("consola", (d / "adjudicacion.json").read_text())
            self.assertIn("consola", (d / "asignacion.json").read_text())
            rc, _ = self.run_cli("record", d / "plan.json", d / "obs.jsonl", "--assignment", d / "asignacion.json",
                                 "--psirt", d / "x1.json",
                                 "--proposal", d / "propuesta.json", "--out", d / "acta.json")
            self.assertEqual((rc, json.loads((d / "acta.json").read_text())["decision"]), (0, "promover"))
            bad = dict(PLAN)
            del bad["segment"]
            (d / "plan.json").write_text(json.dumps(bad))
            rc, out = self.run_cli("plan", d / "plan.json")
            self.assertEqual((rc, out.strip()), (1, "falta en el preacuerdo: segment"))

    def test_malformed_input_is_rejected_with_its_reason_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "plan.json").write_text(json.dumps(PLAN))
            (d / "obs.jsonl").write_text("[1]\n")
            (d / "x.json").write_text(json.dumps(dict(VULN, events=[ev("conocimiento", "2027-01-12T10:00:00")])))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_cli("measure", d / "plan.json", d / "obs.jsonl")[0], 2)
                self.assertEqual(self.run_cli("psirt", d / "x.json")[0], 2)
                (d / "plan.json").write_text("[]")
                self.assertEqual(self.run_cli("measure", d / "plan.json", d / "obs.jsonl")[0], 2)
            # Sólo los motivos: un aviso del intérprete que salga en el mismo stderr no es de pilot.py.
            self.assertNotIn("Traceback", err.getvalue())
            self.assertEqual([line for line in err.getvalue().splitlines() if line.startswith("rechazado:")],
                             ["rechazado: invalid_observation:1", "rechazado: invalid_event:1",
                              "rechazado: plan_incomplete:plan"])


if __name__ == "__main__":
    unittest.main()
