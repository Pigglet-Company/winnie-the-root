"""H06: dataset sin fuga, comparación con baselines por positivos@K, sombra y vuelta a la regla."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "ml"))

try:
    import dataset
    import model
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:                                  # pragma: no cover - sin cryptography no hay H06
    dataset = None
try:
    import pyarrow  # noqa: F401
    HAVE_ARROW = True
except ImportError:                                  # pragma: no cover
    HAVE_ARROW = False

ORIGIN = datetime(2027, 1, 1, tzinfo=timezone.utc)
SHIFT = timedelta(hours=8)
TODAY = date(2027, 2, 1)


def rfc(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def spec(**over):
    s = {"tenant_id": "t1", "purpose": "entrenamiento_cliente",
         "preregistered": {"k": 2, "cost_limit_min_per_case": 30, "seed": 7, "agreed_by": "Responsable del SOC",
                           "agreed_at": "2026-12-20"},
         "authorization": {"uses": ["servicio", "entrenamiento_cliente"], "license": "contrato piloto §4",
                           "expires": "2027-06-30", "approved_by": "Dueño de los datos", "approved_at": "2027-01-01"},
         "shift_origin": rfc(ORIGIN), "train_end": rfc(ORIGIN + 30 * SHIFT),
         "validation_end": rfc(ORIGIN + 40 * SHIFT), "test_end": rfc(ORIGIN + 60 * SHIFT),
         "holdout_sensors": ["s2"]}
    s.update(over)
    return s


class World:
    """Sesiones de un tenant: sondeos sin credencial (negativos), una presentación aislada (negativo,
    llega antes en el turno) y presentaciones repetidas (positivo, llegan después)."""

    def __init__(self, shifts=60, sensors=("s1", "s2"), worse=False):
        self.events, self.labels, n = [], [], 0
        for i in range(shifts):
            for sensor in sensors:
                start = ORIGIN + i * SHIFT + timedelta(minutes=30)
                plan = [("probe", 0)] * 2 + [("single", 1)] * 3 + [("burst", 5)] * 2
                for j, (kind, creds) in enumerate(plan):
                    n += 1
                    sid = f"{sensor}-{i}-{j}"
                    t0 = start + timedelta(minutes=10 * j)
                    self.session(sid, sensor, t0, creds)
                    positive = (kind == "single" and j in (2, 3)) if worse else kind == "burst"
                    self.label(sid, "positivo" if positive else "negativo", t0 + timedelta(hours=1),
                               critical=positive and j == 5)

    def session(self, sid, sensor, t0, creds, tenant="t1", klass="vivo"):
        def ev(kind, sec, **data):
            at = rfc(t0 + timedelta(seconds=sec))
            self.events.append({"event_id": f"{sid}:{len(self.events)}", "tenant_id": tenant, "sensor_id": sensor,
                                "session_id": sid, "kind": kind, "observed_at": at, "received_at": at,
                                "class": klass, **data})
        ev("network.connection.start", 0, src="198.51.100.7")
        for c in range(max(creds, 1)):
            ev("protocol.request", 1 + 2 * c, credential="present" if creds else "absent", outcome="challenged",
               status=401)
            if creds:
                ev("auth.result", 2 + 2 * c, method="basic", outcome="failed", status=401)

    def label(self, sid, label, at, critical=False, campaign=None, second=None):
        self.labels.append({"session_id": sid, "campaign": campaign, "critical": critical, "review_minutes": 6,
                            "reviews": [{"reviewer": "a", "label": label, "at": rfc(at)},
                                        {"reviewer": "b", "label": second or label, "at": rfc(at)}]})


@unittest.skipIf(dataset is None, "sin cryptography")
class PrefixTest(unittest.TestCase):
    def test_a_late_event_observed_before_the_cutoff_leaves_the_prefix_intact(self):
        w = World(shifts=1, sensors=("s1",))
        evs = [e for e in w.events if e["session_id"] == "s1-0-5"]
        t = datetime.fromisoformat(evs[0]["received_at"][:-1] + "+00:00") + dataset.CUTOFF
        before = dataset.prefix(evs, t)
        late = dict(evs[-1], event_id="tardio", observed_at=evs[0]["observed_at"],
                    received_at=rfc(t + timedelta(seconds=1)))
        self.assertEqual(dataset.prefix(evs + [late], t), before)

    def test_an_unknown_kind_in_the_prefix_makes_the_model_abstain(self):
        w = World(shifts=1, sensors=("s1",))
        evs = [e for e in w.events if e["session_id"] == "s1-0-0"]
        odd = dict(evs[0], event_id="x", kind="protocol.unknown")
        t = datetime.fromisoformat(evs[0]["received_at"][:-1] + "+00:00") + dataset.CUTOFF
        self.assertEqual(dataset.prefix(evs + [odd], t)[3], "esquema desconocido")


@unittest.skipIf(dataset is None, "sin cryptography")
class BuildTest(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def build(self, s=None):
        return dataset.build(s or spec(), self.w.events, self.w.labels, TODAY)

    def test_a_feature_encoding_the_future_closure_of_the_shift_fails_the_build(self):
        b = self.build()
        row = b["rows"][0]
        closure = {row["session_id"]: {"value": 1, "available_at": row["shift"]}}
        with self.assertRaisesRegex(dataset.LeakageError, "future_feature:shift_closed_positive"):
            self.build(spec(extra_features={"shift_closed_positive": closure}))
        ok = {row["session_id"]: {"value": 1, "available_at": row["t"]}}
        self.assertIn("rdp_attempts", self.build(spec(extra_features={"rdp_attempts": ok}))["features"])

    def test_identifying_features_are_refused(self):
        for name in ("src_ip", "tenant", "case_id", "scenario_tag", "credential_value"):
            with self.assertRaisesRegex(dataset.LeakageError, "forbidden_feature"):
                self.build(spec(extra_features={name: {}}))

    def test_a_campaign_shared_between_splits_aborts_the_build(self):
        for lab in self.w.labels:
            if lab["session_id"] in ("s1-2-5", "s1-50-5"):
                lab["campaign"] = "botnet-x"
        with self.assertRaisesRegex(dataset.LeakageError, "campaign_across_splits:botnet-x"):
            self.build()

    def test_splits_are_by_time_with_an_embargo_and_the_held_out_sensor_is_never_trained_on(self):
        b = self.build()
        by = {}
        for r in b["rows"]:
            by.setdefault(r["split"], []).append(r)
        self.assertEqual({r["sensor_id"] for r in by["sensor_retenido"]}, {"s2"})
        self.assertNotIn("s2", {r["sensor_id"] for s in ("train", "validacion", "test") for r in by[s]})
        self.assertGreater(b["counts"]["purged_embargo"], 0)
        train_end = datetime.fromisoformat(spec()["train_end"][:-1] + "+00:00")
        last_train = max(datetime.fromisoformat(r["t"][:-1] + "+00:00") for r in by["train"])
        self.assertLessEqual(last_train, train_end - dataset.EMBARGO)
        self.assertNotIn("session_id", b["features"])
        self.assertNotIn("sensor_id", b["features"])

    def test_synthetic_and_foreign_sessions_never_reach_the_evaluation(self):
        self.w.session("syn-1", "s1", ORIGIN + 50 * SHIFT, 5, klass="sintetico")
        self.w.session("other-1", "s1", ORIGIN + 50 * SHIFT, 5, tenant="t2")
        b = self.build()
        self.assertNotIn("syn-1", {r["session_id"] for r in b["rows"]})
        self.assertEqual((b["counts"]["synthetic_kept_out"], b["counts"]["foreign_tenant"]), (1, 11))

    def test_a_disagreement_is_adjudicated_and_a_late_or_unresolved_label_is_unknown(self):
        labels = {lab["session_id"]: lab for lab in self.w.labels}
        labels["s1-3-0"]["reviews"][1]["label"] = "positivo"               # desacuerdo sin adjudicar
        labels["s1-3-1"]["reviews"][1]["label"] = "positivo"
        labels["s1-3-1"]["adjudication"] = {"label": "positivo", "by": "c", "at": rfc(ORIGIN + 3 * SHIFT + timedelta(hours=9))}
        for r in labels["s1-3-2"]["reviews"]:
            r["at"] = rfc(ORIGIN + 10 * SHIFT)                                # fuera del turno de revisión
        rows = {r["session_id"]: r for r in self.build()["rows"]}
        self.assertEqual([rows[s]["label"] for s in ("s1-3-0", "s1-3-1", "s1-3-2")],
                         ["desconocida", "positivo", "desconocida"])

    def test_without_enablement_nothing_is_built_and_what_is_missing_is_named(self):
        s = spec(purpose="entrenamiento_global")
        s["authorization"]["expires"] = "2027-01-15"
        self.assertEqual(dataset.enablement(s, TODAY), ["purpose", "authorization.expires (vencida)"])
        with self.assertRaisesRegex(dataset.DatasetError, "no_habilitado"):
            dataset.build(s, self.w.events, self.w.labels, TODAY)


@unittest.skipIf(dataset is None, "sin cryptography")
class ReviewFindingsTest(unittest.TestCase):
    def setUp(self):
        self.w = World(shifts=3, sensors=("s1",))

    def rows(self, s=None):
        return {r["session_id"]: r for r in dataset.build(s or spec(), self.w.events, self.w.labels, TODAY)["rows"]}

    def test_a_service_purpose_or_no_preregistration_does_not_build(self):
        s = spec(purpose="servicio")
        s["authorization"]["uses"].append("servicio")
        self.assertEqual(dataset.enablement(s, TODAY),
                         ["purpose (servicio no permite construir un dataset de entrenamiento)"])
        self.assertEqual(dataset.enablement(spec(preregistered={"k": 2}), TODAY),
                         ["preregistered.cost_limit_min_per_case", "preregistered.agreed_by",
                          "preregistered.agreed_at"])

    def test_a_declared_capture_gap_makes_the_model_abstain(self):
        evs = [e for e in self.w.events if e["session_id"] == "s1-1-5"]
        gap = {"sensor_id": "s1", "from": evs[0]["received_at"], "to": evs[0]["received_at"]}
        self.assertEqual(self.rows(spec(gaps=[gap]))["s1-1-5"]["abstain"], "hueco de captura")
        self.assertEqual(self.rows()["s1-1-5"]["abstain"], "")

    def test_a_session_without_a_declared_class_is_not_used_and_a_mixed_one_counts_as_synthetic(self):
        for e in self.w.events:
            if e["session_id"] == "s1-0-0":
                e.pop("class")
            if e["session_id"] == "s1-0-2" and e["kind"] == "auth.result":
                e["class"] = "sintetico"
        built = dataset.build(spec(), self.w.events, self.w.labels, TODAY)
        rows = {r["session_id"]: r for r in built["rows"]}
        self.assertNotIn("s1-0-0", rows)
        self.assertEqual((built["counts"]["class_unknown"], rows["s1-0-2"]["class"]), (1, "sintetico"))

    def test_labels_keep_their_source_time_and_reason_and_a_review_that_saw_the_score_does_not_count(self):
        lab = next(x for x in self.w.labels if x["session_id"] == "s1-1-5")
        lab.update(reason="ráfaga de credenciales", guide_version="g2")
        r = self.rows()["s1-1-5"]
        self.assertEqual((r["label_source"], r["label_reason"], r["label_version"]),
                         ("acuerdo", "ráfaga de credenciales", "g2"))
        self.assertTrue(r["label_at"])
        lab["reviews"][0]["saw_score"] = True
        self.assertEqual(self.rows()["s1-1-5"]["label"], "desconocida")

    def test_a_campaign_declared_on_unlabelled_events_also_counts(self):
        self.w = World()
        self.w.labels = [x for x in self.w.labels if x["session_id"] not in ("s1-2-5", "s1-50-5")]
        for e in self.w.events:
            if e["session_id"] in ("s1-2-5", "s1-50-5"):
                e["campaign"] = "botnet-y"
        with self.assertRaisesRegex(dataset.LeakageError, "campaign_across_splits:botnet-y"):
            dataset.build(spec(), self.w.events, self.w.labels, TODAY)

    def test_malformed_input_is_refused_with_its_reason(self):
        bad = [dict(self.w.events[0], received_at=None)]
        with self.assertRaisesRegex(dataset.DatasetError, "bad_time"):
            dataset.build(spec(), bad, [], TODAY)
        with self.assertRaisesRegex(dataset.DatasetError, "extra_feature"):
            dataset.build(spec(extra_features={"rdp_attempts": {"s1-0-0": 3}}), self.w.events, self.w.labels, TODAY)


def key_pair():
    k = Ed25519PrivateKey.generate()
    return k, k.public_key()


@unittest.skipUnless(dataset is not None and HAVE_ARROW, "sin cryptography o pyarrow")
class SnapshotTest(unittest.TestCase):
    def test_the_snapshot_is_parquet_with_a_signed_manifest_and_tampering_or_expiry_is_detected(self):
        w, (k, pub) = World(shifts=45), key_pair()
        out = Path(tempfile.mkdtemp()) / "snap"
        m = dataset.snapshot(spec(), dataset.build(spec(), w.events, w.labels, TODAY), k, out, "consulta")
        self.assertEqual(dataset.verify(out, pub, TODAY)["parquet_sha256"], m["parquet_sha256"])
        self.assertEqual(len(dataset.load_rows(out)), m["rows"])
        for f in ("dictionary.json", "card.md"):
            self.assertTrue((out / f).exists())
        self.assertIn("Retirada", (out / "card.md").read_text())
        with self.assertRaisesRegex(dataset.DatasetError, "permission_expired"):
            dataset.verify(out, pub, date(2027, 7, 1))
        with self.assertRaisesRegex(dataset.DatasetError, "bad_signature"):
            dataset.verify(out, key_pair()[1], TODAY)
        (out / "dataset.parquet").write_bytes((out / "dataset.parquet").read_bytes() + b"x")
        with self.assertRaisesRegex(dataset.DatasetError, "parquet_altered"):
            dataset.verify(out, pub, TODAY)


PRE = spec()["preregistered"]
MANIFEST = {"k": 2, "tenant_id": "t1", "parquet_sha256": "a" * 64, "uses": ["entrenamiento_cliente"],
            "purpose": "entrenamiento_cliente", "expires": "2027-06-30", "preregistered": PRE}
ENV = {"python": "test"}


def rows_of(world, s=None):
    b = dataset.build(s or spec(), world.events, world.labels, TODAY)
    return b["rows"], dict(MANIFEST, features=b["features"])


def evaluate(manifest, rows, show=False):
    return model.evaluate(manifest, rows, show, ENV)


@unittest.skipIf(dataset is None, "sin cryptography")
class EvaluateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.manifest = rows_of(World())
        cls.verdict = evaluate(cls.manifest, cls.rows)

    def test_a_better_model_is_apt_with_a_positive_lower_bound_on_future_test_and_held_out_sensor(self):
        v = self.verdict
        self.assertEqual((v["status"], v["keep"]), ("apto", "sombra"), v["reasons"])
        for s in ("test", "sensor_retenido"):
            rep = v["reports"][s]
            self.assertGreaterEqual(rep["shifts"], model.MIN_SHIFTS)
            self.assertGreater(min(rep["lower_bound"].values()), 0)
            self.assertEqual(rep["positives_at_k"]["modelo"], 2.0)
            self.assertEqual(rep["positives_at_k"][model.RULE], 0.0)    # la aislada llega antes y la regla la sube
            self.assertEqual((rep["recall"]["modelo"], rep["false_negatives"]["modelo"]), (1.0, 0))
            self.assertEqual(rep["label_sources"]["acuerdo"], rep["labels"]["positivo"] + rep["labels"]["negativo"])
            self.assertEqual(set(rep), {"shifts", "sessions", "labels", "label_sources", "abstentions", "coverage",
                                        "review_minutes", "positives_at_k", "recall", "critical_recall",
                                        "false_negatives", "false_negative_cost_min", "minutes_per_confirmed",
                                        "lower_bound"})
        self.assertEqual((v["preregistered"], v["permission_expires"]), (PRE, "2027-06-30"))
        self.assertIn("no predice ataques", v["claims"]["prediction"])

    def test_a_worse_model_is_not_apt_and_the_rule_stays(self):
        rows, manifest = rows_of(World(worse=True))
        v = evaluate(manifest, rows)
        self.assertEqual((v["status"], v["keep"]), ("no_apto", "regla"))
        self.assertTrue(any("límite inferior" in r for r in v["reasons"]))

    def test_an_insufficient_sample_is_deferred_with_its_limits_and_the_rule_stays(self):
        rows, manifest = rows_of(World(shifts=45))
        v = evaluate(manifest, rows)
        self.assertEqual((v["status"], v["keep"]), ("aplazado", "regla"))
        self.assertTrue(any("turnos de 10" in r for r in v["reasons"]))
        self.assertIn("test", v["reports"])

    def test_a_cost_above_the_preregistered_one_is_not_apt(self):
        v = evaluate(dict(self.manifest, preregistered=dict(PRE, cost_limit_min_per_case=1)), self.rows)
        self.assertEqual(v["status"], "no_apto")
        self.assertTrue(all("min por caso" in r for r in v["reasons"]))
        self.assertEqual(len(v["reasons"]), 2)                            # una por partición evaluada

    def test_only_the_tenants_own_training_purpose_trains_a_model(self):
        with self.assertRaisesRegex(model.ModelError, "purpose:investigacion"):
            evaluate(dict(self.manifest, purpose="investigacion"), self.rows)

    def test_the_interval_resamples_shifts_joined_by_a_campaign_as_one_block(self):
        rows = [{"shift": f"s{i}", "campaign": c} for i, c in enumerate(["a", "b", "a", "c"])]
        self.assertEqual(sorted(map(sorted, model.blocks(rows))), [[0, 2], [1], [3]])

    def test_calibration_is_reported_only_when_probabilities_are_shown(self):
        v = evaluate(self.manifest, self.rows, show=True)
        self.assertGreater(v["reports"]["test"]["calibration"]["n"], 0)
        self.assertNotIn("calibration", self.verdict["reports"]["test"])

    def test_the_model_is_a_declarative_artifact_that_must_reproduce_its_test_vectors(self):
        m = copy.deepcopy(self.verdict["model"])
        self.assertEqual(model.load_model(json.loads(json.dumps(m)))["id"], m["id"])
        m["coef"][0] += 1
        with self.assertRaisesRegex(model.ModelError, "test_vector_mismatch"):
            model.load_model(m)
        with self.assertRaisesRegex(model.ModelError, "model_format"):
            model.load_model(dict(m, kind="pickle"))
        env = model.environment({"commit": "abc"})
        self.assertTrue({"cpus", "packages", "requirements_sha256", "image", "commit"} <= set(env))

    def test_the_verdict_is_signed_and_an_altered_one_is_refused(self):
        k, pub = key_pair()
        signed = model.sign_verdict(self.verdict, k)
        self.assertEqual(model.open_verdict(signed, pub)["status"], "apto")
        forged = dict(signed, document=signed["document"].replace('"no_apto"', '"x"').replace('"aplazado"', '"apto"'))
        with self.assertRaisesRegex(model.ModelError, "bad_verdict_signature"):
            model.open_verdict(dict(forged, document=forged["document"] + " "), pub)
        with self.assertRaisesRegex(model.ModelError, "bad_verdict_signature"):
            model.open_verdict(signed, key_pair()[1])


def shift(at="2027-02-01", reviewed=True, model_pos=2, rule_pos=1, **over):
    w = {"at": at + "T08:00:00Z", "reviewed": reviewed, "model_pos": model_pos, "rule_pos": rule_pos,
         "schema_version": 1, "expected_schema": 1, "drift": 0.1, "drift_limit": 0.3, "cost": 10, "cost_limit": 30}
    w.update(over)
    return w


APPROVAL = {"by": "Responsable del SOC", "date": "2027-02-05", "channel": "acta"}


@unittest.skipIf(dataset is None, "sin cryptography")
class AliasTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows, manifest = rows_of(World())
        cls.verdict = evaluate(manifest, rows)
        worse_rows, worse_manifest = rows_of(World(worse=True))
        cls.worse = evaluate(dict(worse_manifest, parquet_sha256="b" * 64), worse_rows)

    def shadowed(self, verdict=None):
        v = copy.deepcopy(verdict or self.verdict)
        return model.shadow(model.register(model.new_alias("t1"), v["dataset"], "t1"), v)

    def test_an_apt_model_goes_to_shadow_and_a_worse_one_leaves_the_rule(self):
        a = self.shadowed()
        self.assertEqual((a["active"], a["shadow"]), ("regla", self.verdict["model"]["id"]))
        b = self.shadowed(self.worse)
        self.assertEqual((b["active"], b["shadow"]), ("regla", None))

    def test_the_frozen_test_is_evaluated_only_once(self):
        a = model.register(model.new_alias("t1"), "a" * 64, "t1")
        with self.assertRaisesRegex(model.ModelError, "test_already_used"):
            model.register(a, "a" * 64, "t1")
        with self.assertRaisesRegex(model.ModelError, "evaluation_not_registered"):
            model.shadow(model.new_alias("t1"), copy.deepcopy(self.verdict))
        a = self.shadowed()
        with self.assertRaisesRegex(model.ModelError, "test_already_used"):
            model.shadow(a, copy.deepcopy(self.verdict))
        with self.assertRaisesRegex(model.ModelError, "other_tenant"):
            model.register(model.new_alias("t2"), "c" * 64, "t1")

    def test_only_a_person_activates_after_reviewed_shadow_shifts(self):
        a, mid = self.shadowed(), self.verdict["model"]["id"]
        with self.assertRaisesRegex(model.ModelError, "shadow_shifts_insufficient"):
            model.approve(a, mid, APPROVAL)
        model.watch(a, shift("2027-02-01"))
        model.watch(a, shift("2027-02-02"))
        with self.assertRaisesRegex(model.ModelError, "approval_incomplete"):
            model.approve(a, mid, {"by": "SOC"})
        self.assertEqual(model.approve(a, mid, APPROVAL)["active"], mid)

    def active(self):
        a, mid = self.shadowed(), self.verdict["model"]["id"]
        model.watch(a, shift("2027-02-01"))
        model.watch(a, shift("2027-02-02"))
        return model.approve(a, mid, APPROVAL)

    def test_expired_permission_schema_change_drift_cost_or_two_reviewed_shifts_below_the_rule_return_to_it(self):
        cases = [shift(at="2027-06-30"), shift(schema_version=2), shift(drift=0.5), shift(cost=45)]
        for w in cases:
            a = model.watch(self.active(), w)
            self.assertEqual((a["active"], a["shadow"]), ("regla", None), w)
            self.assertIn("revocar la descarga del modelo", a["log"][-1]["pending"])
        a = self.active()
        model.watch(a, shift(model_pos=0, rule_pos=1))
        self.assertNotEqual(a["active"], "regla")                     # uno solo no basta
        model.watch(a, shift(model_pos=0, rule_pos=1, reviewed=False))
        model.watch(a, shift(model_pos=3, rule_pos=1))
        self.assertNotEqual(a["active"], "regla")                     # uno sin revisar no cuenta
        model.watch(a, shift(model_pos=0, rule_pos=1))                # el segundo, aunque no seguido
        self.assertEqual(a["active"], "regla")
        self.assertIn("2 turnos revisados", a["log"][-1]["causes"][0])

    def test_distributing_weights_needs_the_use_an_approved_format_a_memorization_review_and_specific_rights(self):
        self.assertEqual(model.can_distribute_weights(MANIFEST, {}),
                         ["uso redistribucion_pesos", "formato aprobado", "revisión de memorización",
                          "derechos específicos (contrato)"])
        ok = {"format_approved": True, "memorization_review": {"by": "DPO", "date": "2027-03-01"}, "contract": "§9"}
        self.assertEqual(model.can_distribute_weights(dict(MANIFEST, uses=["redistribucion_pesos"]), ok), [])


@unittest.skipUnless(dataset is not None and HAVE_ARROW, "sin cryptography o pyarrow")
class CommandLineTest(unittest.TestCase):
    def run_cli(self, tool, *args):
        return subprocess.run([sys.executable, str(REPO / "ml" / tool), *args], capture_output=True, text=True)

    def test_build_evaluate_and_shadow_from_files_and_without_enablement_the_rule_stays(self):
        d = Path(tempfile.mkdtemp())
        w, (k, pub) = World(), key_pair()
        (d / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
        (d / "pub.pem").write_bytes(pub.public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
        s = spec()
        s["authorization"]["expires"] = (datetime.now(timezone.utc).date() + timedelta(days=90)).isoformat()
        (d / "spec.json").write_text(json.dumps(s))
        (d / "ev.jsonl").write_text("\n".join(json.dumps(e) for e in w.events))
        (d / "lab.jsonl").write_text("\n".join(json.dumps(x) for x in w.labels))
        (d / "alias.json").write_text(json.dumps(model.new_alias("t1")))
        built = self.run_cli("dataset.py", "build", *(str(d / f) for f in ("spec.json", "ev.jsonl", "lab.jsonl")),
                             "--key", str(d / "k.pem"), "--out", str(d / "snap"))
        self.assertEqual(built.returncode, 0, built.stderr)
        evaluate_args = ("evaluate", str(d / "snap"), str(d / "alias.json"), "--pub", str(d / "pub.pem"),
                         "--key", str(d / "k.pem"), "--out", str(d / "verdict.json"))
        ev = self.run_cli("model.py", *evaluate_args)
        self.assertEqual((ev.returncode, json.loads(ev.stdout)["status"]), (0, "apto"), ev.stderr)
        card = (d / "verdict.md").read_text()
        self.assertIn("Veredicto: **apto**", card)
        self.assertIn("no predice ataques", card)
        doc = json.loads(json.loads((d / "verdict.json").read_text())["document"])
        self.assertIn("commit", doc["model"]["environment"])
        again = self.run_cli("model.py", *evaluate_args)
        self.assertEqual((again.returncode, again.stderr.strip()), (2, "rechazado: test_already_used"))
        shadow = ("shadow", str(d / "alias.json"), str(d / "verdict.json"), "--pub", str(d / "pub.pem"))
        sh = self.run_cli("model.py", *shadow)
        self.assertEqual(json.loads(sh.stdout)["active"], "regla", sh.stderr)
        self.assertEqual(self.run_cli("model.py", *shadow).stderr.strip(), "rechazado: test_already_used")
        (d / "turno.json").write_text(json.dumps({"at": 5, "reviewed": True}))
        bad = self.run_cli("model.py", "watch", str(d / "alias.json"), str(d / "turno.json"))
        self.assertEqual((bad.returncode, bad.stderr.strip()), (2, "rechazado: shift_at"))
        (d / "ev2.jsonl").write_text(json.dumps({"session_id": "x", "tenant_id": "t1", "kind": "auth.result"}))
        broken = self.run_cli("dataset.py", "build", str(d / "spec.json"), str(d / "ev2.jsonl"), str(d / "lab.jsonl"),
                              "--key", str(d / "k.pem"), "--out", str(d / "snap3"))
        self.assertEqual(broken.returncode, 2)
        self.assertTrue(broken.stderr.startswith("rechazado: "), broken.stderr)
        (d / "spec.json").write_text(json.dumps(spec(purpose="redistribucion_dataset")))
        no = self.run_cli("dataset.py", "build", *(str(d / f) for f in ("spec.json", "ev.jsonl", "lab.jsonl")),
                          "--key", str(d / "k.pem"), "--out", str(d / "snap2"))
        self.assertEqual(no.returncode, 1)
        self.assertIn("la regla sigue activa", no.stdout)
        self.assertFalse((d / "snap2").exists())


if __name__ == "__main__":
    unittest.main()
