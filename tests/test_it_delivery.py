"""Cierre H05: expediente de entrega de la versión comercial on-prem (alcance, derechos por activo,
diferencias con el build pilotado y cuatro expedientes enlazados)."""
import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "it"))
import delivery  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:   # sin dependencias del colector
    Ed25519PrivateKey = None
else:
    import release
    from test_it_release import source_tree

SCOPE = {
    "version": "0.5.0",
    "platforms": [{"os": "Debian 12", "arch": "amd64", "python": "3.12.8", "abi": "winnie-plugin/1",
                   "components": ["sensor", "consola"]}],
    "slo": [{"metric": "search_ms", "target": "p95 <= 800", "source": "acta de piloto"}],
    "support": {"channel": "soporte por reproducción sintética (docs/it-offline-support.md)",
                "hours": "laborables 9-18 CET"},
    "psirt": {"owner": "Responsable PSIRT", "deputy": "Suplente PSIRT", "intake": "CVD por correo cifrado"},
    "patches": "correcciones de seguridad en 0.5.x hasta EOL",
    "advisories": "aviso firmado por el canal de entrega",
    "eol": "2028-06-30",
    "migration_guide": "docs/it-delivery.md",
}

CLOSED = {"license": "licencia comercial Winnie on-prem", "notices": "NOTICE + sbom.spdx.json",
          "recipient": "Cliente piloto S.A.", "rights": "uso interno en sus instalaciones",
          "purpose": "detección y custodia en su red", "validity": "hasta 2028-06-30",
          "withdrawal": "revocar claves y borrar en 30 días", "approved_by": "Titular de los derechos",
          "owner": "Titular de los derechos"}
ASSETS = {a: {"delivered": True, **CLOSED} for a in ("sensor", "consola", "reglas", "informes")} | {
          "datasets": {"delivered": False, "owner": "Titular de los derechos"},
          "pesos": {"delivered": False, "owner": "Titular de los derechos"}}


class ScopeTest(unittest.TestCase):
    def test_a_complete_scope_has_no_gaps(self):
        self.assertEqual(delivery.check_scope(SCOPE), [])

    def test_each_missing_element_of_the_approved_scope_is_a_gap(self):
        scope = copy.deepcopy(SCOPE)
        del scope["eol"]
        scope["psirt"]["deputy"] = ""
        scope["platforms"][0]["abi"] = None
        self.assertCountEqual(delivery.check_scope(scope), ["eol", "psirt.deputy", "platforms[0].abi"])

    def test_owner_and_deputy_of_the_psirt_are_different_people(self):
        scope = copy.deepcopy(SCOPE)
        scope["psirt"]["deputy"] = scope["psirt"]["owner"]
        self.assertIn("psirt.deputy", delivery.check_scope(scope))

    def test_a_scope_without_platforms_or_with_a_bad_eol_is_incomplete(self):
        scope = copy.deepcopy(SCOPE) | {"platforms": [], "eol": "pronto"}
        self.assertCountEqual(delivery.check_scope(scope), ["platforms", "eol"])
        self.assertEqual(delivery.check_scope("x"), ["scope"])


class RightsTest(unittest.TestCase):
    def test_a_delivered_asset_with_every_right_recorded_and_approved_is_closed(self):
        self.assertEqual(delivery.rights(ASSETS)["sensor"], {"status": "cerrado", "missing": [],
                                                             "owner": "Titular de los derechos"})

    def test_an_asset_without_approval_stays_pending_with_its_owner_and_what_is_missing(self):
        assets = copy.deepcopy(ASSETS)
        assets["consola"].update(approved_by="", withdrawal=None)
        self.assertEqual(delivery.rights(assets)["consola"],
                         {"status": "pendiente", "missing": ["withdrawal", "approved_by"],
                          "owner": "Titular de los derechos"})

    def test_an_asset_not_delivered_is_recorded_as_such_and_not_promised(self):
        self.assertEqual(delivery.rights(ASSETS)["pesos"]["status"], "no entregado")

    def test_every_asset_of_the_design_must_be_declared_and_a_pending_one_needs_an_owner(self):
        with self.assertRaisesRegex(delivery.DeliveryError, "asset_undeclared:informes"):
            delivery.rights({k: v for k, v in ASSETS.items() if k != "informes"})
        assets = copy.deepcopy(ASSETS) | {"informes": {"delivered": True}}
        with self.assertRaisesRegex(delivery.DeliveryError, "asset_without_owner:informes"):
            delivery.rights(assets)


@unittest.skipIf(Ed25519PrivateKey is None or shutil.which("git") is None, "sin cryptography o git")
class BuildDiffTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = Ed25519PrivateKey.generate()
        cls.piloted = cls.bundle(source_tree())

    @classmethod
    def bundle(cls, src):
        return release.build(src, "0.5.0-rc1", "candidata", cls.key, Path(tempfile.mkdtemp()), []).bundle.read_bytes()

    def test_the_same_build_has_no_differences_and_nothing_to_repeat(self):
        diff = delivery.build_diff(self.piloted, self.bundle(source_tree()), REPO / "tests")
        self.assertTrue(diff["same"])
        self.assertEqual((diff["changed"], diff["suites"]), ([], []))

    def test_a_changed_module_lists_the_difference_and_the_suites_that_exercise_it(self):
        def edit(src):
            path = src / "it/pilot.py"
            path.write_text(path.read_text() + "# corrección posterior al piloto\n")
        diff = delivery.build_diff(self.piloted, self.bundle(source_tree(edit)), REPO / "tests")
        self.assertFalse(diff["same"])
        self.assertEqual(diff["changed"], ["it/pilot.py"])
        self.assertEqual(diff["suites"], ["tests/test_it_pilot.py"])

    def test_a_changed_dependency_repeats_every_suite_and_the_offline_install(self):
        def edit(src):
            path = src / "it/licenses.json"
            path.write_text(path.read_text().replace("pendiente", "pendiente", 1) + "\n")
        diff = delivery.build_diff(self.piloted, self.bundle(source_tree(edit)), REPO / "tests")
        self.assertEqual(diff["changed"], ["it/licenses.json"])
        self.assertIn("tests/check_it_offline_install.sh", diff["suites"])
        self.assertIn("tests/test_it_release.py", diff["suites"])

    def test_a_changed_guide_asks_for_review_instead_of_a_suite(self):
        def edit(src):
            (src / "docs/it-offline-support.md").write_text("cambiada\n")
        diff = delivery.build_diff(self.piloted, self.bundle(source_tree(edit)), REPO / "tests")
        self.assertEqual((diff["suites"], diff["review"]), ([], ["docs/it-offline-support.md"]))

    def test_a_bundle_without_provenance_is_refused(self):
        with self.assertRaisesRegex(delivery.DeliveryError, "bad_bundle"):
            delivery.build_diff(b"no es un bundle", self.piloted, REPO / "tests")


DIGEST = "a" * 64
OWNER = "Responsable de producto"


def done(ref):
    return {"ref": ref, "result": "superado", "owner": OWNER}


def signed(owner):
    return {"by": owner, "date": "2027-03-01", "channel": "acta firmada en papel", "owner": owner}


PILOTED = {"version": "0.5.0-rc1", "digest": DIGEST}


def acta():
    """Lo que deja pilot.record() de un piloto que promueve."""
    return {"format": "winnie-pilot-record/1", "version": "0.5.0-rc1", "decision": "promover", "pending": [],
            "observed": {"cost_per_sensor_month": {"status": "medido", "value": 41.5}},
            "targets": {"slo": {"search_ms": "p95 <= 800"}, "support": "laborables 9-18 CET, 2 personas"},
            "psirt": [{"exercise_id": "T1", "situation": "vulnerabilidad explotada", "result": "superado",
                       "release": "0.5.0-rc1"}],
            "signatures_pending": ["cliente", "Dueño de la red", "Dueño de los datos"]}


def licenses(status="resuelta"):
    return {"components": {"winnie-it": {"license": "LicenseRef-Winnie", "status": status,
                                         "decides": "titular del producto (cierre H05)"},
                           "cryptography==50.0.2": {"license": "Apache-2.0 OR BSD-3-Clause", "status": "resuelta"}}}


def full_spec():
    """Una entrega completa: todo cerrado y aprobado por las personas que corresponde."""
    return {
        "version": "0.5.0", "scope": copy.deepcopy(SCOPE), "assets": copy.deepcopy(ASSETS),
        "piloted": dict(PILOTED), "delivered_digest": DIGEST, "accepted_digest": DIGEST,
        "licenses": licenses(),
        "repo": {k: done(f"repo:{k}") for k in delivery.REPO_ITEMS},
        "deployment": {k: done(f"despliegue:{k}") for k in delivery.DEPLOYMENT_ITEMS},
        "pilot": {"record": acta(), "owner": OWNER, "case": "acceptance/H05/caso-piloto.zip (verify.py)",
                  "signatures": {"by": ["cliente", "Dueño de la red", "Dueño de los datos"],
                                 "date": "2027-02-20", "channel": "acta firmada en papel"}},
        "human": {k: signed("Cliente piloto S.A." if k == "client_acceptance" else OWNER)
                  for k in delivery.HUMAN_ITEMS},
    }


class DossierTest(unittest.TestCase):
    def test_a_delivery_with_every_record_closed_is_accepted_for_the_accepted_digest(self):
        d = delivery.dossier(full_spec())
        self.assertEqual(d["status"], "aceptada")
        self.assertEqual({k: v["status"] for k, v in d["records"].items()},
                         dict.fromkeys(("repo", "deployment", "pilot", "human"), "completo"))
        self.assertEqual(d["pending"], [])
        self.assertEqual({a["asset"] for a in d["delivered"]}, {"sensor", "consola", "reglas", "informes"})

    def test_each_delivered_asset_says_how_the_client_verifies_it(self):
        how = {a["asset"]: a for a in delivery.dossier(full_spec())["delivered"]}
        self.assertEqual(how["sensor"]["digest"], DIGEST)
        self.assertIn("release.py verify", how["sensor"]["verify"])
        self.assertIn("winnie-it-0.5.0.release.json", how["reglas"]["verify"])
        self.assertIsNone(how["informes"]["digest"])          # los genera el cliente
        self.assertIn("verify.py", how["informes"]["verify"])
        self.assertEqual([p["os"] for p in how["sensor"]["coverage"]["platforms"]], ["Debian 12"])

    def test_a_missing_client_acceptance_keeps_the_candidate_and_names_its_owner(self):
        spec = full_spec()
        spec["human"]["client_acceptance"] = {"owner": "Cliente piloto S.A."}
        d = delivery.dossier(spec)
        self.assertEqual(d["status"], "candidata")
        self.assertEqual(d["records"]["human"]["status"], "pendiente")
        self.assertIn({"record": "human", "item": "client_acceptance", "owner": "Cliente piloto S.A."},
                      d["pending"])

    def test_a_pending_item_without_an_owner_is_refused(self):
        spec = full_spec()
        spec["deployment"]["host_loss"] = {"result": "pendiente"}
        with self.assertRaisesRegex(delivery.DeliveryError, "item_without_owner:deployment.host_loss"):
            delivery.dossier(spec)

    def test_a_failed_test_fails_its_record_and_the_delivery_stays_candidate(self):
        spec = full_spec()
        spec["deployment"]["rollback"]["result"] = "fallido"
        d = delivery.dossier(spec)
        self.assertEqual((d["status"], d["records"]["deployment"]["status"]), ("candidata", "fallido"))

    def test_a_delivered_digest_other_than_the_accepted_one_is_not_accepted(self):
        spec = full_spec() | {"delivered_digest": "b" * 64}
        d = delivery.dossier(spec)
        self.assertEqual(d["status"], "candidata")
        self.assertIn({"record": "repo", "item": "digest entregado distinto del aceptado", "owner": OWNER},
                      d["pending"])

    def changed_build(self, **build):
        new = "c" * 64
        return full_spec() | {"delivered_digest": new, "accepted_digest": new,
                              "build": {"piloted": DIGEST, "candidate": new, "same": False, "suites": [],
                                        "review": []} | build}

    def test_a_build_changed_since_the_pilot_needs_its_affected_suites_repeated(self):
        spec = self.changed_build(suites=["tests/test_it_pilot.py"], changed=["it/pilot.py"])
        d = delivery.dossier(spec)
        self.assertEqual(d["status"], "candidata")
        self.assertIn({"record": "repo", "item": "repetir tests/test_it_pilot.py", "owner": OWNER}, d["pending"])
        spec["repeated"] = ["tests/test_it_pilot.py"]
        self.assertEqual(delivery.dossier(spec)["status"], "aceptada")

    def test_a_changed_guide_must_be_reviewed_and_does_not_demand_every_suite(self):
        spec = self.changed_build(review=["docs/it-delivery.md"], changed=["docs/it-delivery.md"])
        self.assertEqual(delivery.dossier(spec)["records"]["repo"]["pending"],
                         [{"record": "repo", "item": "revisar docs/it-delivery.md", "owner": OWNER}])
        spec["reviewed"] = ["docs/it-delivery.md"]
        self.assertEqual(delivery.dossier(spec)["status"], "aceptada")

    def test_a_build_diff_of_other_bundles_or_a_hand_written_same_does_not_count(self):
        for build in ({"piloted": "d" * 64}, {"candidate": DIGEST}):
            spec = self.changed_build(**build)
            self.assertIn({"record": "repo", "owner": OWNER,
                           "item": "diferencias con el build pilotado sin calcular sobre estos bundles"},
                          delivery.dossier(spec)["pending"])
        spec = self.changed_build()
        spec["build"] = {"same": True}
        self.assertEqual(delivery.dossier(spec)["status"], "candidata")

    def test_a_pending_third_party_license_keeps_the_candidate_with_who_decides(self):
        spec = full_spec() | {"licenses": licenses("pendiente")}
        self.assertIn({"record": "repo", "item": "licencia de winnie-it", "owner": "titular del producto (cierre H05)"},
                      delivery.dossier(spec)["pending"])
        del spec["licenses"]
        self.assertEqual(delivery.dossier(spec)["records"]["repo"]["status"], "pendiente")

    def test_the_pilot_record_counts_only_promoted_signed_and_with_the_slo_of_the_scope(self):
        for change in (lambda s: s["pilot"]["record"].update(decision="pendiente"),
                       lambda s: s["pilot"]["signatures"]["by"].remove("cliente"),
                       lambda s: s["pilot"]["signatures"].update(by="cliente, Dueño de la red, Dueño de los datos"),
                       lambda s: s["pilot"]["record"].update(version="0.4.0"),
                       lambda s: s["pilot"]["record"]["observed"].clear(),
                       lambda s: s["pilot"]["record"]["targets"].pop("support"),
                       lambda s: s["pilot"]["record"]["psirt"][0].update(release="0.4.0"),
                       lambda s: s["pilot"].pop("case"),
                       lambda s: s["scope"]["slo"].append({"metric": "install_s", "target": "p90 <= 600",
                                                           "source": "contrato"})):
            spec = full_spec()
            change(spec)
            self.assertEqual(delivery.dossier(spec)["records"]["pilot"]["status"], "pendiente")

    def test_open_rights_or_scope_gaps_keep_the_human_record_pending(self):
        spec = full_spec()
        spec["assets"]["consola"]["approved_by"] = ""
        spec["scope"]["eol"] = None
        d = delivery.dossier(spec)
        self.assertEqual(d["records"]["human"]["status"], "pendiente")
        self.assertIn({"record": "human", "item": "derechos de consola: approved_by",
                       "owner": "Titular de los derechos"}, d["pending"])
        self.assertIn({"record": "human", "item": "alcance: eol", "owner": OWNER}, d["pending"])

    def test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised(self):
        d = delivery.dossier(full_spec())
        self.assertEqual(d["not_promised"],
                         ["datasets", "pesos", "ML por cliente (H06)", "gestionado o híbrido (H07)", "OT (H07)"])

    def test_without_the_holders_distribution_authorization_nothing_is_accepted(self):
        spec = full_spec()
        spec["human"]["distribution_authorization"] = {"owner": "Titular de los derechos"}
        self.assertIn({"record": "human", "item": "distribution_authorization", "owner": "Titular de los derechos"},
                      delivery.dossier(spec)["pending"])

    def test_the_template_for_the_client_is_a_candidate_with_every_approval_pending(self):
        d = delivery.dossier(json.loads((REPO / "it/delivery.example.json").read_text()))
        self.assertEqual(d["status"], "candidata")
        self.assertEqual({r["status"] for r in d["records"].values()}, {"pendiente"})


class CommandLineTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(REPO / "it/delivery.py"), *args], capture_output=True, text=True)

    def write(self, doc):
        path = Path(tempfile.mkdtemp()) / "doc.json"
        path.write_text(json.dumps(doc))
        return str(path)

    def test_the_dossier_exits_zero_only_when_accepted(self):
        ok = self.run_cli("dossier", self.write(full_spec()))
        self.assertEqual((ok.returncode, json.loads(ok.stdout)["status"]), (0, "aceptada"))
        spec = full_spec()
        spec["human"]["client_acceptance"] = {"owner": "Cliente piloto S.A."}
        self.assertEqual(self.run_cli("dossier", self.write(spec)).returncode, 1)

    def test_scope_gaps_exit_one_and_malformed_input_is_refused_with_its_reason(self):
        gaps = self.run_cli("scope", self.write(SCOPE | {"eol": ""}))
        self.assertEqual((gaps.returncode, gaps.stdout.split()), (1, ["eol"]))
        bad = self.run_cli("dossier", self.write({"version": "0.5.0", "assets": {}}))
        self.assertEqual(bad.returncode, 2)
        self.assertIn("rechazado: asset_undeclared:sensor", bad.stderr)


if __name__ == "__main__":
    unittest.main()
