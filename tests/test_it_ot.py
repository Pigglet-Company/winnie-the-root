"""H07-OT: perfil industrial separado y cerrado por defecto (diseño OT-ISO-001, SEC-CONT-001). Un paquete del
perfil industrial no abre su puerto sin un expediente de emplazamiento firmado por el responsable OT, aunque
gestión lo active en un perfil firmado."""
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from it_support import ROOT  # noqa: F401  (añade it/ al path)

import agent as agent_mod

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None
else:
    import ot
    import plugin
    import profile
    import sensor
    from test_it_plugin import free_port, greet, signed_copy, wait

NOW = datetime(2027, 3, 10, 10, 0, tzinfo=timezone.utc)
DOSSIER = {
    "site_id": "planta-norte", "sensor_id": "S1", "environment": "laboratorio",
    "owner": "Dirección de planta norte", "ot_owner": "Responsable OT de planta norte",
    "twin": "gemelo de la línea 2 en el laboratorio de integración",
    "availability_assessment": "sin dependencia del proceso; caída aceptada",
    "functional_safety_assessment": "sin interacción con funciones de seguridad (revisado por SF)",
    "change_window": {"from": "2027-03-10T08:00:00Z", "to": "2027-03-10T18:00:00Z"},
    "network_limits": ["sólo VLAN de laboratorio 210", "sin ruta hacia la red de control"],
    "independent_stop": "corte de la toma del switch del laboratorio por el responsable OT",
    "authorization": {"by": "Responsable OT de planta norte", "at": "2027-03-09",
                      "scope": "prueba del banner industrial en el laboratorio de integración"},
}


def industrial_catalogue():
    decl = plugin.read_declaration(Path(ROOT) / "it" / "plugins" / "banner")
    return dict(decl["catalogue"], profile="industrial", label="Banner industrial de prueba")


@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class DossierTest(unittest.TestCase):
    def setUp(self):
        self.ot_key = Ed25519PrivateKey.generate()
        self.management_key = Ed25519PrivateKey.generate().public_key()

    def gate(self, dossier=DOSSIER, key=None, sensor_id="S1", now=NOW, management_key=None):
        signed = None if dossier is None else ot.sign(key or self.ot_key, dossier)
        return ot.Gate(self.ot_key.public_key(), signed, sensor_id, management_key or self.management_key,
                       lambda: now)

    def test_without_a_dossier_or_with_an_incomplete_one_the_industrial_profile_stays_closed(self):
        self.assertEqual(self.gate(None).refusal(), "ot_dossier_missing")
        self.assertEqual(ot.Gate.closed("S1").refusal(), "ot_dossier_missing")
        self.assertEqual(ot.gaps({"sensor_id": "S1"}),
                         ["site_id", "environment", "owner", "ot_owner", "twin", "availability_assessment",
                          "functional_safety_assessment", "change_window", "network_limits", "independent_stop",
                          "authorization"])
        bad = dict(DOSSIER, independent_stop="")
        self.assertEqual(self.gate(bad).refusal(), "dossier_incomplete:independent_stop")
        self.assertEqual(self.gate(dict(DOSSIER, environment="oficina")).refusal(), "dossier_incomplete:environment")

    def test_a_complete_lab_dossier_signed_by_the_ot_owner_opens_it_for_its_sensor_and_window(self):
        self.assertIsNone(self.gate().refusal())

    def test_a_dossier_signed_by_another_key_for_another_sensor_or_outside_its_window_is_refused(self):
        self.assertEqual(self.gate(key=Ed25519PrivateKey.generate()).refusal(), "bad_signature")
        self.assertEqual(self.gate(sensor_id="S2").refusal(), "not_for_this_sensor")
        late = datetime(2027, 3, 10, 18, 0, 1, tzinfo=timezone.utc)
        self.assertEqual(self.gate(now=late).refusal(), "outside_change_window")

    def test_the_management_key_is_not_valid_as_the_ot_owners_key(self):
        self.assertEqual(self.gate(management_key=self.ot_key.public_key()).refusal(), "management_key_not_ot")
        self.assertIsNone(self.gate(management_key=Ed25519PrivateKey.generate().public_key()).refusal())

    def test_work_in_a_real_plant_needs_a_later_decision_and_is_refused_here(self):
        self.assertEqual(self.gate(dict(DOSSIER, environment="planta")).refusal(), "plant_needs_decision")


@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class IndustrialProfileTest(unittest.TestCase):
    def setUp(self):
        self.dist, self.ot_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.agent = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T1", sensor_id="S1")
        self.root, _ = signed_copy(self.dist, catalogue=industrial_catalogue())
        self.port = free_port()

    def supervisor(self, dossier=None, now=NOW):
        signed = None if dossier is None else ot.sign(self.ot_key, dossier)
        gate = ot.Gate(self.ot_key.public_key(), signed, "S1", Ed25519PrivateKey.generate().public_key(), lambda: now)
        sup = sensor.Supervisor(self.agent, plugins=plugin.load_external(self.root, self.dist.public_key()),
                                ot_gate=gate)
        self.addCleanup(sup.stop)
        return sup

    def profile(self):
        return {"revision": 1, "plugins": {"banner": {"enabled": True, "port": self.port}}}

    def test_even_an_admin_signed_profile_is_refused_before_the_listener_opens_without_the_dossier(self):
        sup = self.supervisor()
        admin = Ed25519PrivateKey.generate()   # clave de gestión: firma el perfil de sensor
        applier = profile.Applier(Path(tempfile.mkdtemp()), "T1", "S1", admin.public_key(), sup.manifest)
        applier.apply(profile.issue(admin, sup.manifest, "T1", "S1", 1, self.profile()["plugins"]))
        sup.apply(applier.applied())
        self.assertEqual(sup.health()["banner"], {"state": "rechazado", "restarts": 0, "reason": "ot_dossier_missing"})
        with self.assertRaises(ConnectionRefusedError):
            greet(self.port)

    def test_in_an_authorized_lab_it_listens_and_is_seen_from_outside(self):
        sup = self.supervisor(DOSSIER)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "activo"))
        self.assertEqual(greet(self.port), b"220 servicio listo\r\n")

    def test_when_the_change_window_closes_it_is_stopped_without_a_new_profile(self):
        sup = self.supervisor(DOSSIER)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "activo"))
        sup.ot_gate.now = lambda: datetime(2027, 3, 11, tzinfo=timezone.utc)
        sup.enforce()
        self.assertEqual(sup.health()["banner"],
                         {"state": "rechazado", "restarts": 0, "reason": "outside_change_window"})
        self.assertTrue(wait(self.closed))

    def closed(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                return False
        except OSError:
            return True

    def test_a_profile_cannot_mix_industrial_and_it_plugins(self):
        manifest = plugin.extend(profile.load_manifest(), plugin.load_external(self.root, self.dist.public_key()).packages)
        with self.assertRaisesRegex(profile.ProfileError, "industrial_mixed"):
            profile.validate(manifest, {"banner": {"enabled": True}, "http-basic": {"enabled": True, "port": 8081}})
        profile.validate(manifest, {"banner": {"enabled": True}, "http-basic": {"enabled": False}})

    def test_the_core_catalogue_offers_no_industrial_plugin(self):
        self.assertEqual([n for n, s in profile.load_manifest()["plugins"].items() if s.get("profile")], [])

    def test_an_industrial_package_that_declares_a_proxy_or_upstream_to_the_process_is_rejected(self):
        for field in ("upstream", "proxy_to"):
            cat = industrial_catalogue()
            cat["fields"] = dict(cat["fields"], **{field: {"type": "enum", "values": ["plc-1:502"]}})
            root, _ = signed_copy(self.dist, catalogue=cat)
            self.assertEqual(plugin.load_all(root, self.dist.public_key()).rejected, {"banner": "ot_control_not_allowed"})
        root, _ = signed_copy(self.dist, catalogue=dict(industrial_catalogue(), profile="planta"))
        self.assertEqual(plugin.load_all(root, self.dist.public_key()).rejected, {"banner": "bad_declaration"})


@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class CommandLineTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(Path(ROOT) / "it" / "ot.py"), *args], capture_output=True,
                              text=True)

    def test_check_names_what_the_dossier_lacks_and_rejects_malformed_input(self):
        d = Path(tempfile.mkdtemp())
        (d / "e.json").write_text(json.dumps(dict(DOSSIER, independent_stop="")))
        r = self.run_cli("check", str(d / "e.json"))
        self.assertEqual((r.returncode, r.stdout.splitlines()[1:]), (1, ["- independent_stop"]))
        (d / "ok.json").write_text(json.dumps(DOSSIER))
        self.assertEqual(self.run_cli("check", str(d / "ok.json")).returncode, 0)
        (d / "bad.json").write_text("{")
        bad = self.run_cli("check", str(d / "bad.json"))
        self.assertEqual((bad.returncode, bad.stderr.strip()), (2, "rechazado: bad_input"))
