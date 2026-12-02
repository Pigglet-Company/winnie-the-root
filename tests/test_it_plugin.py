"""Contrato de plugin firmado: paquete externo verificado antes de abrir puerto (H04; diseño §12, PLUG-001)."""
import base64
import http.client
import json
import os
import shutil
import signal
import socket
import tempfile
import time
import unittest
from pathlib import Path

from it_support import ROOT  # noqa: F401  (añade it/ al path)

import agent as agent_mod

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None
else:
    import plugin
    import sensor

BANNER = Path(__file__).resolve().parents[1] / "it" / "plugins" / "banner"


def signed_copy(key, src=BANNER, **over):
    """Copia del paquete en un directorio de plugins propio, con cambios en su declaración, firmada por `key`."""
    root = Path(tempfile.mkdtemp())
    dst = root / src.name
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("plugin.sig", "__pycache__"))
    if over:
        decl = plugin.read_declaration(dst)
        for k, v in over.items():
            decl[k] = v
        plugin.write_declaration(dst, decl)
    plugin.sign(dst, key)
    return root, dst


@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class LoadTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key()

    def test_a_signed_package_is_offered_in_the_catalogo_de_plugins(self):
        root, _ = signed_copy(self.key)
        packages, rejected = plugin.load_all(root, self.pub)
        self.assertEqual(rejected, {})
        self.assertEqual([p.name for p in packages], ["banner"])
        self.assertIn("port", packages[0].catalogue["fields"])

    def test_a_package_signed_by_another_key_or_altered_after_signing_is_rejected(self):
        root, _ = signed_copy(Ed25519PrivateKey.generate())
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "bad_signature"}))
        root, dst = signed_copy(self.key)
        with open(dst / "banner.py", "a") as f:
            f.write("\n# cambio posterior a la firma\n")
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "file_mismatch"}))
        (dst / "plugin.sig").unlink()
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "unsigned"}))

    def test_an_incompatible_abi_is_rejected(self):
        root, _ = signed_copy(self.key, abi={"min": plugin.ABI + 1, "max": plugin.ABI + 1})
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "abi_incompatible"}))

    def test_a_package_for_another_platform_or_with_a_malformed_declaration_is_rejected(self):
        root, _ = signed_copy(self.key, platform={"os": ["win32"], "python": [3, 11]})
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "platform_incompatible"}))
        root, _ = signed_copy(self.key, limits={"memory_mb": "128", "fds": 64})
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "bad_declaration"}))

    def test_a_package_cannot_offer_more_capture_than_the_core(self):
        decl = plugin.read_declaration(BANNER)
        decl["catalogue"]["fields"]["capture"]["values"] = ["it-minimo", "forense"]
        root, _ = signed_copy(self.key, catalogue=decl["catalogue"])
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "capture_not_allowed"}))

    def test_a_package_cannot_ask_for_kinds_outside_the_interaction_records_or_limits_above_the_core(self):
        root, _ = signed_copy(self.key, permissions={"kinds": ["network.connection.start", "sensor.heartbeat"]})
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "kind_not_allowed"}))
        root, _ = signed_copy(self.key, limits={"memory_mb": 4096, "fds": 64})
        self.assertEqual(plugin.load_all(root, self.pub), ([], {"banner": "limit_exceeded"}))


def free_port():
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def greet(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
        return c.recv(64)


@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.agent = agent_mod.Agent(str(Path(tempfile.mkdtemp()) / "q.db"), tenant_id="T1", sensor_id="S1")
        self.http, self.banner = free_port(), free_port()

    def supervisor(self, root):
        sup = sensor.Supervisor(self.agent, plugins=plugin.load_external(root, self.key.public_key()))
        self.addCleanup(sup.stop)
        return sup

    def profile(self, revision=1, banner=True):
        return {"revision": revision, "plugins": {"http-basic": {"enabled": True, "port": self.http},
                                                  "banner": {"enabled": banner, "port": self.banner}}}

    def records(self):
        return [i for i in self.agent.batch(max_items=1000) if i["kind"] != "config.change"]

    def test_the_banner_runs_from_its_package_in_its_own_process_without_touching_the_core(self):
        root, _ = signed_copy(self.key)
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "activo"))
        self.assertEqual(greet(self.banner), b"220 servicio listo\r\n")
        self.assertTrue(wait(lambda: len(self.records()) == 2))
        start, end = self.records()
        self.assertEqual((start["kind"], end["kind"]), ("network.connection.start", "network.connection.end"))
        self.assertEqual(end["parent_event_id"], start["event_id"])
        self.assertEqual(json.loads(base64.b64decode(end["raw"]))["bytes_out"], 20)
        self.assertNotEqual(sup.status()["banner"]["pid"], sup.status()["http-basic"]["pid"])
        self.assertEqual({(r["provenance"]["producer"], r["provenance"]["version"]) for r in (start, end)},
                         {("plugin:banner", "0.1.0")}, "cada registro nombra el paquete que lo produjo")

    def test_the_banner_greets_concurrent_connections_within_its_declared_memory_limit(self):
        root, _ = signed_copy(self.key)
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "activo"))
        clients = 12
        conns = [socket.create_connection(("127.0.0.1", self.banner), timeout=3) for _ in range(clients)]
        try:
            self.assertEqual([c.recv(64) for c in conns], [b"220 servicio listo\r\n"] * clients,
                             "cada conexión tiene su hilo dentro del límite de memoria del paquete")
        finally:
            for c in conns:
                c.close()

    def test_an_incompatible_package_is_rejected_before_its_port_opens_and_reported_in_the_latido(self):
        root, _ = signed_copy(self.key, abi={"min": plugin.ABI + 1, "max": plugin.ABI + 1})
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["http-basic"]["state"] == "activo"))
        with self.assertRaises(ConnectionRefusedError):
            greet(self.banner)
        self.assertEqual(sup.health()["banner"], {"state": "rechazado", "restarts": 0, "reason": "abi_incompatible"})
        self.assertNotIn("banner", sup.manifest["plugins"], "el catálogo no ofrece lo rechazado")

    def test_the_banner_can_only_send_the_kinds_and_fields_its_package_declares(self):
        root, dst = signed_copy(self.key)
        (dst / "banner.py").write_text(
            "import json,sys,time\n"
            "w=lambda m: (sys.stdout.write(json.dumps(m)+'\\n'), sys.stdout.flush())\n"
            "w({'tick':1})\n"
            "w({'kind':'protocol.request','data':{},'session':'s1','ref':'r1'})\n"
            "w({'kind':'network.connection.start','data':{'src':'1.2.3.4:5','password':'x'},'session':'s1'})\n"
            "w({'kind':'network.connection.start','data':{'src':['x']},'session':'s1'})\n"
            "w({'kind':'network.connection.start','data':{},'session':['s1']})\n"
            "w({'kind':'network.connection.start','data':{'src':'1.2.3.4:5'},'session':'s1','ref':'r2'})\n"
            "time.sleep(30)\n")
        plugin.sign(dst, self.key)
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: len(self.records()) == 1))
        time.sleep(0.3)
        self.assertEqual([i["kind"] for i in self.records()], ["network.connection.start"])
        self.assertEqual(self.agent.state()["discarded"], 4)

    def test_a_package_changed_on_disk_does_not_come_back_after_it_stops(self):
        root, dst = signed_copy(self.key)
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "activo"))
        with open(dst / "banner.py", "a") as f:
            f.write("\n# reescrito por el propio plugin\n")
        os.kill(sup.status()["banner"]["pid"], signal.SIGKILL)
        self.assertTrue(wait(lambda: sup.status()["banner"]["state"] == "rechazado"))
        self.assertEqual(sup.health()["banner"], {"state": "rechazado", "restarts": 1, "reason": "file_mismatch"})
        with self.assertRaises(ConnectionRefusedError):
            greet(self.banner)

    def test_http_keeps_serving_while_the_banner_is_stopped(self):
        root, _ = signed_copy(self.key)
        sup = self.supervisor(root)
        sup.apply(self.profile())
        self.assertTrue(wait(lambda: all(sup.status()[n]["state"] == "activo" for n in ("http-basic", "banner"))))
        http_pid = sup.status()["http-basic"]["pid"]
        sup.apply(self.profile(revision=2, banner=False))
        self.assertEqual(sup.status()["banner"]["state"], "desactivado")
        with self.assertRaises(ConnectionRefusedError):
            greet(self.banner)
        self.assertEqual(sup.status()["http-basic"]["pid"], http_pid, "detener el banner no reinicia el HTTP")
        c = http.client.HTTPConnection("127.0.0.1", self.http, timeout=3)
        c.request("GET", "/")
        self.assertEqual(c.getresponse().status, 401)
        c.close()


if __name__ == "__main__":
    unittest.main()
