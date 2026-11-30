"""Supervisor de plugins del sensor IT: procesos aislados, cuotas y perfil aplicado (H02; diseño §9 «Salud y control»)."""
import base64
import http.client
import os
import signal
import socket
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path

from it_support import ROOT  # noqa: F401  (añade it/ al path)

import agent as agent_mod
import sensor

try:
    import collector
except ImportError:
    collector = None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


@unittest.skipIf(collector is None, "sin cryptography para el certificado del plugin TLS")
class SupervisorTest(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        pki = collector.Pki.create(d / "pki", hostnames=["localhost"])
        self.ca = str(pki.ca_cert_path)
        self.agent = agent_mod.Agent(str(d / "q.db"), tenant_id="T1", sensor_id="S1")
        self.sup = sensor.Supervisor(self.agent, tls_cert=str(pki.server_cert_path), tls_key=str(pki.root / "server.key"))
        self.addCleanup(self.sup.stop)
        self.p1, self.p2 = free_port(), free_port()

    def profile(self, **over):
        plugins = {"http-basic": {"enabled": True, "port": self.p1},
                   "http-basic-tls": {"enabled": True, "port": self.p2}}
        for name, conf in over.items():
            plugins[name.replace("_", "-")] |= conf
        return {"revision": 1, "plugins": plugins}

    def hit(self, plugin, n=1, basic=False):
        statuses = []
        for _ in range(n):
            if plugin == "http-basic":
                c = http.client.HTTPConnection("127.0.0.1", self.p1, timeout=3)
            else:
                c = http.client.HTTPSConnection("localhost", self.p2, timeout=3,
                                                context=ssl.create_default_context(cafile=self.ca))
            headers = {"Authorization": "Basic " + base64.b64encode(b"a:b").decode()} if basic else {}
            c.request("GET", "/", headers=headers)
            statuses.append(c.getresponse().status)
            c.close()
        return statuses

    def kinds(self):
        return [i["kind"] for i in self.agent.batch(max_items=1000)
                if i["kind"] != "config.change" and not i["kind"].startswith("network.connection.")]

    def test_each_plugin_runs_in_its_own_process_and_feeds_the_one_queue(self):
        self.sup.apply(self.profile())
        self.assertTrue(wait(lambda: self.sup.status()["http-basic-tls"]["state"] == "activo"))
        pids = {name: st["pid"] for name, st in self.sup.status().items()}
        self.assertEqual(len({os.getpid(), *pids.values()}), 3)
        self.assertEqual(self.hit("http-basic", basic=True) + self.hit("http-basic-tls"), [401, 401])
        self.assertTrue(wait(lambda: len(self.kinds()) == 3))
        self.assertEqual(sorted(self.kinds()), ["auth.result", "protocol.request", "protocol.request"])

    def test_a_hung_plugin_does_not_stop_the_other_and_shows_as_unresponsive(self):
        self.sup.apply(self.profile())
        self.assertTrue(wait(lambda: all(s["state"] == "activo" for s in self.sup.status().values())))
        hung = self.sup.status()["http-basic-tls"]["pid"]
        os.kill(hung, signal.SIGSTOP)
        self.addCleanup(lambda: _kill(hung, signal.SIGCONT))
        self.assertEqual(self.hit("http-basic", 3), [401] * 3)
        self.assertTrue(wait(lambda: self.sup.status()["http-basic-tls"]["state"] == "sin_respuesta",
                             timeout=sensor.UNRESPONSIVE_S + 3))
        self.assertEqual(self.sup.status()["http-basic"]["state"], "activo")

    def test_a_crashed_plugin_is_reported_and_restarted(self):
        self.sup.apply(self.profile())
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["state"] == "activo"))
        os.kill(self.sup.status()["http-basic"]["pid"], signal.SIGKILL)
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["restarts"] == 1, timeout=15))
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["state"] == "activo"))
        self.assertEqual(self.hit("http-basic"), [401])

    def test_the_quota_drops_records_not_service_and_counts_what_it_dropped(self):
        self.sup.apply(self.profile(http_basic={"max_events_per_s": 2}))
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["state"] == "activo"))
        self.assertEqual(self.hit("http-basic", 10), [401] * 10, "la cuota nunca corta el servicio")
        self.assertTrue(wait(lambda: self.agent.state()["discarded"] >= 7))
        s = self.agent.state()
        self.assertLessEqual(len(self.kinds()), 3)
        self.assertEqual(s["produced"], s["queued"] + s["discarded"], "lo descartado por política se cuenta")

    def test_the_applied_profile_decides_what_runs_and_is_named_in_provenance(self):
        self.sup.apply(self.profile())
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["state"] == "activo"))
        doc = self.profile(http_basic={"enabled": False}) | {"revision": 2}
        self.sup.apply(doc)
        self.assertEqual(self.sup.status()["http-basic"]["state"], "desactivado")
        with self.assertRaises(OSError):
            self.hit("http-basic")
        self.assertTrue(wait(lambda: self.sup.status()["http-basic-tls"]["state"] == "activo"))
        self.assertEqual(self.hit("http-basic-tls"), [401])
        self.assertTrue(wait(lambda: any(i["kind"] == "protocol.request" for i in self.agent.batch())))
        req = [i for i in self.agent.batch() if i["kind"] == "protocol.request"][-1]
        self.assertTrue(req["provenance"]["config_ref"].startswith("profile-r2-"))

    def test_a_compromised_plugin_can_only_send_interaction_records(self):
        """Un plugin comprometido escribe lo que quiera por su salida: ni latidos ni acciones de gestión
        falsas, y una línea sin fin no agota la memoria del supervisor: se reinicia."""
        script = (
            "import json,sys,time\n"
            "w=lambda m: (sys.stdout.write(json.dumps(m)+'\\n'), sys.stdout.flush())\n"
            "w({'tick':1})\n"
            "for k in ('sensor.heartbeat','admin.action','config.change','collector.receipt'):\n"
            "    w({'kind':k,'data':{},'session':None})\n"
            "w({'kind':'protocol.request','data':{},'session':'s1','ref':'r1'})\n"
            "w({'kind':'auth.result','data':{},'session':'s1','parent':'r1'})\n"
            "w({'kind':'auth.result','data':{},'session':'s1','parent':'r1'})\n"
            "sys.stdout.write('x'*(4<<20)); sys.stdout.flush(); time.sleep(30)\n")
        real = sensor.Plugin.command
        sensor.Plugin.command = lambda p: [sys.executable, "-c", script] if p.name == "http-basic" else real(p)
        self.addCleanup(setattr, sensor.Plugin, "command", real)
        self.sup.apply(self.profile(http_basic_tls={"enabled": False}))
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["restarts"] >= 1, timeout=15),
                        "la línea sin fin reinicia el plugin")
        kinds = self.kinds()
        self.assertTrue(set(kinds) <= {"protocol.request", "auth.result"}, kinds)
        self.assertEqual(kinds[:3], ["protocol.request", "auth.result", "auth.result"],
                         "dos hijos del mismo padre entran los dos")
        self.assertGreaterEqual(self.agent.state()["discarded"], 4)

    def test_the_heartbeat_carries_plugin_health(self):
        self.sup.apply(self.profile(http_basic_tls={"enabled": False}))
        self.assertTrue(wait(lambda: self.sup.status()["http-basic"]["state"] == "activo"))
        self.agent.heartbeat()
        beat = [i for i in self.agent.batch() if i["kind"] == "sensor.heartbeat"][-1]
        raw = __import__("json").loads(base64.b64decode(beat["raw"]))
        self.assertEqual({k: v["state"] for k, v in raw["plugins"].items()},
                         {"http-basic": "activo", "http-basic-tls": "desactivado"})


def _kill(pid, sig):
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass


if __name__ == "__main__":
    unittest.main()
