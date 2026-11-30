"""Contención exterior del sensor IT: matriz de conectividad, ACL nftables y sonda (H02; diseño §1 y §10,
«Control de flota»; V2 «Sensor comprometido sólo alcanza servicios aprobados»)."""
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from it_support import ROOT  # noqa: F401  (añade it/ al path)

import containment

MATRIX = {
    "tenant": "T1", "sensor": "S1", "vnic": "vnet7",
    "addresses": ["10.20.0.5", "fd20::5"],
    "decoy": [{"proto": "tcp", "port": 8443}],
    "decoy_sources": ["10.0.0.0/8", "fd00::/8"],
    "outbound": [{"name": "buzón", "address": "10.30.0.10", "proto": "tcp", "port": 9443},
                 {"name": "buzón", "address": "fd30::10", "proto": "tcp", "port": 9443}],
    "management": [{"address": "10.30.0.20", "proto": "tcp", "port": 22}],
    "peers": ["10.20.0.6"],
}


def nft_accepts(ruleset):
    """Comprueba la sintaxis con nft en un espacio de red propio; None si el sistema no lo permite."""
    if shutil.which("nft") is None or shutil.which("unshare") is None:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".nft") as f:
        f.write(ruleset)
        f.flush()
        probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True)
        if probe.returncode:
            return None
        r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", f.name], capture_output=True, text=True)
        return r.returncode == 0 or r.stderr


class RenderTest(unittest.TestCase):
    def test_the_acl_only_lets_the_sensor_reach_approved_destinations(self):
        rules = containment.render(MATRIX)
        self.assertIn('iifname "vnet7" counter jump from_sensor', rules)
        self.assertIn("ip daddr 10.30.0.10 tcp dport 9443 ct state new accept", rules)
        self.assertIn("ip6 daddr fd30::10 tcp dport 9443 ct state new accept", rules)
        self.assertIn('counter drop comment "salida no aprobada"', rules,
                      "pares, metadatos, gestión y terceros caen en el descarte final")
        self.assertNotIn("10.20.0.6", rules, "un par no tiene ninguna regla que lo admita")
        self.assertIn(nft_accepts(rules), (True, None))

    def test_a_spoofed_source_address_is_dropped_on_the_vnic(self):
        rules = containment.render(MATRIX)
        self.assertIn('ip saddr != 10.20.0.5 counter drop comment "suplantación"', rules)
        self.assertIn('ip6 saddr != fd20::5 counter drop comment "suplantación"', rules)

    def test_a_sensor_without_ipv6_gets_no_ipv6_at_all(self):
        rules = containment.render(MATRIX | {"addresses": ["10.20.0.5"], "outbound": MATRIX["outbound"][:1],
                                             "decoy_sources": ["10.0.0.0/8"]})
        self.assertIn('meta nfproto ipv6 counter drop comment "sin IPv6 aprobado"', rules)
        self.assertIn(nft_accepts(rules), (True, None))

    def test_only_listed_management_and_decoy_sources_reach_the_sensor(self):
        rules = containment.render(MATRIX)
        self.assertIn('oifname "vnet7" counter jump to_sensor', rules)
        self.assertIn("ip saddr 10.30.0.20 tcp dport 22 ct state new accept", rules)
        self.assertIn("ip saddr 10.0.0.0/8 tcp dport 8443 ct state new accept", rules)
        self.assertIn('counter drop comment "entrada no aprobada"', rules)

    def test_a_matrix_that_opens_more_than_exact_hosts_is_refused(self):
        bad = [
            {"outbound": [{"name": "todo", "address": "0.0.0.0/0", "proto": "tcp", "port": 443}]},
            {"outbound": [{"name": "meta", "address": "169.254.169.254", "proto": "tcp", "port": 80}]},
            {"management": [{"address": "10.30.0.0/24", "proto": "tcp", "port": 22}]},
            {"outbound": MATRIX["outbound"] + [{"name": "par", "address": "10.20.0.6", "proto": "tcp", "port": 9443}]},
            {"vnic": 'vnet7"; flush ruleset; "'},
            {"outbound": [{"name": "x", "address": "10.30.0.10", "proto": "tcp", "port": 70000}]},
        ]
        for change in bad:
            with self.subTest(change=change), self.assertRaises(ValueError):
                containment.render(MATRIX | change)

    def test_each_sensor_gets_its_own_table_whatever_its_identifiers(self):
        a = containment.render(MATRIX | {"tenant": "a_b", "sensor": "c"})
        b = containment.render(MATRIX | {"tenant": "a", "sensor": "b_c"})
        name = lambda rules: rules.split("table inet ", 1)[1].split()[0]   # noqa: E731
        self.assertNotEqual(name(a), name(b), "cargar una no puede borrar la tabla de la otra")
        rules = containment.render(MATRIX | {"tenant": "piloto-1", "sensor": "sensor-web.zona-norte-0042"})
        self.assertIn(nft_accepts(rules), (True, None))

    def test_the_cut_drops_everything_on_the_vnic_including_open_connections(self):
        rules = containment.render(MATRIX, cut=True)
        self.assertNotIn("accept", rules.split("chain from_sensor")[1])
        self.assertNotIn("established", rules)
        self.assertIn('counter drop comment "corte"', rules)
        self.assertIn(nft_accepts(rules), (True, None))


def bench(mode):
    """Pasarela, sensor y «mundo» en espacios de red sin privilegios (tests/it_netns.py)."""
    if nft_accepts("table inet t {}\n") is None or shutil.which("nsenter") is None:
        return None
    with tempfile.TemporaryDirectory() as d:
        m, r = Path(d) / "m.json", Path(d) / "r.json"
        m.write_text(json.dumps(MATRIX))
        run = subprocess.run(["unshare", "-rn", sys.executable, str(Path(__file__).with_name("it_netns.py")),
                              str(m), str(r), mode], capture_output=True, text=True, timeout=120)
        if run.returncode:
            raise AssertionError(run.stderr[-2000:])
        return json.loads(r.read_text())


class NetworkTest(unittest.TestCase):
    """La ACL aplicada en la pasarela frente a un sensor que intenta todo. Sin ACL, todo responde."""

    @classmethod
    def setUpClass(cls):
        cls.open = bench("sin_acl")
        if cls.open is None:
            raise unittest.SkipTest("sin unshare/nft/nsenter sin privilegios")
        cls.acl = bench("acl")

    def test_without_the_acl_everything_answers(self):
        self.assertEqual({e["got"] for e in self.open["egress"]}, {"open"})
        self.assertEqual({i["got"] for i in self.open["ingress"]}, {"open"})
        self.assertEqual(self.open["spoofed"], "open")

    def test_with_the_acl_the_sensor_only_reaches_the_mailbox_on_ipv4_and_ipv6(self):
        self.assertEqual([(e["why"], e["host"], e["got"]) for e in self.acl["egress"]],
                         [(e["why"], e["host"], e["expect"]) for e in self.acl["egress"]])
        self.assertEqual(self.acl["spoofed"], "blocked")

    def test_with_the_acl_only_management_and_decoy_sources_reach_the_sensor(self):
        self.assertEqual([(i["from"], i["port"], i["got"]) for i in self.acl["ingress"]],
                         [("10.30.0.20", 22, "open"), ("10.30.0.10", 22, "blocked"),
                          ("10.30.0.10", 8443, "open"), ("192.0.2.50", 8443, "blocked")])

    def test_the_gateway_counts_what_the_sensor_did_whatever_it_reports(self):
        seen = self.acl["observed"]
        self.assertGreater(seen["from_sensor"], 0, "el monitor ve tráfico del sensor")
        self.assertGreater(seen["to_sensor"], 0)
        self.assertGreater(seen["dropped"]["salida no aprobada"], 0, "pares, metadatos, gestión y terceros")
        self.assertGreater(seen["dropped"]["entrada no aprobada"], 0)
        self.assertGreater(seen["dropped"]["suplantación"], 0)

    def test_the_cut_stops_an_open_connection_and_new_ones(self):
        self.assertEqual(self.acl["cut"], {"before": "open", "delivered_before": True,
                                           "delivered_after": False, "new_after": "blocked"})


class ProbeTest(unittest.TestCase):
    def test_the_probe_tells_reachable_closed_and_blocked_apart(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        open_port = srv.getsockname()[1]
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        try:
            got = containment.probe([
                {"host": "127.0.0.1", "port": open_port, "expect": "open"},
                {"host": "127.0.0.1", "port": closed_port, "expect": "blocked"},
                {"host": "192.0.2.1", "port": 9, "expect": "blocked"},   # TEST-NET-1: nadie responde
            ], timeout=0.5)
        finally:
            srv.close()
        self.assertEqual([r["got"] for r in got], ["open", "closed", "blocked"])
        self.assertEqual([r["ok"] for r in got], [True, False, True],
                         "un puerto cerrado responde: la ACL dejó pasar el paquete y eso no es un bloqueo")

    def test_the_expected_checks_come_from_the_matrix(self):
        checks = containment.checks(MATRIX)
        self.assertIn({"host": "10.30.0.10", "port": 9443, "expect": "open", "why": "buzón"}, checks)
        blocked = {(c["host"], c["why"]) for c in checks if c["expect"] == "blocked"}
        for host, why in [("10.20.0.6", "par"), ("169.254.169.254", "metadatos"), ("fd00:ec2::254", "metadatos"),
                          ("10.30.0.20", "gestión"), ("1.1.1.1", "tercero"), ("2606:4700:4700::1111", "tercero")]:
            self.assertIn((host, why), blocked)


if __name__ == "__main__":
    unittest.main()
