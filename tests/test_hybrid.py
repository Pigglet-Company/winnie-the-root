"""H07-G: evaluación de la modalidad híbrida (on-prem con un contrato de salida medido). Gestionado no se
evalúa aquí y queda deshabilitado; el on-prem dedicado sigue siendo la modalidad por defecto."""
import copy
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "modalities"))
import hybrid  # noqa: E402

TODAY = "2027-01-15"
CONTRACT = {
    "version": 3, "tenant_id": "t1", "purpose": "soporte del sensor y salud de la flota",
    "expires": "2027-12-31", "revoked": False,
    "flows": {
        "salud": {"fields": ["sensor_id", "state", "restarts"], "destinations": ["soporte.proveedor.example:443"]},
        "features": {"fields": ["kind_counts"], "destinations": ["soporte.proveedor.example:443"]},
    },
}
RECORD = {
    "modality": "hibrido",
    "need": {"validated_by": "Dirección de seguridad del cliente", "at": "2027-01-10",
             "statement": "soporte remoto sin acceso entrante"},
    "scope": "salud y conteos de la flota de t1",
    "owner": {"name": "Responsable de seguridad", "role": "CISO"},
    "contract": CONTRACT,
    "residency": "UE (Fráncfort)", "support": "laborables 9-18 CET", "incidents": "aviso en 24 h, informe en 72 h",
    "export": "JSONL firmado bajo demanda", "deletion": "a los 30 días o al retirar el contrato",
    "egress_monitor": "contador de conexiones y captura en el cortafuegos de salida del cliente",
    "agreements": ["DPA §4", "anexo de campos v3"],
    "independent_review": {"by": "auditor externo", "at": "2027-01-12", "contract_version": 3,
                           "result": "sin hallazgos bloqueantes"},
    "decision": {"by": "Dirección de seguridad del cliente", "at": "2027-01-14", "contract_version": 3,
                 "channel": "acta"},
}


class EnablementTest(unittest.TestCase):
    def test_by_default_the_hybrid_modality_is_disabled_and_the_dedicated_on_prem_stays(self):
        self.assertEqual(hybrid.active({}, TODAY), "on-prem-dedicado")
        missing = hybrid.enablement({"modality": "hibrido"}, TODAY)
        self.assertEqual(missing, ["need", "scope", "owner", "contract", "residency", "support", "incidents",
                                   "export", "deletion", "egress_monitor", "agreements", "independent_review",
                                   "decision"])

    def test_a_complete_record_enables_the_hybrid_modality(self):
        self.assertEqual(hybrid.enablement(RECORD, TODAY), [])
        self.assertEqual(hybrid.active(RECORD, TODAY), "hibrido")

    def test_managed_is_not_evaluated_here_and_stays_disabled(self):
        r = dict(RECORD, modality="gestionado")
        self.assertEqual(hybrid.enablement(r, TODAY), ["modality:managed_not_evaluated"])
        self.assertEqual(hybrid.active(r, TODAY), "on-prem-dedicado")

    def test_a_contract_without_fields_destinations_or_purpose_or_already_expired_is_named(self):
        bad = copy.deepcopy(RECORD)
        bad["contract"].update(purpose="", expires="2027-01-01")
        bad["contract"]["flows"]["salud"]["destinations"] = []
        bad["contract"]["flows"]["features"]["fields"] = ["*"]
        self.assertEqual(hybrid.enablement(bad, TODAY),
                         ["contract.purpose", "contract.expires", "contract.flows.features.fields",
                          "contract.flows.salud.destinations"])

    def test_a_review_or_decision_dated_before_the_contract_need_is_not_valid(self):
        r = copy.deepcopy(RECORD)
        r["decision"]["at"] = "2027-01-09"
        self.assertEqual(hybrid.enablement(r, TODAY), ["decision:before_need"])

    def test_a_review_and_decision_of_another_contract_version_do_not_enable_the_new_one(self):
        r = copy.deepcopy(RECORD)
        r["contract"]["version"] = 4
        self.assertEqual(hybrid.enablement(r, TODAY), ["independent_review:contract_version",
                                                       "decision:contract_version"])

    def test_without_an_external_egress_measure_the_record_is_incomplete(self):
        self.assertEqual(hybrid.enablement(dict(RECORD, egress_monitor=" "), TODAY), ["egress_monitor"])


def records(t1_destinations=None, t2_destinations=("otro.proveedor.example:443",)):
    """Expedientes de modalidad completos de t1 y t2, cada uno con su contrato de salida."""
    out = {}
    for tenant, version, dests in (("t1", 3, t1_destinations), ("t2", 1, t2_destinations)):
        r = copy.deepcopy(RECORD)
        r["contract"].update(tenant_id=tenant, version=version)
        r["independent_review"]["contract_version"] = r["decision"]["contract_version"] = version
        if dests:
            r["contract"]["flows"]["salud"]["destinations"] = list(dests)
        out[tenant] = r
    return out


def outbox(rs):
    return hybrid.Outbox(rs.get, today=lambda: date.fromisoformat(TODAY))


class Wire:
    """Lo que sale por la red, visto por quien envía (los tests de monitor lo miran desde fuera)."""

    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    def __call__(self, destination, payload):
        if self.fail:
            raise OSError("conexión rechazada al enviar sensor_id=s1 src_ip=203.0.113.9")
        self.sent.append((destination, json.loads(payload)))


HEALTH = {"sensor_id": "s1", "state": "activo", "restarts": 0, "src_ip": "203.0.113.9", "notes": "x"}


class OutboxTest(unittest.TestCase):
    def setUp(self):
        self.rs = records()
        self.ob = outbox(self.rs)

    def test_only_the_contract_fields_leave_and_only_to_its_destinations(self):
        wire = Wire()
        self.ob.deliver(self.ob.enqueue("t1", "salud", HEALTH), "t1", wire)
        self.assertEqual(wire.sent, [("soporte.proveedor.example:443",
                                      {"tenant_id": "t1", "flow": "salud", "contract_version": 3,
                                       "data": {"sensor_id": "s1", "state": "activo", "restarts": 0}})])

    def test_interleaved_tenants_with_equal_ids_each_leave_under_their_own_contract(self):
        wire = Wire()
        jobs = [self.ob.enqueue(t, "salud", dict(HEALTH, state=t)) for t in ("t1", "t2", "t1", "t2")]
        for job, t in zip(jobs, ("t1", "t2", "t1", "t2")):
            self.ob.deliver(job, t, wire)
        self.assertEqual([(d, p["tenant_id"], p["data"]["state"]) for d, p in wire.sent],
                         [("soporte.proveedor.example:443", "t1", "t1"), ("otro.proveedor.example:443", "t2", "t2"),
                          ("soporte.proveedor.example:443", "t1", "t1"), ("otro.proveedor.example:443", "t2", "t2")])

    def test_a_job_run_under_another_tenant_context_sends_nothing(self):
        wire = Wire()
        job = self.ob.enqueue("t1", "salud", HEALTH)
        with self.assertRaisesRegex(hybrid.HybridError, "^tenant_context$"):
            self.ob.deliver(job, "t2", wire)
        self.assertEqual(wire.sent, [])

    def test_revoking_or_changing_the_contract_before_delivery_sends_nothing(self):
        for change, reason in (({"revoked": True}, "contract_invalid"), ({"version": 4}, "contract_changed"),
                               ({"expires": "2020-01-01"}, "contract_invalid")):
            wire = Wire()
            job = self.ob.enqueue("t1", "salud", HEALTH)
            self.rs["t1"]["contract"].update(change)
            with self.assertRaisesRegex(hybrid.HybridError, f"^{reason}$"):
                self.ob.deliver(job, "t1", wire)
            self.assertEqual(wire.sent, [])
            self.rs.update(t1=records()["t1"])

    def test_without_a_complete_record_nothing_is_queued_or_sent_even_with_a_valid_contract(self):
        rs = {"t1": {"modality": "hibrido", "contract": copy.deepcopy(CONTRACT)}}
        with self.assertRaisesRegex(hybrid.HybridError, "^modality_disabled$"):
            outbox(rs).enqueue("t1", "salud", HEALTH)
        wire = Wire()
        job = self.ob.enqueue("t1", "salud", HEALTH)
        del self.rs["t1"]["decision"]
        with self.assertRaisesRegex(hybrid.HybridError, "^modality_disabled$"):
            self.ob.deliver(job, "t1", wire)
        self.assertEqual(wire.sent, [])

    def test_a_flow_or_tenant_outside_the_contract_is_refused_at_enqueue(self):
        for tenant, flow, reason in (("t1", "eventos", "flow_not_allowed:eventos"), ("t9", "salud", "no_contract"),
                                     ("t1", "salud", "bad_record")):
            with self.assertRaisesRegex(hybrid.HybridError, f"^{reason}$"):
                self.ob.enqueue(tenant, flow, HEALTH if reason != "bad_record" else ["s1"])

    def test_a_send_error_keeps_the_job_and_its_reason_carries_no_data(self):
        job = self.ob.enqueue("t1", "salud", HEALTH)
        with self.assertRaises(hybrid.HybridError) as e:
            self.ob.deliver(job, "t1", Wire(fail=True))
        self.assertEqual(str(e.exception), "send_failed")
        self.assertIsNone(e.exception.__cause__)
        self.assertEqual(self.ob.pending("t1"), [job["job_id"]])
        self.assertEqual(self.ob.pending("t2"), [])

    def test_a_retry_after_a_partial_failure_only_goes_to_the_destinations_still_missing(self):
        ob = outbox(records(t1_destinations=("a.example:443", "b.example:443")))
        job = ob.enqueue("t1", "salud", HEALTH)
        sent, down = [], ["b.example:443"]

        def flaky(destination, payload):
            if destination in down:
                down.remove(destination)
                raise OSError("caída")
            sent.append(destination)

        with self.assertRaisesRegex(hybrid.HybridError, "^send_failed$"):
            ob.deliver(job, "t1", flaky)
        ob.deliver(job, "t1", flaky)
        self.assertEqual(sent, ["a.example:443", "b.example:443"])
        self.assertEqual(ob.pending("t1"), [])


class Receiver:
    """Monitor externo: un receptor TCP aparte que anota cada conexión tal como llega."""

    def __init__(self):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.destination = "127.0.0.1:%d" % self.sock.getsockname()[1]
        self.sock.settimeout(0.05)
        self.seen, self.stop = [], threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            conn.settimeout(2)
            with conn:
                data = b"".join(iter(lambda: conn.recv(65536), b""))
            self.seen.append({"destination": self.destination, "payload": data.decode("utf-8", "replace")})

    def close(self):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()


def dead_destination():
    s = socket.create_server(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"127.0.0.1:{port}"


class MonitorTest(unittest.TestCase):
    def test_external_receivers_see_only_authorized_fields_and_destinations_even_on_errors(self):
        allowed, other = Receiver(), Receiver()   # el de t1 y el destino del contrato de salida de t2
        self.addCleanup(allowed.close)
        self.addCleanup(other.close)
        dead = dead_destination()
        rs = records(t1_destinations=(allowed.destination, dead), t2_destinations=(other.destination,))
        ob = outbox(rs)
        failed = ob.enqueue("t1", "salud", HEALTH)   # llega al primero y falla en el segundo destino
        with self.assertRaisesRegex(hybrid.HybridError, "^send_failed$"):
            ob.deliver(failed, "t1", hybrid.tcp_send)
        with self.assertRaisesRegex(hybrid.HybridError, "^tenant_context$"):
            ob.deliver(ob.enqueue("t1", "salud", HEALTH), "t2", hybrid.tcp_send)
        revoked = ob.enqueue("t1", "salud", HEALTH)
        rs["t1"]["contract"]["revoked"] = True
        with self.assertRaisesRegex(hybrid.HybridError, "^contract_invalid$"):
            ob.deliver(revoked, "t1", hybrid.tcp_send)
        for _ in range(200):
            if allowed.seen:
                break
            threading.Event().wait(0.01)
        threading.Event().wait(0.1)
        self.assertEqual(len(allowed.seen), 1)
        self.assertEqual(other.seen, [], "nada sale hacia el destino de otro tenant")
        c = records(t1_destinations=(allowed.destination, dead))["t1"]["contract"]
        self.assertEqual(hybrid.monitor(c, allowed.seen + other.seen), [])

    def test_the_monitor_names_unauthorized_destinations_fields_flows_and_tenants(self):
        ok = {"tenant_id": "t1", "flow": "salud", "contract_version": 3, "data": {"sensor_id": "s1"}}
        observed = [
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(ok)},
            {"destination": "analytics.example:443", "payload": json.dumps(ok)},
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(dict(ok, data={"src_ip": "x"}))},
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(dict(ok, flow="eventos"))},
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(dict(ok, tenant_id="t2"))},
            {"destination": "soporte.proveedor.example:443", "payload": "traza: sensor_id=s1"},
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(dict(ok, secret="x"))},
            {"destination": "soporte.proveedor.example:443", "payload": json.dumps(dict(ok, contract_version=99))},
            {"destination": "soporte.proveedor.example:443",
             "payload": json.dumps(dict(ok, data={"state": {"src_ip": "203.0.113.9"}}))},
        ]
        self.assertEqual(hybrid.monitor(CONTRACT, observed),
                         ["1: destination analytics.example:443", "2: field src_ip", "3: flow eventos",
                          "4: tenant t2", "5: not_json", "6: envelope secret", "7: contract_version 99",
                          "8: nested state"])


@unittest.skipIf(hybrid.AESGCM is None, "sin cryptography")
class VaultTest(unittest.TestCase):
    def setUp(self):
        self.v = hybrid.Vault()
        self.keys = {t: self.v.open_tenant(t) for t in ("t1", "t2")}
        for t in ("t1", "t2", "t1"):
            self.v.put(t, {"sensor_id": "s1", "state": t})

    def test_tenants_with_equal_ids_only_read_their_own_data(self):
        self.assertEqual(self.v.read("t1"), [{"sensor_id": "s1", "state": "t1"}] * 2)
        self.assertEqual(self.v.read("t2"), [{"sensor_id": "s1", "state": "t2"}])
        with self.assertRaisesRegex(hybrid.HybridError, "^tenant_exists$"):
            self.v.open_tenant("t1")

    def test_a_backup_restores_only_with_its_tenants_key_and_into_its_tenant(self):
        blob = self.v.backup("t1")
        self.assertNotIn(b"sensor_id", blob)
        with self.assertRaisesRegex(hybrid.HybridError, "^bad_key$"):
            hybrid.Vault().restore("t1", blob, self.keys["t2"])
        with self.assertRaisesRegex(hybrid.HybridError, "^bad_key$"):
            hybrid.Vault().restore("t2", blob, self.keys["t2"])
        fresh = hybrid.Vault()
        fresh.restore("t1", blob, self.keys["t1"])
        self.assertEqual(fresh.read("t1"), self.v.read("t1"))
        self.assertEqual(fresh.read("t2"), [])

    def test_withdrawing_a_client_removes_its_data_and_key_and_leaves_the_others(self):
        blob = self.v.backup("t1")
        self.v.withdraw("t1")
        self.assertEqual(self.v.read("t1"), [])
        self.assertEqual(len(self.v.read("t2")), 1)
        restarted = hybrid.Vault(withdrawn=self.v.withdrawn)   # otra instancia del proveedor, mismo registro
        for call in (lambda: self.v.put("t1", {"a": 1}), lambda: self.v.restore("t1", blob, self.keys["t1"]),
                     lambda: restarted.restore("t1", blob, self.keys["t1"])):
            with self.assertRaisesRegex(hybrid.HybridError, "^withdrawn$"):
                call()


class CommandLineTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(REPO / "modalities" / "hybrid.py"), *args], capture_output=True, text=True)

    def test_enablement_and_monitor_from_files(self):
        d = Path(tempfile.mkdtemp())
        (d / "rec.json").write_text(json.dumps({"modality": "hibrido", "scope": "x"}))
        r = self.run_cli("enablement", str(d / "rec.json"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("deshabilitada: sigue el on-prem dedicado", r.stdout)
        self.assertIn("- need", r.stdout)
        (d / "c.json").write_text(json.dumps(CONTRACT))
        (d / "obs.jsonl").write_text(json.dumps({"destination": "analytics.example:443", "payload": "{}"}) + "\n")
        m = self.run_cli("monitor", str(d / "c.json"), str(d / "obs.jsonl"))
        self.assertEqual((m.returncode, m.stdout.strip()), (1, "0: not_json"))
        (d / "obs.jsonl").write_text("")
        self.assertEqual(self.run_cli("monitor", str(d / "c.json"), str(d / "obs.jsonl")).returncode, 0)
        (d / "bad.json").write_text("{")
        bad = self.run_cli("monitor", str(d / "bad.json"), str(d / "obs.jsonl"))
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stderr.strip(), "rechazado: bad_input")
