"""Caducidad, registro de borrados, copias bajo control y restauración (H03d; diseño §10 «Custodia y
privacidad», tabla de conservación y «Un job aplica expiración…»).
"""
import contextlib
import io
import json
import tempfile
import unittest
import unittest.mock
from datetime import timedelta
from pathlib import Path

from it_support import fresh_db
from test_it_case import CUT, demo1
from test_it_view import ID, T0, Clock

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import case
    import evidence
    import retention
    import store
    import verify
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

DAY = timedelta(days=1)
# Los originales de DEMO-1 se reciben hasta T0+61 s y el backup se toma a T0+92 s: en este instante ya
# caducaron los originales, pero el backup sigue vigente y restaurable.
AFTER_ORIGINALS = T0 + 7 * DAY + timedelta(seconds=75)


@unittest.skipIf(store is None, "requiere cryptography y psycopg")
class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.cc.t = CUT + timedelta(seconds=30)
        case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "analista@T1")
        self.custodian = store.new_signing_key()
        self.client = X25519PrivateKey.generate()
        self.dir = Path(tempfile.mkdtemp())

    def export(self, case_id="DEMO-1"):
        return evidence.export(self.st, "T1", case_id, self.custodian, self.st.public_key(), "custodio@T1",
                               "custodian", "entrega al CERT", "cert@cliente.example", self.cc.t + timedelta(hours=12))

    def originals(self, st=None):
        with (st or self.st).connect() as c:
            return {r[0] for r in c.execute("SELECT event_id FROM originals WHERE tenant_id='T1'")}

    # -- inventario -------------------------------------------------------------------------------
    def test_every_table_has_a_class_owner_and_term_in_the_inventory(self):
        with self.st.connect() as c:
            tables = {r[0] for r in c.execute("""SELECT table_name FROM information_schema.tables
                                                  WHERE table_schema = current_schema()""")}
        classified = {k.table for k in retention.INVENTORY if k.table}
        self.assertEqual(tables - classified, set(), "toda tabla nueva necesita clase, responsable y plazo")
        for k in retention.INVENTORY:
            self.assertTrue(k.owner and k.term, k)
        terms = {k.name: k.ttl for k in retention.INVENTORY}
        self.assertEqual((terms["original"], terms["paquete"], terms["backup"]), (7 * DAY, timedelta(0), 7 * DAY))

    # -- expiración -------------------------------------------------------------------------------
    def test_nothing_expires_before_its_term(self):
        self.cc.t = T0 + 6 * DAY
        self.assertEqual(retention.expire(self.st)["original"], 0)
        self.assertEqual(len(self.originals()), 7)

    def test_expired_originals_leave_a_minimal_lapida_and_the_case_keeps_the_reference(self):
        self.cc.t = T0 + 7 * DAY + timedelta(minutes=2)
        self.assertEqual(retention.expire(self.st)["original"], 7)
        self.assertEqual(self.originals(), set())
        v = case.reconstruct(self.st, "T1", "DEMO-1")
        self.assertEqual(v["events"], [])
        self.assertEqual({x["event_id"] for x in v["expired"]}, set(self.E.values()))
        e2 = next(x for x in v["expired"] if x["event_id"] == self.E["E2"])
        self.assertEqual(set(e2), {"event_id", "received_at", "raw_sha256", "receipt_id", "reason"})
        with self.assertRaises(evidence.EvidenceError) as ctx:
            evidence.read_original(self.st, "T1", "DEMO-1", self.E["E2"], "custodio@T1", "custodian", "revisión")
        self.assertEqual(str(ctx.exception), "expired")
        self.assertEqual(retention.expire(self.st)["original"], 0, "idempotente")

    def test_the_registro_de_borrados_is_chained_and_signed_and_tampering_is_detected(self):
        self.cc.t = T0 + 7 * DAY + timedelta(minutes=2)
        retention.expire(self.st)
        entries = retention.journal(self.st, "T1")
        self.assertEqual(len([e for e in entries if e["class"] == "original"]), 7)
        keys = [self.st.public_key()]
        retention.check_journal(entries, keys)
        forged = [dict(e) for e in entries]
        forged[0]["object"] = "originals/otro"
        with self.assertRaises(retention.RetentionError):
            retention.check_journal(forged, keys)
        with self.assertRaises(retention.RetentionError):
            retention.check_journal(entries[1:], keys)   # falta el comienzo de la cadena

    def test_an_export_after_expiry_is_partial_and_verifies_with_caveats(self):
        self.cc.t = self.sc.t = T0 + 6 * DAY
        self.b2.emit("sensor.lifecycle", {"event": "stop"}, None)
        self.b2.settle(self.st.ingest(ID, self.b2.batch()))
        self.cc.t = T0 + 7 * DAY + timedelta(minutes=2)
        case.open_case(self.st, "T1", "DEMO-7", "S1", self.cc.t, "analista@T1")
        retention.expire(self.st)
        out = self.export("DEMO-7")
        self.assertEqual(out["mode"], "partial")
        m = json.loads(verify.read_members(out["archive"])["manifest.json"])
        self.assertEqual({x["event_id"] for x in m["missing"]}, set(self.E.values()))
        self.assertEqual({x["reason"] for x in m["missing"]}, {"caducado (original, TTL 7 d)"})
        r = verify.verify(out["archive"], self.custodian.public_key(), self.st.public_key())
        self.assertEqual((r["exit"], r["originals"]), (2, 1), r["findings"])

    def test_the_download_copy_of_a_package_is_wiped_after_its_availability(self):
        out = self.export()
        self.cc.t += timedelta(hours=12, seconds=1)
        self.assertEqual(retention.expire(self.st)["paquete"], 1)
        with self.st.connect() as c:
            self.assertEqual(bytes(c.execute("SELECT archive FROM exports WHERE export_id=%s",
                                             (out["export_id"],)).fetchone()[0]), b"")

    # -- copias bajo control ----------------------------------------------------------------------
    def test_expiry_is_confirmed_on_each_copy_under_control_and_delivered_copies_name_recipient_duties(self):
        out = self.export()
        evidence.deliver(self.st, "T1", out["export_id"], "custodio@T1", "custodian", "entrega al CERT")
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        self.cc.t = T0 + 8 * DAY
        before = {c["copy"]: c["state"] for c in retention.copies(self.st, "T1")}
        self.assertEqual(before["almacén"], "pendiente de caducar")
        self.assertEqual(before[f"backup {b['backup_id']}"], "pendiente de caducar")
        retention.expire(self.st)
        after = retention.copies(self.st, "T1")
        states = {c["copy"]: c["state"] for c in after}
        self.assertEqual(states["almacén"], "al día")
        self.assertEqual(states[f"backup {b['backup_id']}"], "borrada")
        self.assertFalse(Path(b["path"]).exists())
        self.assertEqual(states[f"paquete {out['export_id']} (descarga)"], "borrada")
        handed = next(c for c in after if c["copy"] == f"paquete {out['export_id']} entregado a cert@cliente.example")
        self.assertEqual(handed["state"], "fuera del control del proveedor")
        self.assertEqual(handed["obligations"], evidence.RECIPIENT_OBLIGATIONS)
        m = json.loads(verify.read_members(out["archive"])["manifest.json"])
        self.assertEqual(m["recipient_obligations"], evidence.RECIPIENT_OBLIGATIONS)

    # -- restauración -----------------------------------------------------------------------------
    def restored(self):
        st2 = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        st2.migrate()
        return st2

    def test_a_restore_with_the_client_key_reapplies_deletions_and_revocations_before_serving(self):
        self.st.record_cert("serial-1", "T1", "S1", T0 + 30 * DAY)
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        self.cc.t = AFTER_ORIGINALS
        retention.expire(self.st)
        self.st.revoke("T1", "S1")
        st2 = self.restored()
        report = retention.restore(st2, "T1", Path(b["path"]).read_bytes(), self.client,
                                   retention.journal(self.st, "T1"), [self.st.public_key()])
        self.assertEqual(self.originals(st2), set(), "los borrados posteriores al backup se reaplican")
        self.assertFalse(st2.cert_active("serial-1", "T1", "S1"), "la revocación posterior se reaplica")
        self.assertEqual(report["reapplied"]["original"], 7)
        self.assertEqual({x["event_id"] for x in case.reconstruct(st2, "T1", "DEMO-1")["expired"]},
                         set(self.E.values()))

    def test_a_backup_is_only_restored_into_a_console_that_reads_its_schema(self):
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        blob = Path(b["path"]).read_bytes()
        st2 = self.restored()
        newer = store.CONSOLE_READS[1] + 1
        with unittest.mock.patch.object(store, "CONSOLE_READS", (newer, newer)), \
                self.assertRaises(retention.RetentionError) as e:     # una versión que ya contrajo el esquema
            retention.restore(st2, "T1", blob, self.client, retention.journal(self.st, "T1"), [self.st.public_key()])
        self.assertEqual(str(e.exception), f"schema_incompatible:{store.CONSOLE_SCHEMA}")
        self.assertEqual(self.originals(st2), set(), "nada restaurado")
        retention.restore(st2, "T1", blob, self.client, retention.journal(self.st, "T1"), [self.st.public_key()])
        self.assertEqual(self.originals(st2), self.originals(), "la misma versión sí la restaura")

    def test_the_restore_drill_runs_from_the_command_line_and_leaves_a_record(self):
        def pem(key, private):
            if private:
                return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
            return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        files = {"client.pub": pem(self.client.public_key(), False), "client.pem": pem(self.client, True),
                 "collector.pub": self.st.public_key_pem(),
                 "other.pub": pem(store.new_signing_key().public_key(), False)}
        for name, data in files.items():
            (self.dir / name).write_bytes(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            retention.main(["backup", "--dsn", self.st.dsn, "--tenant", "T1", "--client-pub",
                            str(self.dir / "client.pub"), "--dir", str(self.dir)])
        b = json.loads(out.getvalue())
        retention.main(["journal", "--dsn", self.st.dsn, "--tenant", "T1", "--out", str(self.dir / "journal.json")])
        st2 = self.restored()
        def restore(dsn, key="collector.pub"):
            with contextlib.redirect_stdout(io.StringIO()):
                retention.main(["restore", "--dsn", dsn, "--tenant", "T1", "--backup", b["path"], "--client-key",
                                str(self.dir / "client.pem"), "--journal", str(self.dir / "journal.json"), "--key",
                                str(self.dir / key), "--operator", "operador-2", "--record",
                                str(self.dir / "acta.json")])
        restore(st2.dsn)
        record = json.loads((self.dir / "acta.json").read_text())
        self.assertEqual(self.originals(st2), self.originals())
        self.assertEqual((record["backup_id"], record["backup_sha256"], record["operator"]),
                         (b["backup_id"], b["sha256"], "operador-2"))
        self.assertEqual((record["receipts"]["verified"], record["receipts"]["unverified"]), (7, 0),
                         "cada original conserva un recibo que verifica con la clave pública del colector")
        self.assertEqual(record["console_schema"], {"backup": store.CONSOLE_SCHEMA, "console": store.CONSOLE_SCHEMA})
        self.assertEqual(record["pending"], list(retention.DRILL_PENDING), "lo que sólo puede confirmar una persona")
        restore(self.restored().dsn, "other.pub")       # una clave que no es la del colector
        record = json.loads((self.dir / "acta.json").read_text())
        self.assertEqual((record["receipts"]["verified"], record["receipts"]["unverified"]), (0, 7))

    def test_replaying_a_revocation_spares_the_certificate_of_a_later_reenrollment(self):
        self.st.record_cert("serial-1", "T1", "S1", T0 + 30 * DAY)
        self.st.revoke("T1", "S1")
        self.st.record_cert("serial-2", "T1", "S1", T0 + 30 * DAY)   # reingreso tras la revocación
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        st2 = self.restored()
        retention.restore(st2, "T1", Path(b["path"]).read_bytes(), self.client, retention.journal(self.st, "T1"),
                          [self.st.public_key()])
        self.assertFalse(st2.cert_active("serial-1", "T1", "S1"))
        self.assertTrue(st2.cert_active("serial-2", "T1", "S1"), "el reingreso posterior sigue vigente")

    def test_after_a_restore_new_records_never_reuse_an_identifier_in_the_registro_de_borrados(self):
        for _ in range(2):
            case.decide(self.st, "T1", "DEMO-1", "analista@T1", "investigar", "denegada en A", [self.E["E2"]])
        self.cc.t = self.sc.t = T0 + 6 * DAY
        newer = self.b2.emit("sensor.lifecycle", {"event": "stop"}, None)
        self.b2.settle(self.st.ingest(ID, self.b2.batch()))
        self.cc.t = T0 + 7 * DAY + timedelta(minutes=2)
        self.assertEqual(retention.expire(self.st)["anotación"], 2)
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        st2 = self.restored()
        retention.restore(st2, "T1", Path(b["path"]).read_bytes(), self.client, retention.journal(self.st, "T1"),
                          [self.st.public_key()])
        case.open_case(st2, "T1", "DEMO-7", "S1", self.cc.t, "analista@T1")
        case.decide(st2, "T1", "DEMO-7", "analista@T1", "investigar", "parada del sensor", [newer])
        b2 = retention.backup(st2, "T1", self.client.public_key(), self.dir)
        st3 = self.restored()
        retention.restore(st3, "T1", Path(b2["path"]).read_bytes(), self.client, retention.journal(st2, "T1"),
                          [self.st.public_key()])
        self.assertEqual(len(case.reconstruct(st3, "T1", "DEMO-7")["decisions"]), 1,
                         "la nota nueva no hereda el identificador de una ya borrada")

    def test_a_restore_without_the_client_key_or_with_a_broken_journal_leaves_nothing_served(self):
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        self.cc.t = AFTER_ORIGINALS
        retention.expire(self.st)
        blob, journal = Path(b["path"]).read_bytes(), retention.journal(self.st, "T1")
        st2 = self.restored()
        with self.assertRaises(retention.RetentionError):
            retention.restore(st2, "T1", blob, X25519PrivateKey.generate(), journal, [self.st.public_key()])
        with self.assertRaises(retention.RetentionError):
            retention.restore(st2, "T1", blob, self.client, journal[:-1] + [dict(journal[-1], reason="x")],
                              [self.st.public_key()])
        self.assertEqual(self.originals(st2), set())
        with st2.connect() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM cases").fetchone()[0], 0)

    def test_a_backup_is_encrypted_per_tenant(self):
        b = retention.backup(self.st, "T1", self.client.public_key(), self.dir)
        blob = Path(b["path"]).read_bytes()
        self.assertNotIn(b"auth.result", blob)
        self.assertNotIn(self.E["E2"].encode(), blob)
        self.assertEqual(b["expires_at"], store.rfc3339(self.cc.t + 7 * DAY))


if __name__ == "__main__":
    unittest.main()
