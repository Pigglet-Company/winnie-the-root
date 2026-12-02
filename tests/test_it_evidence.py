"""Original autorizado y exportación evidence/1 del caso DEMO-1 (H03b; diseño §10 «Privacidad, custodia
y aceptación independiente», «Formato evidence/1»)."""
import base64
import hashlib
import io
import json
import threading
import time
import unittest
import zipfile
from datetime import timedelta

from it_support import fresh_db
from test_it_case import CUT, demo1
from test_it_view import T0, Clock

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import admin
    import case
    import evidence
    import oidc
    import store
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from test_it_admin import AUD, ISS, Idp

MEMBERS = {"manifest.json", "manifest.sig", "keys/export.pub", "keys/receipt.pub", "trust.json",
           "acquisition.ndjson", "receipts.ndjson", "receipts.sig", "events.ndjson", "edges.ndjson",
           "clocks.ndjson", "gaps.ndjson", "profiles.json", "rules.json", "schemas.json", "audit.ndjson",
           "custody.ndjson", "report.md", "README.txt"}


def ndjson(z, name):
    return [json.loads(line) for line in z.read(name).decode().splitlines()]


@unittest.skipIf(store is None, "requiere cryptography y psycopg")
class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.cc.t = CUT + timedelta(seconds=30)
        case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "analista@T1")
        case.decide(self.st, "T1", "DEMO-1", "analista@T1", "investigar", "401 en A; B sin continuación",
                    [self.E[k] for k in ("E1", "E2", "E5", "E7")])
        self.custodian = store.new_signing_key()

    def export(self, **kw):
        args = {"actor": "custodio@T1", "role": "custodian", "purpose": "entrega al CERT",
                "recipient": "cert@cliente.example", "expires_at": CUT + timedelta(hours=12)} | kw
        return evidence.export(self.st, "T1", "DEMO-1", self.custodian, self.st.public_key(), **args)

    # -- original autorizado ------------------------------------------------------------------
    def test_the_original_is_read_with_its_receipt_and_the_read_is_audited(self):
        got = evidence.read_original(self.st, "T1", "DEMO-1", self.E["E2"], "analista@T1", "analyst",
                                     "comprobar la credencial presentada")
        raw = base64.b64decode(got["original_b64"])
        self.assertEqual(json.loads(raw), {"kind": "auth.result", "method": "basic", "outcome": "failed",
                                           "status": 401})
        self.assertEqual(hashlib.sha256(raw).hexdigest(), json.loads(got["receipt"]["body"])["raw_sha256"])
        (row,) = evidence.custody(self.st, "T1", "DEMO-1")
        self.assertEqual((row["operation"], row["object"], row["actor"], row["role"], row["purpose"],
                          row["decision"]),
                         ("raw.read", self.E["E2"], "analista@T1", "analyst", "comprobar la credencial presentada",
                          "allowed"))

    def test_a_read_needs_a_purpose_and_an_id_of_the_case(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.read_original(self.st, "T1", "DEMO-1", self.E["E2"], "analista@T1", "analyst", " ")
        with self.assertRaises(case.CaseError):
            evidence.read_original(self.st, "T2", "DEMO-1", self.E["E2"], "analista@T2", "analyst", "x")
        self.assertEqual(evidence.custody(self.st, "T1", "DEMO-1"), [])

    def test_a_read_that_cannot_be_audited_is_blocked(self):
        with self.st.connect() as c:
            c.execute("ALTER TABLE custody_log ADD CONSTRAINT no_space CHECK (false)")
        with self.assertRaises(evidence.EvidenceError) as e:
            evidence.read_original(self.st, "T1", "DEMO-1", self.E["E2"], "analista@T1", "analyst", "x")
        self.assertEqual(str(e.exception), "audit_unavailable")

    # -- evidence/1 --------------------------------------------------------------------------
    def test_the_package_lists_exactly_its_members_and_signs_the_manifest(self):
        out = self.export()
        z = zipfile.ZipFile(io.BytesIO(out["archive"]))
        names = z.namelist()
        raws = {f"raw/{self.E[k]}.json" for k in ("E1", "E2", "E3", "E4", "E5", "E6", "E7")}
        self.assertEqual(len(names), len(set(names)), "una entrada por nombre")
        self.assertEqual(set(names), MEMBERS | raws)
        manifest_bytes = z.read("manifest.json")
        self.custodian.public_key().verify(base64.b64decode(z.read("manifest.sig")), manifest_bytes)
        self.assertEqual(hashlib.sha256(manifest_bytes).hexdigest(), out["manifest_sha256"])
        m = json.loads(manifest_bytes)
        self.assertEqual([x["path"] for x in m["members"]], sorted(set(names) - {"manifest.json", "manifest.sig"}))
        for x in m["members"]:
            data = z.read(x["path"])
            self.assertEqual((x["bytes"], x["sha256"]), (len(data), hashlib.sha256(data).hexdigest()), x["path"])
        self.assertEqual((m["format"], m["tenant_id"], m["case_id"], m["mode"], m["purpose"], m["recipient"]),
                         ("evidence/1", "T1", "DEMO-1", "complete", "entrega al CERT", "cert@cliente.example"))
        self.assertIsInstance(m["watermark"].pop("commit_xmin"), str, "corte por watermark de commit")
        self.assertEqual(m["watermark"], {"cut": "2026-11-25T10:01:02Z", "last_received_at": "2026-11-25T10:01:01Z",
                                          "originals": 7})
        self.assertEqual(m["key_id"], evidence.key_id(self.custodian.public_key()))
        self.assertEqual(m["rules_revision"], case.RULES_REVISION)
        self.assertEqual(m["omitted"], [{"class": "artifacts", "reason": "ningún artefacto recogido"}])

    def test_raw_acquisition_and_receipts_chain_to_each_other(self):
        z = zipfile.ZipFile(io.BytesIO(self.export()["archive"]))
        collector = Ed25519PublicKey.from_public_bytes(base64.b64decode(json.loads(z.read("trust.json"))
                                                                        ["keys"]["receipt"]["public_key"]))
        custodian = self.custodian.public_key()
        acq = {a["event_id"]: a for a in ndjson(z, "acquisition.ndjson")}
        sigs = {s["event_id"]: s for s in ndjson(z, "receipts.sig")}
        for r in ndjson(z, "receipts.ndjson"):
            body = json.loads(r["body"])
            eid = body["event_id"]
            self.assertTrue(store.verify_receipt(collector, r))
            raw = z.read(f"raw/{eid}.json")
            self.assertEqual(body["raw_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(body["context_sha256"],
                             hashlib.sha256(store.canonical(acq[eid]["acquisition"]).encode()).hexdigest())
            custodian.verify(base64.b64decode(sigs[eid]["sig"]), r["body"].encode())
            self.assertEqual(sigs[eid]["key_id"], evidence.key_id(custodian))
        self.assertEqual(len(acq), 7)

    def test_the_report_and_projection_carry_the_caveats_of_demo1(self):
        z = zipfile.ZipFile(io.BytesIO(self.export()["archive"]))
        m = json.loads(z.read("manifest.json"))
        self.assertEqual(sorted((c["axis"], tuple(c["evidence"])) for c in m["caveats"]), sorted([
            ("temporal", (self.E["E6"],)),
            ("coverage", tuple(self.E[k] for k in ("E4", "E5", "E6", "E7"))),
        ]))
        self.assertEqual(len(ndjson(z, "events.ndjson")), 7)
        self.assertEqual(len(ndjson(z, "edges.ndjson")), 7)
        (gap,) = ndjson(z, "gaps.ndjson")
        self.assertEqual(gap["resumed_at"], "2026-11-25T10:01:01Z")
        report = z.read("report.md").decode()
        for needle in ("ningún artefacto recogido", "identidad y actividad durante el silencio indeterminadas",
                       "investigar"):
            self.assertIn(needle, report)

    def test_the_export_and_its_delivery_are_in_the_custody_log(self):
        out = self.export()
        got = evidence.deliver(self.st, "T1", out["export_id"], "custodio@T1", "custodian", "descarga para el CERT")
        self.assertEqual(got["archive"], out["archive"])
        log = evidence.custody(self.st, "T1", "DEMO-1")
        self.assertEqual([(r["operation"], r["decision"], r["manifest_sha256"], r["recipient"]) for r in log], [
            ("export.create", "allowed", out["manifest_sha256"], "cert@cliente.example"),
            ("export.deliver", "allowed", out["manifest_sha256"], "cert@cliente.example"),
        ])
        z = zipfile.ZipFile(io.BytesIO(out["archive"]))
        self.assertEqual([r["operation"] for r in ndjson(z, "custody.ndjson")], ["export.create"],
                         "las entregas posteriores no entran en el paquete: sin autofirma circular")

    def test_an_expired_export_is_not_delivered(self):
        out = self.export(expires_at=CUT + timedelta(minutes=1))
        self.cc.t = CUT + timedelta(minutes=2)
        with self.assertRaises(evidence.EvidenceError) as e:
            evidence.deliver(self.st, "T1", out["export_id"], "custodio@T1", "custodian", "tarde")
        self.assertEqual(str(e.exception), "expired")
        with self.assertRaises(case.CaseError):
            evidence.deliver(self.st, "T2", out["export_id"], "custodio@T2", "custodian", "ajeno")

    def test_receipts_that_do_not_verify_with_the_declared_key_are_not_sealed(self):
        with self.assertRaises(evidence.EvidenceError) as e:
            evidence.export(self.st, "T1", "DEMO-1", self.custodian, store.new_signing_key().public_key(),
                            "custodio@T1", "custodian", "x", "cert@cliente.example", CUT + timedelta(hours=1))
        self.assertEqual(str(e.exception), "receipt_key_mismatch")
        self.assertEqual(evidence.custody(self.st, "T1", "DEMO-1"), [])

    def test_an_original_whose_id_is_not_a_safe_member_name_blocks_the_export(self):
        with self.st.connect() as c:
            c.execute("UPDATE originals SET event_id='../fuera', envelope=jsonb_set(envelope,'{event_id}','\"../fuera\"') "
                      "WHERE tenant_id='T1' AND event_id=%s", (self.E["E2"],))
        with self.assertRaises(evidence.EvidenceError) as e:
            self.export()
        self.assertEqual(str(e.exception), "unsafe_member")

    def test_the_export_refuses_a_past_expiry_or_no_recipient(self):
        with self.assertRaises(evidence.EvidenceError):
            self.export(expires_at=CUT)
        with self.assertRaises(evidence.EvidenceError, msg="descarga disponible 24 h (H4)"):
            self.export(expires_at=CUT + timedelta(hours=25))
        with self.assertRaises(evidence.EvidenceError):
            self.export(recipient="")


@unittest.skipIf(store is None, "requiere cryptography y psycopg")
class EvidenceApiTest(unittest.TestCase):
    """Original con raw.read; exportación y descarga con export.create y raw.export explícito, MFA reciente."""

    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.cc.t = CUT + timedelta(seconds=30)
        case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "analista@T1")
        self.idp = Idp()
        self.custodian = store.new_signing_key()
        srv = admin.serve("127.0.0.1", 0, self.st, oidc.Verifier(self.idp.jwks, issuer=ISS, audience=AUD), pin="x",
                          custodian_key=self.custodian, receipt_key=self.st.public_key())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]

    def call(self, method, path, body=None, **claims):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        c.request(method, path, body=json.dumps(body) if body is not None else None,
                  headers={"Authorization": "Bearer " + self.idp.token(**claims),
                           "Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        return r.status, r.getheader("Content-Type"), data

    def test_the_original_needs_raw_read_and_a_purpose(self):
        path = f"/api/v1/cases/DEMO-1/events/{self.E['E2']}/original"
        body = {"purpose": "comprobar la credencial"}
        self.assertEqual(self.call("POST", path, body, roles=["analyst"])[0], 403)
        self.assertEqual(self.call("POST", path, {}, roles=["analyst", "original_reader"], raw_cases=["DEMO-1"])[0], 422)
        self.assertEqual(self.call("POST", path, body, roles=["analyst", "original_reader"],
                                   raw_cases=["OTRO"])[0], 403, "raw.read por caso")
        status, _, data = self.call("POST", path, body, roles=["analyst", "original_reader"], raw_cases=["DEMO-1"])
        self.assertEqual((status, json.loads(data)["event_id"]), (200, self.E["E2"]))
        self.assertEqual(self.call("POST", path, body, roles=["analyst", "original_reader"], raw_cases=["DEMO-1"],
                                   tenant="T2")[0], 404)
        log = evidence.custody(self.st, "T1", "DEMO-1")
        self.assertEqual([(r["operation"], r["decision"], r["purpose"]) for r in log], [
            ("raw.read", "denied", "comprobar la credencial"), ("raw.read", "denied", ""),
            ("raw.read", "denied", "comprobar la credencial"), ("raw.read", "allowed", "comprobar la credencial")],
            "toda lectura sensible, también la denegada, entra en la cadena de custodia")
        self.assertEqual(log[0]["role"], "analyst")
        with self.st.connect() as c:
            trail = [r[0] for r in c.execute("SELECT outcome FROM admin_actions WHERE operation='case.original' "
                                             "ORDER BY id")]
        self.assertEqual(trail, ["denied", "denied", "denied", "allowed", "denied"], "también los intentos denegados")

    def test_the_custodian_exports_and_delivers_with_recent_mfa(self):
        req = {"purpose": "entrega al CERT", "recipient": "cert@cliente.example",
               "expires_at": "2026-11-25T20:00:00Z"}
        path = "/api/v1/cases/DEMO-1/exports"
        self.assertEqual(self.call("POST", path, req, roles=["analyst"])[0], 403)
        self.assertEqual(self.call("POST", path, req, roles=["custodian"], auth_time=int(time.time()) - 3600)[0],
                         403, "MFA reciente")
        status, _, data = self.call("POST", path, req, roles=["custodian"])
        self.assertEqual(status, 201)
        meta = json.loads(data)
        self.assertNotIn("archive", meta)
        dl, why = f"{path}/{meta['export_id']}/delivery", {"purpose": "entrega al CERT"}
        status, ctype, archive = self.call("POST", dl, why, roles=["custodian"])
        self.assertEqual((status, ctype), (200, "application/zip"))
        self.assertEqual(hashlib.sha256(zipfile.ZipFile(io.BytesIO(archive)).read("manifest.json")).hexdigest(),
                         meta["manifest_sha256"])
        self.assertEqual(self.call("POST", dl, why, roles=["custodian"], tenant="T2")[0], 404)
        self.assertEqual(self.call("POST", dl, {}, roles=["custodian"])[0], 422, "la entrega declara su finalidad")
        ops = [(r["operation"], r["decision"]) for r in evidence.custody(self.st, "T1", "DEMO-1")]
        self.assertEqual(ops, [("export.create", "denied"), ("export.create", "denied"), ("export.create", "allowed"),
                               ("export.deliver", "allowed"), ("export.deliver", "denied")],
                         "intentos de exportación y entregas, también denegados")


if __name__ == "__main__":
    unittest.main()
