"""Verificador offline de evidence/1 (H03c; diseño §10 «Prueba de un tercero» y «Ensayo offline sobre DEMO-1»).

La raíz de confianza (claves del custodio y de recibos) llega por otro canal, nunca del ZIP. Salida:
0 verificable sin reservas, 2 íntegro con salvedades, 1 fallo de integridad, confianza o estructura.
"""
import base64
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import timedelta
from pathlib import Path

from it_support import fresh_db
from test_it_case import CUT, demo1
from test_it_view import T0, Clock

try:
    import cryptography  # noqa: F401
    import psycopg  # noqa: F401
except ImportError:
    store = None
else:
    import case
    import evidence
    import store
    import verify
    from cryptography.hazmat.primitives import serialization

IT = Path(__file__).resolve().parent.parent / "it"


def members(archive):
    z = zipfile.ZipFile(io.BytesIO(archive))
    return {i.filename: z.read(i) for i in z.infolist()}


def rezip(files, extra=()):
    """ZIP con los miembros dados (y entradas extra en crudo, p. ej. duplicadas)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in list(files.items()) + list(extra):
            z.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)
    return buf.getvalue()


def reseal(files, key, change):
    """Aplica `change(manifest, files)` y vuelve a firmar el manifiesto con `key`, recalculando miembros:
    el paquete queda firmado por quien tenga esa clave, sea o no la raíz externa."""
    files = dict(files)
    m = json.loads(files["manifest.json"])
    change(m, files)
    m["members"] = [{"path": p, "bytes": len(files[p]), "sha256": hashlib.sha256(files[p]).hexdigest()}
                    for p in sorted(files) if p not in ("manifest.json", "manifest.sig")]
    files["manifest.json"] = (json.dumps(m, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    files["manifest.sig"] = base64.b64encode(key.sign(files["manifest.json"])) + b"\n"
    return files


def ndjson(data):
    return [json.loads(line) for line in data.decode().splitlines()]


@unittest.skipIf(store is None, "requiere cryptography y psycopg")
class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.cc = Clock(T0)
        self.st = store.Store(fresh_db(), "C1", store.new_signing_key(), now=self.cc)
        self.st.migrate()
        self.E = demo1(self)
        self.cc.t = CUT + timedelta(seconds=30)
        case.open_case(self.st, "T1", "DEMO-1", "S1", CUT, "analista@T1")
        self.custodian = store.new_signing_key()
        self.archive = self.export("DEMO-1")
        self.files = members(self.archive)

    def export(self, case_id):
        return evidence.export(self.st, "T1", case_id, self.custodian, self.st.public_key(), "custodio@T1",
                               "custodian", "entrega al CERT", "cert@cliente.example",
                               CUT + timedelta(hours=12))["archive"]

    def check(self, archive, export_key=None, receipt_key=None):
        return verify.verify(archive, export_key or self.custodian.public_key(),
                             receipt_key or self.st.public_key())

    def failed(self, report):
        return {(f["axis"], f.get("path"), f.get("event_id")) for f in report["findings"] if f["severity"] == "fail"}

    # -- ensayos del diseño ----------------------------------------------------------------------
    def test_intact_demo1_with_known_root_is_verifiable_with_caveats(self):
        r = self.check(self.archive)
        self.assertEqual(r["exit"], 2)
        self.assertEqual(r["axes"], {"structure": "ok", "trust": "ok", "integrity": "ok", "traceability": "ok",
                                     "coverage": "caveats", "temporal": "caveats"})
        cov = [f for f in r["findings"] if f["axis"] == "coverage"]
        self.assertEqual(sorted(cov[0]["evidence"]), sorted(self.E[k] for k in ("E4", "E5", "E6", "E7")))
        self.assertEqual([f["evidence"] for f in r["findings"] if f["axis"] == "temporal"], [[self.E["E6"]]])
        self.assertEqual(r["originals"], 7)

    def test_a_case_without_reservations_exits_zero(self):
        case.open_case(self.st, "T1", "DEMO-0", "S1", T0 + timedelta(seconds=4), "analista@T1")
        r = self.check(self.export("DEMO-0"))
        self.assertEqual((r["exit"], r["originals"]), (0, 2), r["findings"])

    def test_a_changed_byte_in_an_original_fails_and_names_file_and_id(self):
        path = f"raw/{self.E['E2']}.json"
        files = dict(self.files)
        files[path] = files[path].replace(b"A", b"B", 1) if b"A" in files[path] else files[path] + b" "
        r = self.check(rezip(files))
        self.assertEqual(r["exit"], 1)
        self.assertIn(("integrity", path, None), self.failed(r))
        self.assertIn(("traceability", path, self.E["E2"]), self.failed(r), "el enlace al recibo también falla")
        self.assertEqual(r["axes"]["trust"], "ok", "la firma del manifiesto puede seguir válida")

    def test_a_whole_package_resigned_with_a_foreign_key_fails_trust_even_with_matching_hashes(self):
        foreign = store.new_signing_key()
        pem = foreign.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)

        def swap(m, files):
            files["keys/export.pub"] = pem
        r = self.check(rezip(reseal(self.files, foreign, swap)))
        self.assertEqual((r["exit"], r["axes"]["trust"], r["axes"]["integrity"]), (1, "fail", "ok"))

    def test_a_receipt_not_signed_by_the_collector_root_fails_trust(self):
        r = self.check(self.archive, receipt_key=store.new_signing_key().public_key())
        self.assertEqual((r["exit"], r["axes"]["trust"], r["axes"]["traceability"]), (1, "fail", "ok"))

    def test_resealed_packages_that_do_not_follow_from_their_originals_fail(self):
        e2 = self.E["E2"]

        def dup_receipt(m, files):
            files["receipts.ndjson"] += files["receipts.ndjson"].splitlines(keepends=True)[0]

        def extra_caveat(m, files):
            m["caveats"].append({"axis": "temporal", "detail": "x", "evidence": [e2]})

        def declared_but_present(m, files):
            m["mode"], m["missing"] = "partial", [{"event_id": e2, "reason": "caducado"}]

        def clock_lies(m, files):
            rows = ndjson(files["clocks.ndjson"])
            rows[0]["clock"] = {"offset_ms": 0}
            files["clocks.ndjson"] = "".join(json.dumps(r) + "\n" for r in rows).encode()

        def other_projection(m, files):
            s = json.loads(files["schemas.json"])
            s["projection"] = "case-events/9"
            files["schemas.json"] = json.dumps(s).encode()
        for change, axis in ((dup_receipt, "traceability"), (extra_caveat, "temporal"),
                             (declared_but_present, "traceability"), (clock_lies, "traceability"),
                             (other_projection, "traceability")):
            with self.subTest(change.__name__):
                r = self.check(rezip(reseal(self.files, self.custodian, change)))
                self.assertEqual((r["exit"], r["axes"][axis]), (1, "fail"), r["findings"])

    def test_signed_but_malformed_content_is_a_structure_failure_with_a_report(self):
        def garble(m, files):
            m["watermark"] = ["no", "es", "un", "objeto"]
        r = self.check(rezip(reseal(self.files, self.custodian, garble)))
        self.assertEqual((r["exit"], r["axes"]["structure"], r["axes"]["trust"]), (1, "fail", "ok"))

    def test_a_projection_that_does_not_follow_from_the_originals_fails(self):
        def lie(m, files):
            evs = ndjson(files["events.ndjson"])
            evs[1]["kind"] = "sensor.lifecycle"
            files["events.ndjson"] = "".join(json.dumps(e) + "\n" for e in evs).encode()
        r = self.check(rezip(reseal(self.files, self.custodian, lie)))
        self.assertEqual(r["exit"], 1)
        self.assertIn(("traceability", "events.ndjson", self.E["E2"]), self.failed(r))

    def test_an_undeclared_caveat_fails(self):
        def hide(m, files):
            m["caveats"] = [c for c in m["caveats"] if c["axis"] != "coverage"]
        r = self.check(rezip(reseal(self.files, self.custodian, hide)))
        self.assertEqual((r["exit"], r["axes"]["coverage"]), (1, "fail"))

    # -- paquete parcial --------------------------------------------------------------------------
    def test_a_declared_partial_package_is_verifiable_with_caveats(self):
        gone = self.E["E3"]

        def drop(m, files):
            del files[f"raw/{gone}.json"]
            m["mode"], m["missing"] = "partial", [{"event_id": gone, "reason": "caducado"}]
        r = self.check(rezip(reseal(self.files, self.custodian, drop)))
        self.assertEqual(r["exit"], 2, r["findings"])
        self.assertIn(gone, [f.get("event_id") for f in r["findings"] if f["axis"] == "coverage"])

    def test_a_missing_original_that_is_not_declared_fails(self):
        gone = self.E["E3"]

        def drop(m, files):
            del files[f"raw/{gone}.json"]
        r = self.check(rezip(reseal(self.files, self.custodian, drop)))
        self.assertEqual(r["exit"], 1)
        self.assertIn(("traceability", f"raw/{gone}.json", gone), self.failed(r))

    # -- estructura -------------------------------------------------------------------------------
    def test_structurally_invalid_archives_fail(self):
        manifest_ok = dict(self.files)
        cases = {
            "no es un ZIP": b"PK\x03\x04 roto",
            "entrada duplicada": rezip(manifest_ok, [("report.md", b"otro")]),
            "traversal": rezip(manifest_ok | {"../fuera.txt": b"x"}),
            "ruta absoluta": rezip(manifest_ok | {"/etc/x": b"x"}),
            "miembro inesperado": rezip(manifest_ok | {"extra.txt": b"x"}),
            "sin manifiesto": rezip({k: v for k, v in manifest_ok.items() if k != "manifest.json"}),
            "nombres que sólo difieren en mayúsculas": rezip(manifest_ok | {"REPORT.md": b"x"}),
        }
        for why, archive in cases.items():
            with self.subTest(why):
                r = self.check(archive)
                self.assertEqual((r["exit"], r["axes"]["structure"]), (1, "fail"))

    def test_a_symlink_member_fails(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in self.files.items():
                z.writestr(name, data)
            info = zipfile.ZipInfo("enlace")
            info.external_attr = 0o120777 << 16
            z.writestr(info, "/etc/passwd")
        self.assertEqual(self.check(buf.getvalue())["axes"]["structure"], "fail")

    def test_excessive_expansion_fails_before_reading(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in self.files.items():
                z.writestr(name, data)
            z.writestr("bomba", b"\0" * (verify.MAX_TOTAL + 1))
        r = self.check(buf.getvalue())
        self.assertEqual((r["exit"], r["axes"]["structure"]), (1, "fail"))

    # -- CLI --------------------------------------------------------------------------------------
    def test_the_cli_takes_the_root_from_outside_the_zip_and_exits_0_2_1(self):
        d = Path(tempfile.mkdtemp())
        (d / "pkg.zip").write_bytes(self.archive)
        bad = dict(self.files)
        bad["report.md"] += b"x"
        (d / "bad.zip").write_bytes(rezip(bad))
        for name, k in (("export.pem", self.custodian.public_key()), ("receipt.pem", self.st.public_key())):
            (d / name).write_bytes(k.public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))

        def run(pkg):
            return subprocess.run([sys.executable, "-I", str(IT / "verify.py"), str(d / pkg), "--export-key",
                                   str(d / "export.pem"), "--receipt-key", str(d / "receipt.pem")],
                                  capture_output=True, text=True, timeout=60)
        ok, bad = run("pkg.zip"), run("bad.zip")
        self.assertEqual(ok.returncode, 2, ok.stderr)
        self.assertIn("íntegro con salvedades", ok.stdout)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("report.md", bad.stdout)


if __name__ == "__main__":
    unittest.main()
