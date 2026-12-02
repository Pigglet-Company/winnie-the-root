"""H04b: bundle firmado de la candidata, SBOM SPDX, puertas de licencia y vulnerabilidades, raíz offline,
delegación revocable y veto."""
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "it"))
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:   # sin dependencias del colector
    Ed25519PrivateKey = None
else:
    import release

GIT = ["git", "-c", "user.name=builder", "-c", "user.email=builder@invalid", "-c", "commit.gpgsign=false"]


def source_tree(edit=None):
    """Copia de lo que entra en el bundle en un repositorio git limpio, con fecha de commit fija."""
    src = Path(tempfile.mkdtemp())
    for pattern in release.INCLUDE + (release.LICENSES,):
        for f in REPO.glob(pattern):
            rel = f.relative_to(REPO)
            if f.is_file() and "__pycache__" not in rel.parts:
                (src / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, src / rel)
    if edit:
        edit(src)
    env = {"GIT_COMMITTER_DATE": "2026-11-30T12:00:00Z", "GIT_AUTHOR_DATE": "2026-11-30T12:00:00Z",
           "PATH": "/usr/bin:/bin"}
    for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "candidata"]):
        subprocess.run(GIT + ["-C", str(src), *cmd], check=True, env=env, capture_output=True)
    return src


def decisions(src, change):
    path = src / release.LICENSES
    doc = json.loads(path.read_text())
    change(doc["components"])
    path.write_text(json.dumps(doc))


def resolve_all(src):
    decisions(src, lambda c: [d.update(status="resuelta", decided_by="Responsable de pruebas", date="2026-11-30")
                              for d in c.values()])


@unittest.skipIf(Ed25519PrivateKey is None or shutil.which("git") is None, "sin cryptography o git")
class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.root, self.signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.trust = release.trust_update(self.root, None, delegate=self.signer.public_key(), not_after="2027-06-30",
                                          valid_days=400)
        self.out = Path(tempfile.mkdtemp())

    def build(self, src, version="0.4.0-rc1", channel="candidata", key=None, advisories=(), out=None):
        return release.build(src, version, channel, key or self.signer, out or self.out,
                             None if advisories is None else list(advisories))

    def verify(self, built, trust=None, **kw):
        return release.verify(built.release, self.root.public_key(), trust or self.trust, **kw)

    def test_a_candidate_bundle_verifies_against_the_root_and_carries_its_sbom_and_provenance(self):
        src = source_tree()
        (src / "it/olvidado.py").write_text("SECRETO = 1\n")      # suelto en el árbol, sin commit
        built = self.build(src)
        self.assertEqual(self.verify(built)[:3], ("0.4.0-rc1", "candidata", 1))
        members = release.read_bundle(built.bundle.read_bytes())
        names = {m.split("/", 1)[1] for m in members}
        self.assertTrue({"it/sensor.py", "it/agent.py", "it/admin.py", "it/verify.py", "it/plugins/banner/banner.py",
                         "it/manifest.json", "it/licenses.json", "sbom.spdx.json", "provenance.json"} <= names)
        self.assertFalse([n for n in names if n.startswith("tests/") or n.endswith(".pem")])
        self.assertNotIn("it/olvidado.py", names, "sólo entra lo que git sigue")
        sbom = json.loads(members["winnie-it-0.4.0-rc1/sbom.spdx.json"])
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        packages = {p["name"]: p for p in sbom["packages"]}
        self.assertTrue({"winnie-it", "psycopg", "psycopg-binary", "cryptography", "cffi", "pycparser"}
                        <= set(packages))
        self.assertEqual(packages["cryptography"]["versionInfo"], "50.0.2")
        self.assertEqual(packages["cryptography"]["licenseDeclared"], "Apache-2.0 OR BSD-3-Clause")
        self.assertEqual(packages["cryptography"]["licenseConcluded"], "NOASSERTION", "pendiente: sin concluir")
        self.assertIn("responsable de licencias", packages["cryptography"]["comment"])
        self.assertIn({"spdxElementId": "SPDXRef-Package-cffi", "relationshipType": "DEPENDS_ON",
                       "relatedSpdxElement": "SPDXRef-Package-pycparser"}, sbom["relationships"])
        self.assertIn({"spdxElementId": "SPDXRef-Package-winnie-it", "relationshipType": "DEPENDS_ON",
                       "relatedSpdxElement": "SPDXRef-Package-psycopg-binary"}, sbom["relationships"],
                      "fijado directamente en los requisitos")
        libpq = next(p for p in sbom["packages"] if p["name"] == "libpq")
        self.assertEqual(libpq["licenseDeclared"], "PostgreSQL")
        self.assertIn({"spdxElementId": "SPDXRef-Package-psycopg-binary", "relationshipType": "CONTAINS",
                       "relatedSpdxElement": libpq["SPDXID"]}, sbom["relationships"])
        files = {f["fileName"]: f for f in sbom["files"]}
        self.assertIn({"algorithm": "SHA256", "checksumValue": hashlib.sha256(
            members["winnie-it-0.4.0-rc1/it/sensor.py"]).hexdigest()}, files["./it/sensor.py"]["checksums"])
        self.assertIn("dbip-city-lite", sbom["comment"], "lo que no se distribuye también consta")
        prov = json.loads(members["winnie-it-0.4.0-rc1/provenance.json"])
        head = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
        self.assertEqual((prov["source"]["commit"], prov["source"]["dirty"]), (head.strip(), False))
        self.assertEqual(prov["gates"], {"licenses": "pendientes declaradas", "advisories": "sin coincidencias"})
        self.assertEqual(prov["files"]["it/sensor.py"],
                         hashlib.sha256(members["winnie-it-0.4.0-rc1/it/sensor.py"]).hexdigest())

    def test_the_same_tree_builds_the_same_bytes(self):
        src = source_tree()
        a = self.build(src, out=Path(tempfile.mkdtemp()))
        b = self.build(src, out=Path(tempfile.mkdtemp()))
        self.assertEqual(a.bundle.read_bytes(), b.bundle.read_bytes())

    def test_what_verification_refuses_and_why(self):
        built = self.build(source_tree())
        other_root = Ed25519PrivateKey.generate()
        revoked = release.trust_update(self.root, self.trust, revoke=release.key_id(self.signer.public_key()))
        vetoed = release.trust_update(self.root, self.trust, veto="0.4.0-rc1")
        cases = {
            "bad_trust": dict(trust=release.trust_update(other_root, None, delegate=self.signer.public_key(),
                                                         not_after="2027-06-30")),
            "stale_trust": dict(min_serial=2),
            "revoked": dict(trust=revoked),
            "vetoed": dict(trust=vetoed),
            "delegation_expired": dict(today=date(2027, 7, 1)),
            "trust_expired": dict(today=date(2028, 6, 1)),
        }
        for reason, kw in cases.items():
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                self.verify(built, **kw)
            self.assertEqual(str(e.exception), reason)
        later = release.trust_update(self.root, self.trust, veto="0.3.0")
        self.assertEqual(self.verify(built, trust=later, min_serial=2).serial, 2, "otra versión vetada no afecta")
        with self.assertRaises(release.ReleaseError) as e:
            self.verify(built, trust=self.trust, min_serial=2)
        self.assertEqual(str(e.exception), "stale_trust", "un documento anterior al veto ya visto no lo oculta")

    def test_the_command_line_remembers_the_trust_it_saw_even_when_it_refuses_the_release(self):
        work = Path(tempfile.mkdtemp())

        def cli(*args):
            return subprocess.run([sys.executable, str(REPO / "it/release.py"), *args], cwd=work,
                                  capture_output=True, text=True)
        for name in ("raiz", "rel"):
            self.assertEqual(cli("keygen", "--out", f"{name}.pem").returncode, 0)
        self.assertEqual((work / "raiz.pem").stat().st_mode & 0o077, 0, "la privada nunca es legible por otros")
        cli("delegate", "--root", "raiz.pem", "--trust", "trust.json", "--key", "rel.pub.pem", "--not-after", "2099-01-01")
        built = release.build(source_tree(), "0.4.0-rc1", "candidata", release._private(str(work / "rel.pem")),
                              work / "dist")
        verify = ("verify", "--root", "raiz.pub.pem", "--trust", "trust.json", "--state", "serie.txt",
                  str(built.release))
        old = (work / "trust.json").read_text()
        self.assertEqual(cli(*verify).returncode, 0)
        cli("veto", "--root", "raiz.pem", "--trust", "trust.json", "--version", "0.4.0-rc1")
        self.assertIn("rechazada: vetoed", cli(*verify).stderr)
        (work / "trust.json").write_text(old)
        self.assertIn("rechazada: stale_trust", cli(*verify).stderr, "el documento anterior al veto ya no vale")

    def test_the_plugin_distribution_key_hangs_from_the_root_and_cannot_sign_releases(self):
        distribution = Ed25519PrivateKey.generate()
        trust = release.trust_update(self.root, self.trust, delegate=distribution.public_key(),
                                     not_after="2027-06-30", purpose="plugin")
        self.assertEqual(release.key_id(release.plugin_key(self.root.public_key(), trust)),
                         release.key_id(distribution.public_key()))
        built = self.build(source_tree(), key=distribution)
        with self.assertRaises(release.ReleaseError) as e:
            self.verify(built, trust=trust)
        self.assertEqual(str(e.exception), "not_delegated", "una clave de plugins no firma releases")
        revoked = release.trust_update(self.root, trust, revoke=release.key_id(distribution.public_key()))
        with self.assertRaises(release.ReleaseError) as e:
            release.plugin_key(self.root.public_key(), revoked)
        self.assertEqual(str(e.exception), "not_delegated")

    def test_a_statement_whose_version_is_not_a_version_is_refused(self):
        built = self.build(source_tree())
        signed = json.loads(built.release.read_text())
        statement = json.loads(signed["document"])
        built.release.write_text(json.dumps({**signed, **release._signed({**statement, "version": "../../etc"},
                                                                           self.signer)}))
        with self.assertRaises(release.ReleaseError) as e:
            self.verify(built)
        self.assertEqual(str(e.exception), "bad_statement")

    def test_a_release_signed_by_a_key_the_root_never_delegated_or_altered_is_refused(self):
        src = source_tree()
        stranger = self.build(src, key=Ed25519PrivateKey.generate(), out=Path(tempfile.mkdtemp()))
        built = self.build(src)
        signed = json.loads(built.release.read_text())
        forged = Path(tempfile.mkdtemp()) / built.release.name
        shutil.copyfile(built.bundle, forged.parent / built.bundle.name)
        forged.write_text(json.dumps({**signed, "document": signed["document"].replace("candidata", "release")}))
        data = bytearray(built.bundle.read_bytes())
        data[len(data) // 2] ^= 1
        built.bundle.write_bytes(bytes(data))
        for reason, path in (("not_delegated", stranger.release), ("bad_signature", forged),
                             ("bundle_mismatch", built.release)):
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                release.verify(path, self.root.public_key(), self.trust)
            self.assertEqual(str(e.exception), reason)

    def test_what_the_release_gates_refuse(self):
        def unpin(src):
            req = src / release.REQUIREMENTS
            req.write_text(req.read_text().replace("cffi==2.1.1", "cffi"))

        def dirty(src):
            resolve_all(src)
            subprocess.run(GIT + ["-C", str(src), "add", "-A"], check=True)
            subprocess.run(GIT + ["-C", str(src), "commit", "-qm", "resuelta"], check=True)
            (src / "it/sensor.py").write_text("# cambiado sin commit\n")

        cases = {
            "license_undeclared:cffi==2.1.1": (lambda s: decisions(s, lambda c: c.pop("cffi==2.1.1")), {}),
            "bad_decision:cffi": (lambda s: decisions(s, lambda c: c["cffi==2.1.1"].update(status="resulta")), {}),
            "license_mismatch:cffi": (lambda s: decisions(s, lambda c: c["cffi==2.1.1"].update(license="MIT")), {}),
            "license_unsigned:winnie-it": (lambda s: decisions(s, lambda c: c["winnie-it"].update(status="resuelta")),
                                           {}),
            "vulnerable:winnie-it==0.4.0-rc1:WIN-2026-01": (None, dict(advisories=[
                {"id": "WIN-2026-01", "package": "winnie-it", "versions": ["0.4.0-rc1"]}])),
            "not_pinned:cffi==2.1.1": (unpin, {}),
            "vulnerable:cryptography==50.0.2:CVE-2099-0001": (None, dict(advisories=[
                {"id": "CVE-2099-0001", "package": "cryptography", "versions": ["50.0.2"]}])),
            "license_pending:winnie-it": (None, dict(channel="release")),
            "no_advisories": (resolve_all, dict(channel="release", advisories=None)),
            "dirty_tree": (None, dict(channel="release")),
        }
        for reason, (edit, kw) in cases.items():
            src = source_tree(edit)
            if reason == "dirty_tree":
                dirty(src)
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                self.build(src, **kw)
            self.assertEqual(str(e.exception), reason)
        self.assertEqual(list(self.out.iterdir()), [], "nada sale de una puerta cerrada")

    def wheels(self, skip=(), extra=()):
        """Un wheel (bytes cualesquiera) por componente del cierre, con el nombre que le daría pip."""
        d = Path(tempfile.mkdtemp())
        for c in release.closure(REPO / release.REQUIREMENTS).values():
            if c.name not in skip:
                (d / f"{c.name.replace('-', '_')}-{c.version}-py3-none-any.whl").write_bytes(c.name.encode())
        for name in extra:
            (d / name).write_bytes(b"extra")
        return d

    def test_an_offline_bundle_carries_a_wheel_for_every_component_and_a_lock_with_its_hash(self):
        built = release.build(source_tree(), "0.4.0-rc1", "candidata", self.signer, self.out, [], wheels=self.wheels())
        members = release.read_bundle(built.bundle.read_bytes())
        lock = members["winnie-it-0.4.0-rc1/requirements.lock"].decode()
        wheel = "winnie-it-0.4.0-rc1/wheels/cffi-" + release.closure(REPO / release.REQUIREMENTS)["cffi"].version
        self.assertTrue(any(m.startswith(wheel) for m in members))
        cffi = next(line for line in lock.splitlines() if line.startswith("cffi=="))
        self.assertIn(f"--hash=sha256:{hashlib.sha256(b'cffi').hexdigest()}", cffi)
        self.assertNotIn("winnie-it", lock, "el producto no se instala desde un wheel")
        provenance = json.loads(members["winnie-it-0.4.0-rc1/provenance.json"])
        self.assertTrue(provenance["offline"])
        for wheels, reason in ((self.wheels(skip=("cffi",)), "wheel_missing:cffi"),
                               (self.wheels(extra=("evil-1.0-py3-none-any.whl",)),
                                "wheel_unexpected:evil-1.0-py3-none-any.whl"),
                               (self.wheels(extra=("notes.txt",)), "wheel_unexpected:notes.txt")):
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                release.build(source_tree(), "0.4.0-rc1", "candidata", self.signer, self.out, [], wheels=wheels)
            self.assertEqual(str(e.exception), reason)

    def image_archive(self, tags):
        """Un `docker save` mínimo: lo que mira el build es el manifest.json con las etiquetas de la imagen."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            data = json.dumps([{"Config": "c.json", "RepoTags": tags, "Layers": []}]).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        path = Path(tempfile.mkdtemp()) / "base.tar"
        path.write_bytes(buf.getvalue())
        return path

    def test_an_offline_bundle_can_carry_the_pinned_base_image_so_the_client_builds_without_a_registry(self):
        base = self.image_archive(["python:3.12.8-slim-bookworm"])
        built = release.build(source_tree(), "0.4.0-rc1", "candidata", self.signer, self.out, [],
                              wheels=self.wheels(), oci_base=base)
        members = release.read_bundle(built.bundle.read_bytes())
        self.assertEqual(members["winnie-it-0.4.0-rc1/oci/base.tar"], base.read_bytes())
        provenance = json.loads(members["winnie-it-0.4.0-rc1/provenance.json"])
        self.assertEqual(provenance["oci_base"]["sha256"], hashlib.sha256(base.read_bytes()).hexdigest())
        self.assertRegex(provenance["oci_base"]["ref"], r"^python:3\.12\.8-slim-bookworm@sha256:[0-9a-f]{64}$")
        for tags, reason in ((["python:3.13-slim"], "oci_base_mismatch"), ([], "oci_base_mismatch")):
            with self.subTest(tags), self.assertRaises(release.ReleaseError) as e:
                release.build(source_tree(), "0.4.0-rc1", "candidata", self.signer, self.out, [],
                              wheels=self.wheels(), oci_base=self.image_archive(tags))
            self.assertEqual(str(e.exception), reason)
        not_an_image = Path(tempfile.mkdtemp()) / "base.tar"
        not_an_image.write_bytes(b"no es un tar")
        with self.assertRaises(release.ReleaseError) as e:
            release.build(source_tree(), "0.4.0-rc1", "candidata", self.signer, self.out, [],
                          wheels=self.wheels(), oci_base=not_an_image)
        self.assertEqual(str(e.exception), "oci_base_mismatch")
        ref = provenance["oci_base"]["ref"]
        self.assertEqual(provenance["oci_base"]["license"], "pendiente", "redistribuir la imagen base es una decisión")

        def undecided(src):
            path = src / release.LICENSES
            decisions = json.loads(path.read_text())
            del decisions["components"][ref]
            path.write_text(json.dumps(decisions))
        with self.assertRaises(release.ReleaseError) as e:
            release.build(source_tree(undecided), "0.4.0-rc1", "candidata", self.signer, self.out, [],
                          wheels=self.wheels(), oci_base=base)
        self.assertEqual(str(e.exception), f"license_undeclared:{ref}")

    def test_the_release_channel_comes_out_with_every_decision_resolved_and_a_bulletin(self):
        with self.assertRaises(release.ReleaseError) as e:
            self.build(source_tree(resolve_all), version="0.4.0", channel="release")
        self.assertEqual(str(e.exception), "no_wheels", "una release se instala sin red")
        built = release.build(source_tree(resolve_all), "0.4.0", "release", self.signer, self.out, [],
                              wheels=self.wheels())
        self.assertEqual(self.verify(built)[:3], ("0.4.0", "release", 1))
        sbom = json.loads(release.read_bundle(built.bundle.read_bytes())["winnie-it-0.4.0/sbom.spdx.json"])
        self.assertEqual({p["name"]: p["licenseConcluded"] for p in sbom["packages"]}["psycopg"], "LGPL-3.0-only")

    def test_the_dependency_closure_follows_the_target_python(self):
        env = release._environment()
        old = release.closure(REPO / release.REQUIREMENTS, {**env, "python_version": "3.12",
                                                             "python_full_version": "3.12.8"})
        new = release.closure(REPO / release.REQUIREMENTS, {**env, "python_version": "3.13",
                                                             "python_full_version": "3.13.1"})
        self.assertIn("typing-extensions", old)
        self.assertNotIn("typing-extensions", new)
        self.assertIn("typing-extensions", old["psycopg"].requires)

    def test_markers_compare_versions_as_pep_440_says(self):
        env = {**release._environment(), "python_version": "3.13", "python_full_version": "3.13.0rc1"}
        for marker, holds in (('python_version ~= "3.11"', True), ('python_version ~= "3.11.0"', False),
                              ('python_full_version < "3.13"', True), ('python_version == "3.13.0"', True),
                              ('python_version >= "3.9" and (sys_platform == "linux" or os_name == "nt")',
                               env["sys_platform"] == "linux" or env["os_name"] == "nt")):
            with self.subTest(marker):
                self.assertEqual(release.marker_holds(marker, env), holds)
        with self.assertRaises(release.ReleaseError):
            release.marker_holds('unknown_var == "x"', env)


if __name__ == "__main__":
    unittest.main()
