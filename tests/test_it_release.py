"""H04b: bundle firmado de la candidata, SBOM SPDX, puertas de licencia y vulnerabilidades, raíz offline,
delegación revocable y veto."""
import hashlib
import json
import shutil
import subprocess
import sys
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
        self.trust = release.trust_update(self.root, None, delegate=self.signer.public_key(), not_after="2027-06-30")
        self.out = Path(tempfile.mkdtemp())

    def build(self, src, version="0.4.0-rc1", channel="candidata", key=None, advisories=(), out=None):
        return release.build(src, version, channel, key or self.signer, out or self.out,
                             None if advisories is None else list(advisories))

    def verify(self, built, trust=None, **kw):
        return release.verify(built.release, self.root.public_key(), trust or self.trust, **kw)

    def test_a_candidate_bundle_verifies_against_the_root_and_carries_its_sbom_and_provenance(self):
        src = source_tree()
        built = self.build(src)
        self.assertEqual(self.verify(built), ("0.4.0-rc1", "candidata", 1))
        members = release.read_bundle(built.bundle.read_bytes())
        names = {m.split("/", 1)[1] for m in members}
        self.assertTrue({"it/sensor.py", "it/agent.py", "it/admin.py", "it/verify.py", "it/plugins/banner/banner.py",
                         "it/manifest.json", "it/licenses.json", "sbom.spdx.json", "provenance.json"} <= names)
        self.assertFalse([n for n in names if n.startswith("tests/") or n.endswith(".pem")])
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
        }
        for reason, kw in cases.items():
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                self.verify(built, **kw)
            self.assertEqual(str(e.exception), reason)
        later = release.trust_update(self.root, self.trust, veto="0.3.0")
        self.assertEqual(self.verify(built, trust=later, min_serial=2).serial, 2, "otra versión vetada no afecta")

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
            "not_pinned:cffi==2.1.1": (unpin, {}),
            "vulnerable:cryptography==50.0.2:CVE-2099-0001": (None, dict(advisories=[
                {"id": "CVE-2099-0001", "package": "cryptography", "versions": ["50.0.2"]}])),
            "license_pending:cffi": (None, dict(channel="release")),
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

    def test_a_release_with_every_decision_resolved_and_a_bulletin_comes_out(self):
        built = self.build(source_tree(resolve_all), version="0.4.0", channel="release")
        self.assertEqual(self.verify(built), ("0.4.0", "release", 1))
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


if __name__ == "__main__":
    unittest.main()
