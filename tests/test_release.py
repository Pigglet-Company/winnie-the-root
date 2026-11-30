"""Release académica (W06): toda imagen de terceros y toda imagen base se fija por digest."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED = re.compile(r"^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$")
LOCAL = {"hp-web", "ssh-honeypot/opencanary"}  # se construyen aquí desde bases fijadas


class ReleaseByDigestTest(unittest.TestCase):
    def test_every_pulled_image_is_pinned_by_digest(self):
        for compose in sorted(ROOT.glob("modules/*/compose*.yml")):
            for ref in re.findall(r"^\s*image:\s*(\S+)", compose.read_text(), re.M):
                if ref.split(":")[0] in LOCAL:
                    continue
                with self.subTest(compose=compose.name, image=ref):
                    self.assertRegex(ref, PINNED)

    def test_every_base_image_is_pinned_by_digest(self):
        for dockerfile in sorted(ROOT.glob("modules/**/Dockerfile")):
            for ref in re.findall(r"^FROM\s+(\S+)", dockerfile.read_text(), re.M):
                with self.subTest(dockerfile=str(dockerfile.relative_to(ROOT)), image=ref):
                    self.assertRegex(ref, PINNED)

    def test_operation_scripts_use_pinned_helper_images(self):
        helper = re.compile(r"(?:busybox|timberio/vector):[\w.-]+(?:@sha256:[0-9a-f]{64})?")
        for script in sorted([*ROOT.glob("scripts/*.sh"), *ROOT.glob("scripts/*.py"),
                              *ROOT.glob("modules/*/tests/*.sh")]):
            for ref in helper.findall(script.read_text()):
                with self.subTest(script=str(script.relative_to(ROOT)), image=ref):
                    self.assertRegex(ref, PINNED)


if __name__ == "__main__":
    unittest.main()
