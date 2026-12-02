"""Cowrie lee userdb.txt como ASCII: un solo carácter no ASCII rompe cada login y no queda ningún cowrie.login.*."""
import unittest
from pathlib import Path

USERDB = Path(__file__).resolve().parents[1] / "modules" / "ssh-honeypot" / "cowrie" / "userdb.txt"


class CowrieUserdbTest(unittest.TestCase):
    def test_userdb_is_ascii_so_every_login_attempt_is_recorded(self):
        bad = [(n, line) for n, line in enumerate(USERDB.read_bytes().splitlines(), 1) if not line.isascii()]
        self.assertEqual(bad, [], "Cowrie lanza UnicodeDecodeError al autenticar")

    def test_weak_credentials_are_still_there(self):
        entries = [line for line in USERDB.read_text().splitlines() if line and not line.startswith("#")]
        self.assertIn("root:x:root", entries)


if __name__ == "__main__":
    unittest.main()
