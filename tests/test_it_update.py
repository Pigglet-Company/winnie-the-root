"""H04c: actualización por anillos con comprobación de salud, migración compatible, update fallido y reversión
sólo al conjunto permitido conservando cola, recibos y claves públicas históricas, fin de soporte y retirada."""
import json
import sqlite3
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "it"))
import agent  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:   # sin dependencias del colector
    Ed25519PrivateKey = None
else:
    import release
    import update
    from test_it_release import source_tree


class QueueSchemaTest(unittest.TestCase):
    def test_a_queue_written_by_a_newer_schema_is_not_opened(self):
        path = Path(tempfile.mkdtemp()) / "queue.db"
        agent.Agent(str(path), "T1", "S1").db.close()
        self.assertEqual(agent.queue_schema(path), agent.QUEUE_SCHEMA)
        db = sqlite3.connect(path)
        db.execute(f"PRAGMA user_version={agent.QUEUE_SCHEMA + 1}")
        db.close()
        with self.assertRaises(agent.QueueSchemaError):
            agent.Agent(str(path), "T1", "S1")
        self.assertEqual(agent.queue_schema(path), agent.QUEUE_SCHEMA + 1, "no la toca")



@unittest.skipIf(Ed25519PrivateKey is None, "sin cryptography")
class RolloutTest(unittest.TestCase):
    PLAN = {"version": "0.4.1", "soak_minutes": 60,
            "rings": [{"name": "canario", "sensors": ["dmz-1"]}, {"name": "general", "sensors": ["dmz-2", "ot-1"]}]}
    T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)

    def report(self, version, healthy=True, minutes=0):
        return {"version": version, "healthy": healthy, "since": (self.T0 + timedelta(minutes=minutes)).isoformat()}

    def step(self, reports, minutes):
        return update.next_step(self.PLAN, reports, self.T0 + timedelta(minutes=minutes))

    def test_the_canary_ring_goes_first_soaks_and_a_sick_canary_stops_the_rollout(self):
        old = {s: self.report("0.4.0") for s in ("dmz-1", "dmz-2", "ot-1")}
        self.assertEqual(self.step(old, 0), {"action": "update", "ring": "canario", "sensors": ["dmz-1"]})
        canary = {**old, "dmz-1": self.report("0.4.1", minutes=5)}
        self.assertEqual(self.step(canary, 30)["action"], "wait", "el canario aún no ha cumplido su rodaje")
        self.assertEqual(self.step(canary, 65),
                         {"action": "update", "ring": "general", "sensors": ["dmz-2", "ot-1"]})
        sick = {**canary, "dmz-1": self.report("0.4.1", healthy=False, minutes=5)}
        self.assertEqual(self.step(sick, 65), {"action": "halt", "ring": "canario", "sensors": ["dmz-1"]})
        missing = {k: v for k, v in canary.items() if k != "dmz-1"}
        self.assertEqual(self.step(missing, 65)["action"], "halt", "un sensor sin informe no cuenta como sano")
        failed = {**canary, "dmz-1": {**self.report("0.4.0"), "failed": "0.4.1"}}
        self.assertEqual(self.step(failed, 65)["action"], "halt", "volvió solo: el update falló")
        done = {s: self.report("0.4.1", minutes=70) for s in old}
        self.assertEqual(self.step(done, 200), {"action": "done"})

    def test_a_plan_needs_a_canary_in_every_zone_and_no_empty_ring(self):
        zones = {**self.PLAN, "zones": {"dmz-1": "dmz", "dmz-2": "dmz", "ot-1": "ot"}}
        for plan, reason in ((zones, "canary_missing_zone:ot"),
                             ({**self.PLAN, "rings": [{"name": "canario", "sensors": []}]}, "bad_plan")):
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                update.next_step(plan, {}, self.T0)
            self.assertEqual(str(e.exception), reason)
class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.root, self.signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.trust = release.trust_update(self.root, None, delegate=self.signer.public_key(), not_after="2099-01-01")
        self.base = Path(tempfile.mkdtemp())
        self.dist = Path(tempfile.mkdtemp())

    def release(self, version, edit=None):
        return release.build(source_tree(edit), version, "candidata", self.signer, self.dist).release

    def install(self, path, trust=None, **kw):
        return update.install(path, self.root.public_key(), trust or self.trust, self.base, **kw)

    def test_a_verified_release_is_installed_and_becomes_current(self):
        self.assertEqual(self.install(self.release("0.4.0")).version, "0.4.0")
        self.assertTrue((self.base / "current/it/sensor.py").is_file())
        status = update.status(self.base)
        self.assertEqual((status["current"], status["serial"]), ("0.4.0", 1))

    def queue_rows(self):
        db = sqlite3.connect(self.base / update.QUEUE)
        try:
            return db.execute("SELECT event_id, envelope, raw FROM queue ORDER BY pk").fetchall()
        finally:
            db.close()

    def fill_queue(self):
        (self.base / "data").mkdir(exist_ok=True)
        a = agent.Agent(str(self.base / update.QUEUE), "T1", "S1")
        a.emit("http_request", {"method": "GET", "path": "/"}, None)
        a.db.close()
        return self.queue_rows()

    def test_a_failed_update_goes_back_by_itself_and_keeps_the_queue(self):
        self.install(self.release("0.4.0"))
        before = self.fill_queue()
        broken = self.release("0.4.1", lambda src: (src / "it/sensor.py").write_text("def roto(:\n"))
        with self.assertRaises(release.ReleaseError) as e:
            self.install(broken)
        self.assertEqual(str(e.exception), "health_failed")
        self.assertEqual(update.status(self.base)["current"], "0.4.0")
        self.assertEqual((self.base / "current").resolve().name, "0.4.0")
        self.assertEqual(self.queue_rows(), before, "la cola sigue igual")
        status = update.status(self.base)
        self.assertEqual([h["result"] for h in status["history"]], ["instalada", "fallida"])
        self.assertEqual((status["failed"], status["history"][-1]["kept_health"]), ("0.4.1", "sana"))
        self.assertTrue((self.base / "trust/000001.json").is_file(), "claves públicas históricas")

    def rollback(self, to, trust=None, **kw):
        return update.rollback(self.base, to, self.root.public_key(), trust or self.trust, **kw)

    @staticmethod
    def schema(writes, reads):
        def edit(src):
            path = src / "it/agent.py"
            path.write_text(path.read_text().replace("QUEUE_SCHEMA = 1", f"QUEUE_SCHEMA = {writes}")
                            .replace("QUEUE_READS = (1, 1)", f"QUEUE_READS = {reads}"))
        return edit

    def test_a_queue_migration_goes_expand_then_write_so_the_previous_version_stays_a_rollback_target(self):
        self.install(self.release("0.4.0"))
        before = self.fill_queue()
        writes_2 = self.release("0.4.2", self.schema(2, (1, 2)))
        with self.assertRaises(release.ReleaseError) as e:
            self.install(writes_2)
        self.assertEqual(str(e.exception), "no_expand_step", "0.4.0 no sabría volver a leer la cola")
        self.install(self.release("0.4.1", self.schema(1, (1, 2))))      # expandir: lee 1 y 2, escribe 1
        self.assertEqual(self.rollback("0.4.0").version, "0.4.0")
        self.install(self.release("0.4.1", self.schema(1, (1, 2))))
        self.install(writes_2)
        db = sqlite3.connect(self.base / update.QUEUE)
        db.execute("PRAGMA user_version=2")       # lo que hace el agente de 0.4.2 al arrancar
        db.close()
        self.assertEqual(self.rollback("0.4.1").version, "0.4.1", "la expansión lee lo escrito por 0.4.2")
        with self.assertRaises(release.ReleaseError) as e:
            self.rollback("0.4.0")
        self.assertEqual(str(e.exception), "schema_incompatible", "antes de expandir no hay vuelta")
        self.assertEqual(self.queue_rows(), before, "ninguna operación toca la cola")

    def test_a_console_schema_change_also_needs_its_expand_step(self):
        def console(writes, reads):
            def edit(src):
                path = src / "it/store.py"
                path.write_text(path.read_text().replace("CONSOLE_SCHEMA = 1", f"CONSOLE_SCHEMA = {writes}")
                                .replace("CONSOLE_READS = (1, 1)", f"CONSOLE_READS = {reads}"))
            return edit
        self.install(self.release("0.4.0"))
        with self.assertRaises(release.ReleaseError) as e:
            self.install(self.release("0.4.2", console(2, (1, 2))))
        self.assertEqual(str(e.exception), "no_expand_step", "la consola de 0.4.0 no leería su base")
        self.install(self.release("0.4.1", console(1, (1, 2))))
        self.assertEqual(self.install(self.release("0.4.2", console(2, (1, 2)))).compat["console"],
                         {"writes": 2, "reads": [1, 2]})

    def test_rollback_only_goes_to_a_version_in_the_allowed_set(self):
        self.install(self.release("0.4.0"))
        before = self.fill_queue()
        self.install(self.release("0.4.1"))
        self.install(self.release("0.4.2"))
        vetoed = release.trust_update(self.root, self.trust, veto="0.4.1")
        for to, trust, reason in (("0.3.9", None, "not_installed"), ("../0.4.0", None, "bad_version"),
                                  ("0.4.1", vetoed, "vetoed")):
            with self.subTest(reason), self.assertRaises(release.ReleaseError) as e:
                self.rollback(to, trust)
            self.assertEqual(str(e.exception), reason)
        self.assertEqual(update.status(self.base)["current"], "0.4.2", "un rechazo no cambia nada")
        self.assertEqual(update.status(self.base)["serial"], 2, "el veto ya visto queda recordado")
        with self.assertRaises(release.ReleaseError) as e:
            self.rollback("0.4.1")
        self.assertEqual(str(e.exception), "stale_trust", "el documento anterior al veto no vale")
        (self.base / "releases/0.4.0/it/sensor.py").write_text("import os; os._exit(9)\n")   # tocado en disco
        self.assertEqual(self.rollback("0.4.0", vetoed).version, "0.4.0")
        self.assertEqual((self.base / "current/it/sensor.py").read_bytes(), (REPO / "it/sensor.py").read_bytes(),
                         "se vuelve a extraer del bundle verificado")
        self.assertEqual(self.queue_rows(), before)
        self.assertEqual(sorted(p.name for p in (self.base / "trust").iterdir()), ["000001.json", "000002.json"],
                         "claves públicas históricas")

    def test_a_version_past_its_end_of_support_is_neither_installed_nor_a_rollback_target(self):
        self.install(self.release("0.4.0"))
        self.install(self.release("0.4.1"))
        trust = release.trust_update(self.root, self.trust, eol=("0.4.0", "2026-12-31"))
        self.assertEqual(self.rollback("0.4.0", trust, today=date(2026, 12, 31)).version, "0.4.0")
        self.install(self.release("0.4.1"), trust, today=date(2026, 12, 31))
        with self.assertRaises(release.ReleaseError) as e:
            self.rollback("0.4.0", trust, today=date(2027, 1, 1))
        self.assertEqual(str(e.exception), "eol")
        with self.assertRaises(release.ReleaseError) as e:
            self.install(self.dist / "winnie-it-0.4.0.release.json", trust, today=date(2027, 1, 1))
        self.assertEqual(str(e.exception), "eol")
        self.assertEqual(update.status(self.base)["current"], "0.4.1")

    def test_retiring_a_sensor_removes_code_data_and_private_keys_but_keeps_the_public_record(self):
        self.install(self.release("0.4.0"))
        self.fill_queue()
        (self.base / "keys").mkdir()
        (self.base / "keys/sensor.key.pem").write_text("privada")
        with self.assertRaises(release.ReleaseError) as e:
            update.retire(self.base)
        self.assertEqual(str(e.exception), "queue_not_empty", "lo no enviado no se tira sin decirlo")
        self.assertTrue((self.base / "current").is_symlink())
        record = update.retire(self.base, discard_queue=True)
        self.assertEqual(record["discarded"], 1)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["retired.json", "state.json", "trust"])
        self.assertTrue(list((self.base / "trust").glob("*.json")), "claves públicas históricas")
        self.assertIsNone(update.status(self.base)["current"])
        with self.assertRaises(release.ReleaseError) as e:
            self.install(self.release("0.4.1"))
        self.assertEqual(str(e.exception), "retired")

    def test_the_command_line_installs_reports_and_refuses_with_a_reason(self):
        work = Path(tempfile.mkdtemp())

        def cli(script, *args):
            return subprocess.run([sys.executable, str(REPO / "it" / script), *args], cwd=work,
                                  capture_output=True, text=True)
        for name in ("raiz", "rel"):
            cli("release.py", "keygen", "--out", f"{name}.pem")
        cli("release.py", "delegate", "--root", "raiz.pem", "--trust", "trust.json", "--key", "rel.pub.pem",
            "--not-after", "2099-01-01")
        key = release._private(str(work / "rel.pem"))
        first, second = (release.build(source_tree(), v, "candidata", key, work / "dist").release
                         for v in ("0.4.0", "0.4.1"))
        common = ["--base", "inst", "--root", "raiz.pub.pem", "--trust", "trust.json"]
        self.assertEqual(cli("update.py", "install", *common, str(first)).stdout, "instalada 0.4.0\n")
        failed = cli("update.py", "install", *common, "--health-cmd", "false", str(second))
        self.assertEqual(failed.stderr.strip(), "rechazada: health_failed")
        status = json.loads(cli("update.py", "status", "--base", "inst").stdout)
        self.assertEqual((status["current"], status["history"][-1]["reason"]), ("0.4.0", "health-cmd exit 1"))
        cli("release.py", "veto", "--root", "raiz.pem", "--trust", "trust.json", "--version", "0.4.1")
        self.assertEqual(cli("update.py", "install", *common, str(second)).stderr.strip(), "rechazada: vetoed")


if __name__ == "__main__":
    unittest.main()
