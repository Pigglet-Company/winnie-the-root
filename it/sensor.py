#!/usr/bin/env python3
"""Sensor IT: supervisor de plugins aislados bajo el perfil aplicado (H02; diseño §9 «Salud y control»).

Cada plugin del catálogo corre en su propio proceso, con límites de memoria y descriptores, y sólo
habla con el supervisor por una tubería de líneas JSON. El supervisor es el único que escribe en la cola
del agente: aplica la cuota de eventos por segundo de cada plugin (lo que la excede se cuenta como
descartado, nunca corta el servicio), vigila el pulso de cada proceso (sin pulso: «sin_respuesta»),
reinicia el que muere con espera creciente y lleva la salud de cada plugin en el latido. Un plugin
bloqueado o caído no detiene a los demás. Qué corre y con qué puerto lo decide el perfil aplicado, y
cada registro nombra la revisión del perfil en provenance.config_ref.

    python3 it/sensor.py run --queue /var/lib/winnie/queue.db --tenant T1 --sensor S1 \\
        --collector https://colector:9443 --sensor-dir /etc/winnie/sensor --tls-cert c.pem --tls-key k.pem
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import IO, Any, Optional

import contract
import ot
import plugin as plugin_pkg
import profile

TICK_S = 0.5
UNRESPONSIVE_S = 2.0
MAX_BACKOFF_S = 30.0
MEM_LIMIT = 256 * 1024 * 1024
FD_LIMIT = 256
PARENTS_KEPT = 1024
MAX_LINE = 64 * 1024   # un registro del plugin nunca se acerca; una línea mayor es un plugin que no cumple
TLS_PLUGINS = {"http-basic-tls"}
log = logging.getLogger("winnie.it.sensor")


class Bucket:
    """Cubeta de testigos: `rate` registros por segundo con ráfaga de `rate`."""

    def __init__(self, rate: int, now=time.monotonic):
        self.rate, self.now = rate, now
        self.tokens, self.at = float(rate), now()

    def take(self) -> bool:
        t = self.now()
        self.tokens = min(self.rate, self.tokens + (t - self.at) * self.rate)
        self.at = t
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Plugin:
    """Un proceso de plugin y su estado visto por el supervisor."""

    def __init__(self, sup: Supervisor, name: str, conf: dict[str, Any],
                 package: Optional[plugin_pkg.Package] = None):
        self.sup, self.name, self.conf, self.package = sup, name, conf, package
        if package is None:   # plugin propio del núcleo
            self.kinds, self.rlimits, self.producer = contract.INTERACTION, (MEM_LIMIT, FD_LIMIT), None
        else:                 # paquete: sólo lo que declara, y cada registro nombra el paquete y su versión
            self.kinds, self.rlimits = package.kinds, package.rlimits
            self.producer = {"producer": f"plugin:{package.name}", "version": package.version}
        self.reason: Optional[str] = None
        self.proc: Optional[subprocess.Popen] = None
        self.state, self.restarts, self.last_tick = "arrancando", 0, 0.0
        self.stopping = threading.Event()
        self.spawn_lock = threading.Lock()   # stop() no puede colarse entre comprobar `stopping` y lanzar
        self.bucket = Bucket(conf["max_events_per_s"])
        self.parents: OrderedDict[str, Optional[str]] = OrderedDict()   # ref local -> event_id
        self.thread = threading.Thread(target=self.run, daemon=True, name=f"plugin-{name}")
        self.thread.start()

    def command(self) -> list[str]:
        """El plugin arranca tras un lanzador que fija sus límites y hace exec: nada corre en el hijo del
        supervisor (multihilo) entre fork y exec."""
        if self.package is not None:
            cmd = self.package.command(self.sup.host, self.conf["port"])
        else:
            cmd = [sys.executable, str(Path(__file__).resolve()), "plugin", "--name", self.name,
                   "--host", self.sup.host, "--port", str(self.conf["port"])]
            if self.name in TLS_PLUGINS:
                cmd += ["--tls-cert", self.sup.tls_cert or "", "--tls-key", self.sup.tls_key or ""]
        return [sys.executable, "-I", "-c", _LAUNCHER, *map(str, (*self.rlimits, STACK_LIMIT)), *cmd]

    def run(self) -> None:
        backoff = 0.5
        while not self.stopping.is_set():
            started = time.monotonic()
            with self.spawn_lock:
                if self.stopping.is_set():
                    break
                if self.package is not None:
                    try:
                        self.package.recheck()
                    except plugin_pkg.PluginError as e:   # cambiado en disco: no vuelve a arrancar
                        self.state, self.reason = "rechazado", str(e)
                        log.warning("plugin %s rechazado al rearrancar: %s", self.name, e)
                        return
                try:
                    self.proc = subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                 stderr=subprocess.DEVNULL, close_fds=True)
                except OSError:
                    self.proc = None
            if self.proc is None:
                self.state = "error"
                self.stopping.wait(backoff)
                continue
            self.pump(self.proc.stdout)
            self.proc.wait()
            self.proc.stdin.close()
            self.proc.stdout.close()
            if self.stopping.is_set():
                break
            self.restarts += 1
            self.state = "reiniciando"
            log.warning("plugin %s terminó (código %s); reinicio %d", self.name, self.proc.returncode, self.restarts)
            backoff = 0.5 if time.monotonic() - started > 60 else min(backoff * 2, MAX_BACKOFF_S)
            self.stopping.wait(backoff)

    def pump(self, out: IO[bytes]) -> None:
        while line := out.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                log.warning("plugin %s: línea de más de %d bytes; se reinicia", self.name, MAX_LINE)
                self.proc.kill()
                return
            try:
                msg = json.loads(line)
            except ValueError:
                continue   # un plugin no puede colar nada que no sea un mensaje bien formado
            if not isinstance(msg, dict):
                continue
            if msg.get("tick"):
                self.last_tick = time.monotonic()
                if self.state != "activo":
                    self.state = "activo"
            elif "kind" in msg:
                self.record(msg)

    def record(self, msg: dict[str, Any]) -> None:
        if msg["kind"] not in self.kinds:   # latidos, configuración y gestión son del supervisor; y sólo lo declarado
            log.warning("plugin %s: tipo %r no permitido a un plugin", self.name, msg["kind"])
            self.sup.agent.discard()
            return
        ref, parent, session, data = msg.get("ref"), msg.get("parent"), msg.get("session"), msg.get("data") or {}
        if not all(v is None or isinstance(v, str) for v in (ref, parent, session)) \
                or contract.payload_problems(msg["kind"], data):   # sólo los campos del esquema de su tipo
            log.warning("plugin %s: registro %r fuera de esquema", self.name, msg["kind"])
            self.sup.agent.discard()
            return
        if parent is not None:
            parent = self.parents.get(parent)
            if parent is None:   # el padre no entró (cuota): el hijo tampoco, y se cuenta
                self.sup.agent.discard()
                return
        if not self.bucket.take():
            self.sup.agent.discard()
            return
        event_id = self.sup.agent.emit(msg["kind"], data, session, parent, producer=self.producer)
        if ref is not None and event_id is not None:
            self.parents[ref] = event_id
            while len(self.parents) > PARENTS_KEPT:
                self.parents.popitem(last=False)

    def stop(self) -> None:
        with self.spawn_lock:
            self.stopping.set()
            proc = self.proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(2)
            except subprocess.TimeoutExpired:
                proc.kill()   # también vale para un proceso detenido (SIGSTOP)
                proc.wait()
        self.thread.join(5)

    def status(self) -> dict[str, Any]:
        state = self.state
        if state == "activo" and time.monotonic() - self.last_tick > UNRESPONSIVE_S:
            state = "sin_respuesta"
        out = {"state": state, "pid": self.proc.pid if self.proc else None, "restarts": self.restarts,
               "port": self.conf["port"]}
        return out | {"reason": self.reason} if self.reason else out


class Supervisor:
    def __init__(self, agent: Any, host: str = "127.0.0.1", tls_cert: Optional[str] = None,
                 tls_key: Optional[str] = None, manifest: Optional[dict[str, Any]] = None,
                 plugins: Optional[plugin_pkg.Loaded] = None, ot_gate: Optional[ot.Gate] = None):
        self.agent, self.host, self.tls_cert, self.tls_key = agent, host, tls_cert, tls_key
        self.ot_gate = ot_gate or ot.Gate.closed(agent.sensor_id)
        self.closed: dict[str, str] = {}   # plugins del perfil industrial que la puerta OT no deja abrir
        plugins = plugins or plugin_pkg.Loaded([], {})
        self.rejected = dict(plugins.rejected)
        self.packages = {p.name: p for p in plugins.packages}
        self.manifest = plugin_pkg.extend(manifest or profile.load_manifest(), plugins.packages)
        self.plugins: dict[str, Plugin] = {}
        self.lock = threading.Lock()
        agent.health = self.health

    def effective(self, plugins: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """Configuración completa de cada plugin: lo del perfil sobre los valores por defecto del catálogo."""
        out = {}
        for name, spec in self.manifest["plugins"].items():
            defaults = {k: f.get("default") for k, f in spec["fields"].items()}
            out[name] = defaults | (plugins.get(name) or {})
        return out

    def apply(self, doc: dict[str, Any]) -> None:
        """Arranca, para o reinicia plugins según el perfil aplicado (`document` verificado por profile.Applier)."""
        plugins = doc.get("plugins") or {}
        ref = f"profile-r{doc['revision']}-{hashlib.sha256(profile.canonical(plugins)).hexdigest()[:12]}"
        with self.lock:
            self.agent.producer = {**self.agent.producer, "config_ref": ref}
            self.agent.emit("config.change", {"revision": doc["revision"], "config_ref": ref}, None)
            self.closed.clear()
            for name, conf in self.effective(plugins).items():
                if conf["enabled"] and self._close_if_refused(name):
                    continue
                current = self.plugins.get(name)
                if current is not None and current.conf == conf:
                    continue
                if current is not None:
                    current.stop()
                    del self.plugins[name]
                if conf["enabled"]:
                    self.plugins[name] = Plugin(self, name, conf, self.packages.get(name))

    def _close_if_refused(self, name: str) -> bool:
        """Puerta OT antes de lanzar: un plugin industrial sin expediente de emplazamiento válido se para (si
        estaba en marcha), queda rechazado y no abre su puerto, aunque lo active un perfil firmado por gestión.
        Devuelve si lo cerró. Con el lock tomado."""
        if not profile.is_industrial(self.manifest["plugins"][name]):
            return False
        why = self.ot_gate.refusal()
        if why is None:
            return False
        if name in self.plugins:
            self.plugins.pop(name).stop()
        self.closed[name] = why
        log.warning("plugin %s del perfil industrial rechazado: %s", name, why)
        return True

    def enforce(self) -> None:
        """Vuelve a pasar la puerta OT por los plugins industriales en marcha, en cada ciclo del sensor: al
        cerrarse la ventana de cambio se paran sin esperar a un perfil nuevo. No arranca los que estaban cerrados:
        eso lo hace el siguiente perfil aplicado."""
        with self.lock:
            for name in list(self.plugins):
                self._close_if_refused(name)

    def status(self) -> dict[str, dict[str, Any]]:
        out = {name: {"state": "desactivado", "pid": None, "restarts": 0, "port": None}
               for name in self.manifest["plugins"]}
        # Rechazados (nunca se lanzan: su puerto no llega a abrirse) y cerrados por la puerta OT. Con
        # `name_taken` la fila es la del plugin propio, que sigue siendo suyo.
        rejected = {n: why for n, why in self.rejected.items() if n not in out}
        for name, why in {**rejected, **self.closed}.items():
            out[name] = {"state": "rechazado", "reason": why, "pid": None, "restarts": 0, "port": None}
        for name, p in list(self.plugins.items()):
            out[name] = p.status()
        return out

    def health(self) -> dict[str, dict[str, Any]]:
        return {name: {k: s[k] for k in ("state", "restarts", "reason") if k in s} for name, s in self.status().items()}

    def stop(self) -> None:
        with self.lock:
            for p in self.plugins.values():
                p.stop()
            self.plugins.clear()


# -- lado plugin: proceso aislado que sólo escribe líneas JSON en su salida -------------------------
# Lanzador: `-c LAUNCHER memoria descriptores pila programa args…` fija los límites y hace exec del plugin,
# propio o de un paquete. Sólo usa la biblioteca estándar. La pila es fija para todo plugin (no la declara el
# paquete): glibc reserva a cada hilo la pila de RLIMIT_STACK (8 MB por defecto), que cuenta contra RLIMIT_AS;
# con un hilo por conexión, unas pocas conexiones agotaban el límite de memoria y el hilo nuevo no arrancaba
# (conexión cerrada sin saludo). 2 MB acotan también la recursión del hilo principal del plugin.
STACK_LIMIT = 2 * 1024 * 1024
_LAUNCHER = """import os, resource, sys
for res, arg in ((resource.RLIMIT_AS, 1), (resource.RLIMIT_NOFILE, 2), (resource.RLIMIT_STACK, 3)):
    value = int(sys.argv[arg])
    soft, hard = resource.getrlimit(res)
    resource.setrlimit(res, (value if hard == resource.RLIM_INFINITY else min(value, hard), hard))
os.execv(sys.argv[4], sys.argv[4:])
"""


def plugin_main(a: argparse.Namespace) -> None:
    import listener
    out_lock = threading.Lock()

    def send(msg: dict[str, Any]) -> None:
        line = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        with out_lock:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    def emit(kind: str, data: dict[str, Any], session: Optional[str], parent: Optional[str] = None) -> str:
        ref = str(uuid.uuid4())
        send({"kind": kind, "data": data, "session": session, "parent": parent, "ref": ref})
        return ref

    def pulse() -> None:
        while True:
            send({"tick": 1})
            time.sleep(TICK_S)

    def orphan_guard() -> None:   # sin supervisor (stdin cerrado), el plugin no sigue solo
        sys.stdin.buffer.read()
        os._exit(0)

    tls = listener.tls_context(a.tls_cert, a.tls_key) if a.tls_cert else None
    srv = listener.serve(a.host, a.port, emit, tls)
    threading.Thread(target=pulse, daemon=True).start()
    threading.Thread(target=orphan_guard, daemon=True).start()
    try:
        srv.serve_forever()
    except BrokenPipeError:
        os._exit(0)


def run_main(a: argparse.Namespace, ap: argparse.ArgumentParser) -> None:
    from agent import Agent, on_encrypted_volume
    if not (a.allow_unencrypted_queue or on_encrypted_volume(a.queue)):
        ap.error(f"la cola {a.queue} no está en un volumen cifrado (dm-crypt)")
    external = plugin_pkg.from_args(a, ap)
    if a.host not in ("127.0.0.1", "::1") and not (a.tls_cert and a.tls_key):
        ap.error("fuera de loopback el sensor exige --tls-cert y --tls-key para el plugin TLS")
    import enroll
    agent = Agent(a.queue, tenant_id=a.tenant, sensor_id=a.sensor)
    agent.start_heartbeat()
    agent.start_delivery(enroll.sender(a.collector, a.sensor_dir))
    management_key = enroll.profile_key(Path(a.sensor_dir))
    sup = Supervisor(agent, a.host, a.tls_cert, a.tls_key, plugins=external,
                     ot_gate=ot.from_args(a, a.sensor, management_key, ap))
    applier = profile.Applier(Path(a.sensor_dir), a.tenant, a.sensor, management_key, sup.manifest)
    if applier.applied():
        sup.apply(applier.applied())
    while True:
        try:
            state, rev = enroll.sync_profile(a.collector, Path(a.sensor_dir), applier)
            if state == "applied":
                sup.apply(applier.applied())
                log.info("perfil r%s aplicado", rev)
            elif state == "error":
                log.warning("perfil r%s rechazado", rev)
        except enroll.DeliveryError as e:
            log.warning("sin buzón: %s", e)
        sup.enforce()
        time.sleep(a.poll_s)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plugin", help="(interno) un plugin aislado; lo lanza el supervisor")
    p.add_argument("--name", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    r = sub.add_parser("run", help="supervisor: perfil del buzón, plugins aislados, cola y entrega")
    r.add_argument("--queue", required=True)
    r.add_argument("--tenant", required=True)
    r.add_argument("--sensor", required=True)
    r.add_argument("--collector", required=True)
    r.add_argument("--sensor-dir", required=True)
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--tls-cert")
    r.add_argument("--tls-key")
    plugin_pkg.add_arguments(r)
    ot.add_arguments(r)
    r.add_argument("--poll-s", type=float, default=30.0)
    r.add_argument("--allow-unencrypted-queue", action="store_true")
    a = ap.parse_args()
    if a.cmd == "plugin":
        plugin_main(a)
    else:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
        run_main(a, ap)


if __name__ == "__main__":
    main()
