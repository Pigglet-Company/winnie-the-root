#!/usr/bin/env python3
"""Actualización de una instalación IT (H04c; diseño §12 «Operación de release», OPS-UPD-001).

Una instalación es un directorio base:
  releases/<versión>/   cada bundle verificado, extraído tal cual, con su declaración firmada;
  current               enlace a la versión en servicio (se cambia de forma atómica);
  data/queue.db         la cola del agente: ninguna actualización ni reversión la toca;
  trust/                cada documento de confianza aceptado (claves públicas históricas);
  state.json            versión en servicio, mayor número de serie visto e historial.

    python3 it/update.py install --base /opt/winnie --root raiz.pub.pem --trust trust.json winnie-it-0.4.1.release.json
    python3 it/update.py rollback --base /opt/winnie --root raiz.pub.pem --trust trust.json --to 0.4.0
    python3 it/update.py status --base /opt/winnie
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import sqlite3
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import agent
import release
from release import ReleaseError

STATE = "state.json"
QUEUE = "data/queue.db"
RETIRED = "retired.json"
HEALTH_TIMEOUT_S = 60
# Comprobación de salud por defecto: la versión nueva arranca su código (sensor, agente, perfiles, plugins) en un
# intérprete aislado y abre en sólo lectura la cola que hay en disco. La instalación real añade la suya
# (reiniciar la unidad y esperar el latido) con --health-cmd.
_PROBE = (
    "import sys; sys.path.insert(0, sys.argv[1]); import sensor, agent, plugin, profile; "
    "s = agent.queue_schema(sys.argv[2]); lo, hi = agent.QUEUE_READS; "
    "sys.exit(0 if s == 0 or lo <= s <= hi else 3)")


def probe(base: Path) -> Optional[str]:
    """Motivo por el que la versión en servicio no está sana, o None."""
    code = Path(base) / "current" / "it"
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _PROBE, str(code), str(Path(base) / QUEUE)],
                           capture_output=True, timeout=HEALTH_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return "timeout"
    return None if r.returncode == 0 else f"exit {r.returncode}"


def command_health(cmd: list[str]) -> Callable[[Path], Optional[str]]:
    """Comprobación del operador tras la por defecto: debe salir con 0 si el servicio quedó sano."""
    def check(base: Path) -> Optional[str]:
        reason = probe(base)
        if reason:
            return reason
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=HEALTH_TIMEOUT_S, env={**os.environ,
                               "WINNIE_BASE": str(base)})
        except (OSError, subprocess.TimeoutExpired) as e:
            return type(e).__name__
        return None if r.returncode == 0 else f"health-cmd exit {r.returncode}"
    return check


def status(base: Path) -> dict[str, Any]:
    path = Path(base) / STATE
    return json.loads(path.read_text()) if path.exists() else {"current": None, "serial": 0, "history": []}


def _save(base: Path, state: dict[str, Any]) -> None:
    tmp = Path(base) / (STATE + ".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n")
    os.replace(tmp, Path(base) / STATE)


def _extract(bundle: Path, prefix: str, target: Path) -> None:
    """Extrae sólo ficheros regulares bajo el prefijo del bundle, sin rutas que escapen."""
    tmp = target.with_name(target.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    for name, data in release.read_bundle(bundle.read_bytes()).items():
        rel = Path(name).relative_to(prefix) if name.startswith(prefix + "/") else None
        if rel is None or rel.is_absolute() or ".." in rel.parts:
            raise ReleaseError("bad_bundle")
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_bytes(data)
    os.replace(tmp, target)


def _switch(base: Path, version: Optional[str]) -> None:
    link, tmp = base / "current", base / "current.tmp"
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    if version is None:
        if link.is_symlink():
            link.unlink()
        return
    tmp.symlink_to(Path("releases") / version)
    os.replace(tmp, link)


def _see_trust(base: Path, state: dict[str, Any], root: Ed25519PublicKey, trust: dict[str, Any],
               today: date) -> None:
    """Acepta un documento de confianza no anterior al ya visto, lo archiva (claves públicas históricas) y
    recuerda su número de serie aunque luego la operación se rechace: un veto visto no se olvida."""
    doc = release._trust(trust, root, state["serial"], today)
    history = base / "trust"
    history.mkdir(parents=True, exist_ok=True)
    kept = history / f"{doc['serial']:06d}.json"
    if not kept.exists():
        kept.write_text(json.dumps(trust, indent=2, sort_keys=True) + "\n")
    if doc["serial"] > state["serial"]:
        state["serial"] = doc["serial"]
        _save(base, state)


def _readable(ok: release.Verified, base: Path) -> None:
    """La versión debe saber leer la cola que hay en disco (expandir → leer ambas → contraer)."""
    found = agent.queue_schema(base / QUEUE)
    lo, hi = ok.compat.get("queue", {}).get("reads", (0, -1))
    if found and not lo <= found <= hi:
        raise ReleaseError("schema_incompatible")


def _not_retired(base: Path) -> None:
    if (base / RETIRED).exists():
        raise ReleaseError("retired")


def install(path: Path, root: Ed25519PublicKey, trust: dict[str, Any], base: Path,
            today: Optional[date] = None, health: Callable[[Path], Optional[str]] = probe) -> release.Verified:
    """Verifica, extrae y pone en servicio una versión; si no queda sana vuelve a la anterior y lo registra."""
    base, path, today = Path(base), Path(path), today or date.today()
    base.mkdir(parents=True, exist_ok=True)
    _not_retired(base)
    state = status(base)
    _see_trust(base, state, root, trust, today)
    ok = release.verify(path, root, trust, state["serial"], today)
    _readable(ok, base)
    target, signed = base / "releases" / ok.version, base / "signed" / ok.version
    if not target.exists():
        signed.mkdir(parents=True, exist_ok=True)       # declaración y bundle firmados, para re-verificar
        shutil.copyfile(path, signed / path.name)
        shutil.copyfile(ok.bundle, signed / ok.bundle.name)
        _extract(ok.bundle, f"{release.NAME}-{ok.version}", target)
    return _put_in_service(base, state, ok, health, "instalada")


def rollback(base: Path, to: str, root: Ed25519PublicKey, trust: dict[str, Any], today: Optional[date] = None,
             health: Callable[[Path], Optional[str]] = probe) -> release.Verified:
    """Vuelve a una versión del conjunto permitido: ya instalada, re-verificada con la confianza vigente (no
    vetada, firma y delegación válidas) y capaz de leer la cola que hay en disco."""
    base, today = Path(base), today or date.today()
    _not_retired(base)
    state = status(base)
    _see_trust(base, state, root, trust, today)
    signed = base / "signed" / to
    statements = sorted(signed.glob("*" + release.RELEASE_SUFFIX)) if (base / "releases" / to).is_dir() else []
    if not statements:
        raise ReleaseError("not_installed")
    ok = release.verify(statements[0], root, trust, state["serial"], today)
    _readable(ok, base)
    return _put_in_service(base, state, ok, health, "revertida")


def _put_in_service(base: Path, state: dict[str, Any], ok: release.Verified,
                    health: Callable[[Path], Optional[str]], result: str) -> release.Verified:
    previous = state["current"]
    _switch(base, ok.version)
    reason = health(base)
    if reason:
        _switch(base, previous)
        state["history"].append({"version": ok.version, "result": "fallida", "reason": reason, "at": _now(),
                                 "kept": previous})
        _save(base, state)
        raise ReleaseError("health_failed")
    state.update(current=ok.version, since=_now())
    state["history"].append({"version": ok.version, "result": result, "at": _now()})
    _save(base, state)
    return ok


def _undelivered(base: Path) -> int:
    path = base / QUEUE
    if not path.exists():
        return 0
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return db.execute("SELECT count(*) FROM queue").fetchone()[0]
    finally:
        db.close()


def _shred(path: Path) -> None:
    """Sobrescribe y borra: en disco sin cifrar reduce lo recuperable, no lo garantiza (SSD, copias)."""
    for f in sorted(path.rglob("*")) if path.is_dir() else [path]:
        if f.is_file() and not f.is_symlink():
            with open(f, "r+b") as h:
                h.write(b"\0" * f.stat().st_size)
                h.flush()
                os.fsync(h.fileno())
    shutil.rmtree(path) if path.is_dir() else path.unlink()


def retire(base: Path, discard_queue: bool = False) -> dict[str, Any]:
    """Retira la instalación: borra código, cola y claves privadas; conserva el estado, los documentos de
    confianza (claves públicas históricas) y deja constancia. Lo no entregado sólo se descarta si se pide.
    Revocar el certificado del sensor es del operador en el colector (`collector.py revoke`)."""
    base = Path(base)
    pending = _undelivered(base)
    if pending and not discard_queue:
        raise ReleaseError("queue_not_empty")
    state = status(base)
    _switch(base, None)
    for name in ("keys", "data"):
        if (base / name).exists():
            _shred(base / name)
    for name in ("releases", "signed"):
        shutil.rmtree(base / name, ignore_errors=True)
    record = {"retired_at": _now(), "last_version": state["current"], "discarded": pending,
              "trust_serial": state["serial"], "pending": "revocar el certificado del sensor en el colector"}
    (base / RETIRED).write_text(json.dumps(record, indent=2) + "\n")
    state.update(current=None)
    state["history"].append({"version": record["last_version"], "result": "retirada", "at": record["retired_at"]})
    _save(base, state)
    return record


def next_step(plan: dict[str, Any], reports: dict[str, dict[str, Any]], now: datetime) -> dict[str, Any]:
    """Siguiente paso de un despliegue por anillos (el primero es el canario de la zona).

    `reports` lleva por sensor lo que su `update.py status` declara (versión en servicio y desde cuándo) y si
    la consola lo ve sano (latido al día y sin fallos). Un anillo sólo empieza cuando el anterior está entero
    en la versión, sano y con el rodaje cumplido; un sensor sin informe o enfermo detiene el despliegue."""
    soak = timedelta(minutes=plan["soak_minutes"])
    for ring in plan["rings"]:
        sensors = ring["sensors"]
        unknown = [s for s in sensors if s not in reports]
        sick = [s for s in sensors if s in reports and reports[s]["version"] == plan["version"]
                and not reports[s]["healthy"]]
        if unknown or sick:
            return {"action": "halt", "ring": ring["name"], "sensors": unknown + sick}
        pending = [s for s in sensors if reports[s]["version"] != plan["version"]]
        if pending:
            return {"action": "update", "ring": ring["name"], "sensors": pending}
        until = max(datetime.fromisoformat(reports[s]["since"]) for s in sensors) + soak
        if now < until:
            return {"action": "wait", "ring": ring["name"], "until": until.isoformat()}
    return {"action": "done"}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("install", "rollback"):
        c = sub.add_parser(name)
        c.add_argument("--base", required=True)
        c.add_argument("--root", required=True, help="clave pública raíz")
        c.add_argument("--trust", required=True)
        c.add_argument("--health-cmd", help="comprobación adicional del operador (sale con 0 si quedó sano)")
        if name == "rollback":
            c.add_argument("--to", required=True, help="versión ya instalada")
        else:
            c.add_argument("release", help="declaración firmada (.release.json) junto a su bundle")
    st = sub.add_parser("status")
    st.add_argument("--base", required=True)
    r = sub.add_parser("retire")
    r.add_argument("--base", required=True)
    r.add_argument("--discard-queue", action="store_true", help="descarta lo que la cola aún no ha entregado")
    n = sub.add_parser("next", help="siguiente paso del despliegue por anillos")
    n.add_argument("--plan", required=True, help="JSON: version, soak_minutes, rings[{name, sensors}]")
    n.add_argument("--reports", required=True, help="JSON: {sensor: {version, healthy, since}}")
    a = ap.parse_args()
    try:
        if a.cmd in ("install", "rollback"):
            root, trust = release._public(a.root), json.loads(Path(a.trust).read_text())
            health = command_health(shlex.split(a.health_cmd)) if a.health_cmd else probe
            ok = (install(Path(a.release), root, trust, Path(a.base), health=health) if a.cmd == "install" else
                  rollback(Path(a.base), a.to, root, trust, health=health))
            print(f"{'instalada' if a.cmd == 'install' else 'revertida'} {ok.version}")
        elif a.cmd == "status":
            print(json.dumps(status(Path(a.base)), indent=2))
        elif a.cmd == "retire":
            print(json.dumps(retire(Path(a.base), a.discard_queue), indent=2))
        else:
            step = next_step(json.loads(Path(a.plan).read_text()), json.loads(Path(a.reports).read_text()),
                             datetime.now(timezone.utc))
            print(json.dumps(step))
    except ReleaseError as e:
        sys.exit(f"rechazada: {e}")


if __name__ == "__main__":
    main()
