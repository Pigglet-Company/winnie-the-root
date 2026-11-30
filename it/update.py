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
import hashlib
import json
import os
import shlex
import shutil
import sqlite3
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import agent
import release
from release import ReleaseError

STATE = "state.json"
QUEUE = "data/queue.db"
RETIRED = "retired.json"
HEALTH_TIMEOUT_S = 60
# Comprobación de salud por defecto: la versión en servicio arranca su código (sensor, agente, perfiles, plugins)
# en un intérprete aislado y comprueba que sabe leer la cola que hay en disco. La instalación real añade la suya
# (reiniciar la unidad y esperar el latido) con --health-cmd.
_PROBE = ("import sys; sys.path.insert(0, sys.argv[1]); import sensor, agent, plugin, profile; "
          "sys.exit(0 if agent.can_read(agent.queue_schema(sys.argv[2])) else 3)")
Health = Callable[[Path], Optional[str]]


def probe(base: Path) -> Optional[str]:
    """Motivo por el que la versión en servicio no está sana, o None."""
    code = Path(base) / "current" / "it"
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _PROBE, str(code), str(Path(base) / QUEUE)],
                           capture_output=True, timeout=HEALTH_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return "timeout"
    return None if r.returncode == 0 else f"exit {r.returncode}"


def command_health(cmd: list[str]) -> Health:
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
    state = json.loads(path.read_text()) if path.exists() else {}
    return {"current": None, "since": None, "failed": None, "serial": 0, "compat": {}, "history": [], **state}


def _save(base: Path, state: dict[str, Any]) -> None:
    tmp = Path(base) / (STATE + ".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n")
    os.replace(tmp, Path(base) / STATE)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _place(base: Path, version: str, data: bytes) -> None:
    """Extrae de nuevo, desde los bytes ya verificados, sólo ficheros regulares bajo el prefijo del bundle: lo
    que haya en releases/<versión> (quizá tocado en disco) se sustituye y nunca se ejecuta sin verificar."""
    prefix, releases = f"{release.NAME}-{version}/", base / "releases"
    new, old, target = releases / f".{version}.new", releases / f".{version}.old", releases / version
    for leftover in (new, old):
        shutil.rmtree(leftover, ignore_errors=True)
    new.mkdir(parents=True)
    for name, content in release.read_bundle(data).items():
        rel = Path(name[len(prefix):]) if name.startswith(prefix) else None
        if rel is None or not rel.parts or rel.is_absolute() or ".." in rel.parts:
            raise ReleaseError("bad_bundle")
        (new / rel).parent.mkdir(parents=True, exist_ok=True)
        (new / rel).write_bytes(content)
    if target.exists():
        os.replace(target, old)
    os.replace(new, target)
    shutil.rmtree(old, ignore_errors=True)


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
    doc = release.open_trust(trust, root, state["serial"], today)
    history = base / "trust"
    history.mkdir(parents=True, exist_ok=True)
    kept = history / f"{doc['serial']:06d}.json"
    if not kept.exists():
        kept.write_text(json.dumps(trust, indent=2, sort_keys=True) + "\n")
    if doc["serial"] > state["serial"]:
        state["serial"] = doc["serial"]
        _save(base, state)


def _verified_bytes(ok: release.Verified) -> bytes:
    """El bundle se lee una sola vez y se compara con el digest firmado: lo que se extrae es lo verificado."""
    data = ok.bundle.read_bytes()
    if hashlib.sha256(data).hexdigest() != ok.bundle_sha256:
        raise ReleaseError("bundle_mismatch")
    return data


def _readable(ok: release.Verified, base: Path) -> None:
    """La versión debe saber leer la cola que hay en disco."""
    if not agent.can_read(agent.queue_schema(base / QUEUE), ok.compat["queue"]["reads"]):
        raise ReleaseError("schema_incompatible")


def _not_retired(base: Path) -> None:
    if (base / RETIRED).exists():
        raise ReleaseError("retired")


def install(path: Path, root: Ed25519PublicKey, trust: dict[str, Any], base: Path,
            today: Optional[date] = None, health: Health = probe) -> release.Verified:
    """Verifica, guarda y pone en servicio una versión; si no queda sana vuelve a la anterior y lo registra."""
    base, path, today = Path(base), Path(path), today or date.today()
    base.mkdir(parents=True, exist_ok=True)
    _not_retired(base)
    state = status(base)
    _see_trust(base, state, root, trust, today)
    found = release.verify(path, root, trust, state["serial"], today)
    staged = base / "signed" / ".incoming"           # se verifica la copia que se guarda, no el original
    shutil.rmtree(staged, ignore_errors=True)
    staged.mkdir(parents=True)
    shutil.copyfile(path, staged / path.name)
    shutil.copyfile(found.bundle, staged / found.bundle.name)
    ok = release.verify(staged / path.name, root, trust, state["serial"], today)
    data = _verified_bytes(ok)
    _readable(ok, base)
    current = state["compat"].get(state["current"]) if state["current"] else None
    if current and any(not agent.can_read(ok.compat[k]["writes"], current.get(k, {"reads": [1, 1]})["reads"])
                       for k in release.COMPAT_KINDS):
        raise ReleaseError("no_expand_step")      # la versión en servicio no podría volver a leer sus datos
    signed = base / "signed" / ok.version
    shutil.rmtree(signed, ignore_errors=True)
    os.replace(staged, signed)
    return _put_in_service(base, state, ok._replace(bundle=signed / ok.bundle.name), data, health, "instalada")


def rollback(base: Path, to: str, root: Ed25519PublicKey, trust: dict[str, Any], today: Optional[date] = None,
             health: Health = probe) -> release.Verified:
    """Reversión a una versión del conjunto permitido: ya instalada, re-verificada con la confianza vigente (no
    vetada ni fuera de soporte, firma y delegación válidas) y capaz de leer la cola que hay en disco."""
    base, today = Path(base), today or date.today()
    if not release.VERSION.match(to):
        raise ReleaseError("bad_version")
    _not_retired(base)
    state = status(base)
    _see_trust(base, state, root, trust, today)
    statements = sorted((base / "signed" / to).glob("*" + release.RELEASE_SUFFIX))
    if not statements:
        raise ReleaseError("not_installed")
    ok = release.verify(statements[0], root, trust, state["serial"], today)
    if ok.version != to:
        raise ReleaseError("bad_statement")
    data = _verified_bytes(ok)
    _readable(ok, base)
    return _put_in_service(base, state, ok, data, health, "revertida")


def _put_in_service(base: Path, state: dict[str, Any], ok: release.Verified, data: bytes, health: Health,
                    result: str) -> release.Verified:
    previous = state["current"]
    _place(base, ok.version, data)
    _switch(base, ok.version)
    reason = health(base)
    if reason:
        # Update fallido: vuelve a la anterior, que sabe leer la cola (se exige al instalar), y comprueba que
        # vuelve a estar sana; si no, queda registrado para el operador.
        _switch(base, previous)
        back = health(base) if previous else None
        state["failed"] = ok.version
        state["history"].append({"version": ok.version, "result": "fallida", "reason": reason, "at": _now(),
                                 "kept": previous, "kept_health": back or "sana"})
        _save(base, state)
        raise ReleaseError("health_failed")
    state.update(current=ok.version, since=_now(), failed=None)
    state["compat"][ok.version] = ok.compat
    state["history"].append({"version": ok.version, "result": result, "at": _now()})
    _save(base, state)
    return ok


def _undelivered(base: Path) -> tuple[int, int]:
    """(pendientes de entregar, retenidas tras un rechazo o conflicto)."""
    path = base / QUEUE
    if not path.exists():
        return 0, 0
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return db.execute("""SELECT count(*) FILTER (WHERE status='queued'),
                                    count(*) FILTER (WHERE status<>'queued') FROM queue""").fetchone()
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
    """Retirada del sensor: borra código, cola y claves privadas; conserva el estado, los documentos de confianza
    (claves públicas históricas) y deja constancia. Lo no entregado sólo se descarta si se pide. Revocar el
    certificado del sensor es del operador en el colector (`collector.py revoke`)."""
    base = Path(base)
    pending, held = _undelivered(base)
    if pending and not discard_queue:
        raise ReleaseError("queue_not_empty")
    state = status(base)
    record = {"retired_at": _now(), "last_version": state["current"], "discarded": pending, "held": held,
              "trust_serial": state["serial"], "pending": "revocar el certificado del sensor en el colector",
              "complete": False}
    # Primero la constancia: si se corta a medias, la instalación ya no acepta nada y se puede repetir.
    (base / RETIRED).write_text(json.dumps(record, indent=2) + "\n")
    _switch(base, None)
    for name in ("keys", "data"):
        if (base / name).exists():
            _shred(base / name)
    for name in ("releases", "signed"):
        shutil.rmtree(base / name, ignore_errors=True)
    record["complete"] = True
    (base / RETIRED).write_text(json.dumps(record, indent=2) + "\n")
    state.update(current=None, since=None)
    state["history"].append({"version": record["last_version"], "result": "retirada", "at": record["retired_at"]})
    _save(base, state)
    return record


def next_step(plan: dict[str, Any], reports: dict[str, dict[str, Any]], now: datetime) -> dict[str, Any]:
    """Siguiente paso de un despliegue por anillos.

    El primer anillo es el canario y debe tener un sensor de cada zona del plan. `reports` lleva por sensor lo
    que su `update.py status` declara (versión en servicio, desde cuándo y la última que falló) y si la consola
    lo ve sano. Un anillo sólo empieza cuando el anterior está entero en la versión, sano y con el rodaje
    cumplido; un sensor sin informe, enfermo o cuyo update falló detiene el despliegue."""
    rings, zones = plan["rings"], plan.get("zones", {})
    if not rings or any(not ring["sensors"] for ring in rings):
        raise ReleaseError("bad_plan")
    missing = sorted(set(zones.values()) - {zones.get(s) for s in rings[0]["sensors"]})
    if missing:
        raise ReleaseError(f"canary_missing_zone:{missing[0]}")
    soak = timedelta(minutes=plan["soak_minutes"])
    for ring in rings:
        sensors = ring["sensors"]
        stopped = [s for s in sensors if s not in reports or reports[s].get("failed") == plan["version"] or
                   (reports[s]["version"] == plan["version"] and not reports[s]["healthy"])]
        if stopped:
            return {"action": "halt", "ring": ring["name"], "sensors": stopped}
        pending = [s for s in sensors if reports[s]["version"] != plan["version"]]
        if pending:
            return {"action": "update", "ring": ring["name"], "sensors": pending}
        until = max(datetime.fromisoformat(reports[s]["since"]) for s in sensors) + soak
        if now < until:
            return {"action": "wait", "ring": ring["name"], "until": until.isoformat()}
    return {"action": "done"}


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
            root, trust = release.load_public(a.root), json.loads(Path(a.trust).read_text())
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
