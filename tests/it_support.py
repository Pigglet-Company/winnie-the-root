"""Apoyo de pruebas del piloto IT: PostgreSQL temporal y rutas. No es un módulo de pruebas."""
from __future__ import annotations

import atexit
import glob
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "it"))

_dsn: str | None = None


def _pg_bin() -> str | None:
    if shutil.which("initdb"):
        return str(Path(shutil.which("initdb")).parent)
    found = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"))
    return str(Path(found[-1]).parent) if found else None


def pg_dsn() -> str | None:
    """DSN de un PostgreSQL de prueba: WINNIE_TEST_PG, o un clúster temporal por socket Unix."""
    global _dsn
    if _dsn or os.environ.get("WINNIE_TEST_PG"):
        return _dsn or os.environ["WINNIE_TEST_PG"]
    try:
        import psycopg  # noqa: F401
    except ImportError:
        return None
    bin_ = _pg_bin()
    if not bin_:
        return None
    d = tempfile.mkdtemp(prefix="winnie-pg-")
    data, sock = f"{d}/data", f"{d}/sock"
    os.mkdir(sock)
    subprocess.run([f"{bin_}/initdb", "-D", data, "-U", "winnie", "--auth=trust", "-E", "UTF8"],
                   check=True, capture_output=True)
    subprocess.run([f"{bin_}/pg_ctl", "-D", data, "-l", f"{d}/log", "-w", "-o",
                    f"-k {sock} -c listen_addresses='' -c fsync=off", "start"], check=True, capture_output=True)
    atexit.register(lambda: (subprocess.run([f"{bin_}/pg_ctl", "-D", data, "-m", "immediate", "stop"],
                                            capture_output=True), shutil.rmtree(d, ignore_errors=True)))
    _dsn = f"host={sock} user=winnie dbname=postgres"
    return _dsn


def fresh_db() -> str | None:
    """Base vacía nueva dentro del clúster de prueba."""
    base = pg_dsn()
    if base is None:
        return None
    import uuid
    import psycopg
    name = "t" + uuid.uuid4().hex[:12]
    with psycopg.connect(base, autocommit=True) as c:
        c.execute(f"CREATE DATABASE {name}")
    return base.replace("dbname=postgres", f"dbname={name}")
