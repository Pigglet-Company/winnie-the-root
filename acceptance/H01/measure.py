#!/usr/bin/env python3
"""Mide los límites del piloto IT en esta máquina (H01; diseño §9: «Medir y ajustar antes de acordar SLO»).

Agente: ritmo de escritura en la cola SQLite (WAL, synchronous=FULL) y bytes por ítem, de donde sale
cuántos ítems caben en 256 MiB. Colector: lotes de 100 por mTLS hasta PostgreSQL, una transacción por
registro, con su latencia por lote. Imprime JSON; la fecha y el fsync de PostgreSQL van dentro.

    python3 acceptance/H01/measure.py [--dsn ...] [--events 3000]
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import it_support  # noqa: E402  (añade it/ al path)
import agent as agent_mod  # noqa: E402
import collector  # noqa: E402
import enroll  # noqa: E402
import psycopg  # noqa: E402

AUTH = {"method": "basic", "outcome": "failed", "status": 401}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dsn", help="PostgreSQL vacío; por defecto un clúster temporal")
    ap.add_argument("--events", type=int, default=3000)
    a = ap.parse_args()
    dsn = a.dsn or it_support.fresh_db()
    d = Path(tempfile.mkdtemp(prefix="winnie-measure-"))
    ag = agent_mod.Agent(str(d / "queue.db"), "T1", "S1")

    t = time.perf_counter()
    for i in range(a.events):
        ag.emit("auth.result", AUTH, f"s{i % 50}")
    emit_s = time.perf_counter() - t
    st0 = ag.state()

    pki = collector.Pki.create(d / "pki", ["localhost"])
    store = collector.Store(dsn, "C1", collector.new_signing_key())
    store.migrate()
    srv = collector.serve("127.0.0.1", 0, store, pki)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"https://localhost:{srv.server_address[1]}"
    enroll.enroll(url, store.create_token("T1", "S1"), pki.server_fingerprint(), d / "sensor")
    post = enroll.sender(url, d / "sensor")
    lat = []
    t = time.perf_counter()
    while True:
        b = time.perf_counter()
        if not ag.deliver(post):
            break
        lat.append(time.perf_counter() - b)
    ingest_s = time.perf_counter() - t
    srv.shutdown()
    with psycopg.connect(dsn) as c:
        fsync = c.execute("SHOW fsync").fetchone()[0]
        version = c.execute("SHOW server_version").fetchone()[0]
    per_item = st0["queued_bytes"] / a.events
    lat.sort()
    print(json.dumps({
        "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {"python": platform.python_version(), "machine": platform.machine(),
                 "postgresql": version, "fsync": fsync},
        "events": a.events,
        "agent_emit_per_s": round(a.events / emit_s),
        "queue_bytes_per_item": round(per_item),
        "items_in_256MiB": int((agent_mod.MAX_QUEUE_BYTES - min(64 * 1024, agent_mod.MAX_QUEUE_BYTES // 4)) / per_item),
        "ingest_per_s": round(a.events / ingest_s),
        "batch_100_ms": {"p50": round(statistics.median(lat) * 1000, 1),
                         "p95": round(lat[int(len(lat) * 0.95) - 1] * 1000, 1)},
        "acked": ag.state()["acked"], "stored": store.count(),
    }, indent=2))


if __name__ == "__main__":
    main()
