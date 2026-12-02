#!/usr/bin/env python3
"""Diagnóstico de visibilidad por fuente: silencio frente a cero eventos, huecos y reanudación.

El healthcheck de cada señuelo deja un latido cada 10 s desde loopback (rule.id *.sensor_health):
conexión en Cowrie, PING Redis en OpenCanary y GET en la web. Con eso se distingue:

  nunca_visto    la fuente no tiene ni un documento indexado
  silencio       sin latidos durante MISSED periodos seguidos hasta ahora: nada llega
  cero_eventos   hay latidos pero ningún evento que no sea salud en la ventana
  activo         hay latidos y eventos

Un hueco es una racha de MISSED o más periodos sin latido seguida de un latido (reanudación); el
silencio es esa racha cuando sigue abierta. El estado del contenedor (docker inspect) es una fuente
independiente: con el señuelo sano y sin latidos indexados, el fallo está en el pipeline.

    python3 tools/visibility.py --since 2h
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from export_events import os_call  # noqa: E402  (misma consulta a OpenSearch que el export)

PERIOD_S = 10  # latido cada 10 s (diseño V2, «Salud y control»)
MISSED = 3  # aviso a tres periodos (diseño V2, «Salud y control»)
SOURCES = {"cowrie": "hp-cowrie", "opencanary": "hp-opencanary", "web": "hp-web"}
HEALTH_RULES = tuple(f"{et}.sensor_health" for et in ("connection", "session_close", "command", "request"))
HEALTH = f"rule.id:({' OR '.join(HEALTH_RULES)})"        # Lucene (query_string)
HEALTH_KQL = f"rule.id:({' or '.join(HEALTH_RULES)})"    # KQL (paneles)


def diagnose(buckets: list[tuple[datetime, int]], events: int, ever_seen: bool,
             container: str | None) -> dict[str, Any]:
    """buckets: (inicio del periodo, latidos) en orden; container: healthy/running/exited/absent o None."""
    if not ever_seen:
        return {"state": "nunca_visto", "since": None, "huecos": [], "cause": "la fuente nunca ha enviado nada"}
    huecos: list[tuple[datetime, datetime]] = []
    last: datetime | None = None   # inicio del último periodo con latido
    empty = 0
    for start, count in buckets:
        if count:
            if empty >= MISSED and last is not None:
                huecos.append((last, start))
            last, empty = start, 0
        else:
            empty += 1
    if empty >= MISSED:
        if container in ("healthy", "running", "starting"):
            cause = "el señuelo está en marcha pero sus latidos no llegan: revisa el pipeline (Vector, OpenSearch)"
        elif container in ("exited", "absent", "unhealthy"):
            cause = f"el señuelo no está en marcha ({container})"
        else:
            cause = "estado del señuelo desconocido"
        return {"state": "silencio", "since": last, "huecos": huecos, "cause": cause}
    return {"state": "activo" if events else "cero_eventos", "since": None, "huecos": huecos, "cause": None}


def container_state(name: str) -> str | None:
    try:
        res = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                              name], capture_output=True, text=True)
    except FileNotFoundError:   # sin cliente docker: no se inventa el estado
        return None
    if res.returncode != 0:
        return "absent" if "No such" in res.stderr else None
    status, _, health = res.stdout.strip().partition(" ")
    return health or status if status == "running" else status


def count(query: str) -> int:
    return os_call("POST", "/honeypot-events/_count", {"query": {"query_string": {"query": query}}})["count"]


def latidos(source: str, since: str) -> list[tuple[datetime, int]]:
    body = {"size": 0, "query": {"bool": {"must": [
                {"query_string": {"query": f"honeypot:{source} AND {HEALTH}"}},
                {"range": {"@timestamp": {"gte": f"now-{since}"}}}]}},
            "aggs": {"b": {"date_histogram": {"field": "@timestamp", "fixed_interval": f"{PERIOD_S}s",
                                              "min_doc_count": 0,
                                              "extended_bounds": {"min": f"now-{since}", "max": "now"}}}}}
    res = os_call("POST", "/honeypot-events/_search", body)
    # El último periodo sigue abierto: no cuenta como perdido.
    return [(datetime.fromtimestamp(b["key"] / 1000, timezone.utc), b["doc_count"])
            for b in res["aggregations"]["b"]["buckets"]][:-1]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--since", default="2h", help="ventana relativa, p. ej. 30m, 2h, 1d")
    a = ap.parse_args()
    for source, name in SOURCES.items():
        events = count(f"honeypot:{source} AND NOT {HEALTH} AND @timestamp:>=now-{a.since}")
        d = diagnose(latidos(source, a.since), events, count(f"honeypot:{source}") > 0, container_state(name))
        line = f"{source:<11} {d['state']:<13} eventos={events}"
        if d["since"]:
            line += f" último latido={d['since']:%Y-%m-%dT%H:%M:%SZ}"
        print(line + (f"  ({d['cause']})" if d["cause"] else ""))
        for begin, end in d["huecos"]:
            print(f"{'':<11} hueco {begin:%H:%M:%S}Z → reanudado {end:%H:%M:%S}Z")


if __name__ == "__main__":
    main()
