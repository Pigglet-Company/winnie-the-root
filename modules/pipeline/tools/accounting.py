#!/usr/bin/env python3
"""Contabilidad por fuente del pipeline a partir de las métricas internas de Vector.

Cada línea que Vector lee de una fuente acaba en uno de estos destinos:

    indexed   llega al índice (OpenSearch o el sink de prueba)
    ignored   el normalizador la marca como sin interés y keep_<fuente> la descarta
    invalid   no se puede interpretar: norm_<fuente>.dropped o invalid_by_source.<fuente> (DLQ)
    pending   leída pero aún en vuelo o en cola (buffer)

Antes de Vector, el productor puede perder eventos (cola llena, error de disco). El señuelo web los
declara en su registro de pérdidas (<fuente>.loss.jsonl, --producer-losses): cuentan como diferencia y
una parada no limpia deja esa pérdida de magnitud desconocida.

Si el sink rechaza o pierde eventos, Vector solo lo cuenta en global: la pérdida de cada fuente
se declara "desconocida" salvo que se aporten los indexados por fuente (--indexed / --indexed-from).

Uso:
    accounting.py table --metrics <fichero|URL>
    accounting.py check --manifest sample-logs/manifest.json --metrics <fichero|URL> \\
                        (--indexed-from events.jsonl | --indexed '{"cowrie": 1, ...}') \\
                        [--producer-losses /logs/web/web.loss.jsonl ...]

--metrics acepta la salida de prometheus_exporter (texto) o de metric_to_log (JSON por línea).
Solo biblioteca estándar.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

SOURCES = ("cowrie", "opencanary", "web")
PROM_LINE = re.compile(r'^(?:vector_)?([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)')
PROM_TAG = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
KEPT_TAGS = ("component_id", "output", "intentional")


def read_text(src: str) -> str:
    if src.startswith(("http://", "https://")):
        with urllib.request.urlopen(src, timeout=10) as r:  # noqa: S310 (URL del operador)
            return r.read().decode()
    return Path(src).read_text(encoding="utf-8")


def load_metrics(src: str) -> dict[tuple[str, str, str, str], float]:
    """Suma de cada contador por (nombre, componente, salida, intencional).

    De cada serie (todas sus etiquetas) se toma el último valor visto, porque metric_to_log repite
    la misma serie en cada lectura. Después se suman las series que solo difieren en etiquetas
    que no interesan aquí (fichero, host...).
    """
    last: dict[tuple[str, frozenset[tuple[str, str]]], float] = {}
    text = read_text(src)
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            m: dict[str, Any] = json.loads(line)
            body = m.get("counter") or m.get("gauge")
            if not body or "value" not in body:
                continue
            name, tags, value = m["name"], m.get("tags", {}), float(body["value"])
        else:
            pm = PROM_LINE.match(line)
            if not pm:
                continue
            name, value = pm.group(1), float(pm.group(3))
            tags = dict(PROM_TAG.findall(pm.group(2) or ""))
        last[(name, frozenset(tags.items()))] = value
    out: dict[tuple[str, str, str, str], float] = defaultdict(float)
    for (name, tags), value in last.items():
        t = dict(tags)
        out[(name, *(t.get(k, "") for k in KEPT_TAGS))] += value
    return dict(out)


def counter(m: dict[tuple[str, str, str, str], float], name: str, cid: str, output: str | None = None) -> int:
    return int(sum(v for (n, c, o, _), v in m.items() if n == name and c == cid and (output is None or o == output)))


def table(m: dict[tuple[str, str, str, str], float], sink: str = "opensearch") -> dict[str, Any]:
    sent = "component_sent_events_total"
    per_source = {}
    for s in SOURCES:
        late_invalid = counter(m, sent, "invalid_by_source", s)
        per_source[s] = {
            "read": counter(m, sent, f"src_{s}"),
            "invalid": counter(m, sent, f"norm_{s}", "dropped") + late_invalid,
            "ignored": counter(m, "component_discarded_events_total", f"keep_{s}"),
            "to_sink": counter(m, sent, f"keep_{s}", "_default") - late_invalid,
        }
    return {
        "sources": per_source,
        "invalid_unknown_source": counter(m, sent, "invalid_by_source", "_unmatched"),
        "sink": {
            "name": sink,
            "sent": counter(m, sent, sink),
            "rejected": counter(m, "component_discarded_events_total", sink),
            "errors": counter(m, "component_errors_total", sink),
            "queued": counter(m, "buffer_events", sink),
        },
    }


def indexed_from_events(path: Path) -> dict[str, int]:
    counts = {s: 0 for s in SOURCES}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            hp = json.loads(line).get("honeypot")
            counts[hp] = counts.get(hp, 0) + 1
    return counts


def producer_losses(*paths: Path) -> dict[str, dict[str, Any]]:
    """Pérdidas declaradas por el productor, sumadas por fuente entre registros. Cada alerta exacta es
    acumulada dentro de una vida del proceso (entre dos «start»): se toma la última de cada motivo y
    se suman las vidas."""
    out: dict[str, dict[str, Any]] = {}

    def source(src: str) -> dict[str, Any]:
        return out.setdefault(src, {"lost": 0, "unknown": False})

    for path in paths:
        life: dict[str, dict[str, int]] = {}

        def close_life() -> None:
            for src, by_reason in life.items():
                source(src)["lost"] += sum(by_reason.values())
            life.clear()

        try:
            text = path.read_text(encoding="utf-8")
        except OSError:  # el productor lo crea al arrancar: sin él no se sabe qué se perdió
            source(path.name.split(".", 1)[0])["unknown"] = True
            continue
        for line in text.splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            src = str(r.get("source", "")).split(".", 1)[0]  # web.jsonl -> web
            if r.get("lifecycle") == "start":
                close_life()
                source(src)
            elif r.get("magnitude") == "unknown":
                source(src)["unknown"] = True
            elif r.get("magnitude") == "exact":
                life.setdefault(src, {})[r["reason"]] = int(r["lost"])
        close_life()
    return out


def check(manifest: dict[str, Any], t: dict[str, Any], indexed: dict[str, int] | None,
          losses: dict[str, dict[str, Any]] | None = None) -> list[str]:
    """Diferencias exactas entre el manifiesto y lo observado. Lista vacía = cuadra."""
    problems = []
    sources = manifest.get("sources")
    if not sources:
        return ["el manifiesto no trae 'sources' (versión 1): regenera con --as-of"]
    for s, exp in sources.items():
        got = t["sources"].get(s)
        if got is None:
            problems.append(f"{s}: sin métricas")
            continue
        pairs = [("lines", "read"), ("invalid", "invalid"), ("ignored", "ignored")]
        for mk, tk in pairs:
            if got[tk] != exp[mk]:
                problems.append(f"{s}: {tk}={got[tk]} esperado {exp[mk]}")
        if indexed is not None and indexed.get(s, 0) != exp["indexed"]:
            problems.append(f"{s}: indexed={indexed.get(s, 0)} esperado {exp['indexed']}")
    for s, loss in sorted((losses or {}).items()):
        if loss["unknown"]:
            problems.append(f"{s}: pérdida en el productor de magnitud DESCONOCIDA (parada no limpia)")
        if loss["lost"]:
            problems.append(f"{s}: el productor declaró {loss['lost']} eventos perdidos")
    if t["invalid_unknown_source"]:
        problems.append(f"inválidos sin fuente reconocida: {t['invalid_unknown_source']}")
    if t["sink"]["rejected"] or t["sink"]["errors"]:
        problems.append(f"sink {t['sink']['name']}: rechazados={t['sink']['rejected']} errores={t['sink']['errors']}")
    return problems


def render(t: dict[str, Any], manifest: dict[str, Any] | None, indexed: dict[str, int] | None) -> str:
    sink = t["sink"]
    loss_known = indexed is not None or not (sink["rejected"] or sink["errors"])
    rows = ["fuente       leídas  inválidas  ignoradas  al sink  indexadas  esperadas(l/i/ig/idx)"]
    for s, r in t["sources"].items():
        idx = str(indexed.get(s, 0)) if indexed is not None else ("?" if not loss_known else "-")
        exp = (manifest or {}).get("sources", {}).get(s)
        e = f"{exp['lines']}/{exp['invalid']}/{exp['ignored']}/{exp['indexed']}" if exp else "-"
        rows.append(f"{s:<12} {r['read']:>6} {r['invalid']:>10} {r['ignored']:>10} {r['to_sink']:>8} {idx:>10}  {e}")
    rows.append(f"sink {sink['name']}: enviados={sink['sent']} rechazados={sink['rejected']} "
                f"errores={sink['errors']} en cola={sink['queued']}")
    if not loss_known:
        rows.append("pérdida por fuente: DESCONOCIDA (el sink rechazó eventos y no hay recuento por fuente)")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("table", "check"):
        p = sub.add_parser(name)
        p.add_argument("--metrics", required=True)
        p.add_argument("--sink", default="opensearch")
        p.add_argument("--manifest", type=Path, required=name == "check")
        p.add_argument("--indexed-from", type=Path)
        p.add_argument("--indexed", type=json.loads)
        p.add_argument("--producer-losses", type=Path, action="append", default=[],
                       help="registro de pérdidas de un productor (<fuente>.loss.jsonl)")
        p.add_argument("--json", action="store_true", help="salida en JSON")
    a = ap.parse_args(argv)
    t = table(load_metrics(a.metrics), a.sink)
    indexed = indexed_from_events(a.indexed_from) if a.indexed_from else a.indexed
    manifest = json.loads(a.manifest.read_text()) if a.manifest else None
    losses = producer_losses(*a.producer_losses)
    problems = check(manifest, t, indexed, losses) if a.cmd == "check" else []
    if a.json:
        print(json.dumps({**t, "indexed": indexed, "producer_losses": losses, "problems": problems}, indent=2))
    else:
        print(render(t, manifest, indexed))
        for s, loss in sorted(losses.items()):
            print(f"productor {s}: perdidos={loss['lost']}" + (" + magnitud DESCONOCIDA" if loss["unknown"] else ""))
        for p in problems:
            print(f"DIFERENCIA: {p}")
    if a.cmd == "check":
        print("CUADRA" if not problems else f"NO CUADRA ({len(problems)})", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
