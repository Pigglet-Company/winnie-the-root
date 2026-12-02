"""Caso del piloto IT (H03; diseño §10 «Eventos», «Cronología», «Grafo»).

Un caso fija un sensor y un corte del caso: todo se lee de los originales recibidos hasta el corte,
los del sensor y los que el colector produjo sobre él. De ahí salen cuatro vistas que citan los
mismos event_id: la línea temporal, las sesiones técnicas, los huecos de visibilidad y el grafo
(nodos con clave tenant, tipo e id, y aristas con semántica, fuentes, regla y fecha de cálculo).

La vista no incluye los bytes del original: abrirlo exige un permiso aparte.
"""
from __future__ import annotations

import json
from contextlib import nullcontext
import re
from datetime import datetime, timedelta
from typing import Any

from psycopg.types.json import Jsonb

from agent import rfc3339
from store import Store
from view import RULE, parse_ts

CASE_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
NODE = re.compile(r"[a-z]+:[^\s]{1,200}")
DECISIONS = ("actividad_prevista", "investigar", "visibilidad_insuficiente")
MAX_TEXT = 2000
MAX_BUDGET = 500
# Revisión del conjunto de reglas con que se calcula el caso; queda fijada al abrirlo.
RULES_REVISION = f"{RULE}/1;ip-eq/1;snapshot/1;timeout/1"
VISIBILITY = "collector.visibility"
START, END = "network.connection.start", "network.connection.end"
# Estado de una sesión técnica al corte del caso.
CLOSED, NO_CLOSE, NO_CONTINUATION = "cerrada", "sin cierre observado al corte", "sin continuación observada al corte"
# Lo que la vista enseña de cada original: campos del perfil mínimo, nunca el original entero.
SUMMARY = {
    START: ("src", "dst", "interface", "transport"),
    END: ("reason", "closed_by", "bytes_in", "bytes_out"),
    "protocol.request": ("class", "credential", "outcome", "status"),
    "auth.result": ("method", "outcome", "status"),
    "sensor.lifecycle": ("event",),
    "sensor.heartbeat": ("queued", "lost", "lost_unknown", "plugins"),
    VISIBILITY: ("event", "sensor_id"),
}


class CaseError(ValueError):
    pass


def open_case(st: Store, tenant: str, case_id: str, sensor: str, cut: datetime, actor: str) -> dict[str, Any]:
    """Abre un caso con su corte y la revisión de reglas vigente. No se reescriben: otro corte es otro caso."""
    if not CASE_ID.fullmatch(case_id or "") or not CASE_ID.fullmatch(sensor or ""):
        raise CaseError("invalid_id")
    if cut.tzinfo is None:
        raise CaseError("invalid_cut")
    with st.connect() as c:
        n = c.execute("""INSERT INTO cases (tenant_id, case_id, sensor_id, cut, opened_by, opened_at, rules_revision)
                         VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                      (tenant, case_id, sensor, cut, actor, st.now(), RULES_REVISION)).rowcount
    if not n:
        raise CaseError("exists")
    return {"case_id": case_id, "sensor_id": sensor, "cut": rfc3339(cut), "rules_revision": RULES_REVISION}


def _case(c: Any, tenant: str, case_id: str) -> tuple[str, datetime, str]:
    row = c.execute("SELECT sensor_id, cut, rules_revision FROM cases WHERE tenant_id=%s AND case_id=%s",
                    (tenant, case_id)).fetchone()
    if row is None:   # ajeno o inexistente: lo mismo
        raise CaseError("not_found")
    return row[0], row[1], row[2]


def _received_by_cut(c: Any, tenant: str, sensor: str, cut: datetime,
                     event_id: str | None = None) -> list[dict[str, Any]]:
    """Originales del caso. Los del colector se eligen por su adquisición, que escribe él, y nunca por
    el contenido del original: así ningún sensor puede colarse en el caso de otro."""
    rows = c.execute("""SELECT envelope, raw, received_at, receipt_id, receipt, acquisition FROM originals
                        WHERE tenant_id=%s AND received_at <= %s AND (
                          (sensor_id=%s AND kind <> %s) OR
                          (kind = %s AND acquisition->>'origin' = 'watchdog' AND acquisition->>'about' = %s))
                        AND (%s::text IS NULL OR event_id = %s)""",
                     (tenant, cut, sensor, VISIBILITY, VISIBILITY, sensor, event_id, event_id)).fetchall()
    out = []
    for env, raw, received, receipt_id, receipt, acquisition in rows:
        try:
            data = json.loads(bytes(raw))
        except ValueError:   # el original se conserva tal cual; la vista sólo pierde su resumen
            data = {}
        out.append({"env": env, "data": data if isinstance(data, dict) else {}, "received": received,
                    "receipt_id": str(receipt_id), "receipt": receipt, "raw": bytes(raw),
                    "acquisition": acquisition})
    out.sort(key=lambda r: (r["received"], r["env"]["kind"] == VISIBILITY,
                            r["env"]["sensor_id"], r["env"]["boot_id"], r["env"]["sequence"]))
    return out


def tombstones(c: Any, tenant: str, sensor: str, cut: datetime,
               event_id: str | None = None) -> list[dict[str, Any]]:
    """Originales del caso ya caducados: la lápida mínima del registro de borrados (mismo criterio de
    selección que `_received_by_cut`), para que la referencia siga resolviendo."""
    rows = c.execute("""SELECT tombstone, reason FROM deletion_journal
                        WHERE tenant_id=%s AND class='original' AND (
                          (tombstone->>'sensor_id' = %s AND tombstone->>'kind' <> %s) OR
                          (tombstone->>'kind' = %s AND tombstone->>'origin' = 'watchdog'
                           AND tombstone->>'about' = %s))
                        AND (%s::text IS NULL OR tombstone->>'event_id' = %s) ORDER BY n""",
                     (tenant, sensor, VISIBILITY, VISIBILITY, sensor, event_id, event_id)).fetchall()
    return [{k: t[k] for k in ("event_id", "received_at", "raw_sha256", "receipt_id")} | {"reason": reason}
            for t, reason in rows if parse_ts(t["received_at"]) <= cut]


def originals(c: Any, tenant: str, case_id: str,
              event_id: str | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """El caso y sus originales al corte (o sólo `event_id`), con bytes, adquisición y recibo, dentro
    de la conexión `c`."""
    sensor, cut, revision = _case(c, tenant, case_id)
    return ({"case_id": case_id, "sensor_id": sensor, "cut": cut, "rules_revision": revision},
            _received_by_cut(c, tenant, sensor, cut, event_id))


def _event(r: dict[str, Any]) -> dict[str, Any]:
    env, obs = r["env"], r["env"].get("observed_at")
    clock = env.get("clock") or {}
    corrected = None
    if obs and isinstance(clock.get("offset_ms"), int) and clock["offset_ms"]:
        unc = clock.get("uncertainty_ms")
        corrected = {"at": rfc3339(parse_ts(obs) - timedelta(milliseconds=clock["offset_ms"])),
                     "uncertainty_s": unc / 1000 if isinstance(unc, int) else None,
                     "basis": "offset declarado por el sensor"}
    return {"event_id": env["event_id"], "producer": env["sensor_id"], "boot_id": env["boot_id"],
            "sequence": env["sequence"], "kind": env["kind"], "session_id": env.get("session_id"),
            "parent_event_id": env.get("parent_event_id"), "observed_at": obs,
            "received_at": rfc3339(r["received"]),
            "apparent_skew_s": round((parse_ts(obs) - r["received"]).total_seconds()) if obs else None,
            "clock": clock, "corrected_at": corrected, "receipt_id": r["receipt_id"],
            "summary": {k: r["data"][k] for k in SUMMARY.get(env["kind"], ()) if k in r["data"]}}


def _host(endpoint: str) -> str:
    return endpoint.rsplit(":", 1)[0].strip("[]")


def _sessions(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        sid = r["env"].get("session_id")
        if sid and r["env"]["kind"] != VISIBILITY:
            by_id.setdefault(sid, []).append(r)
    out = []
    for sid, rs in by_id.items():
        rs.sort(key=lambda r: (r["env"]["boot_id"], r["env"]["sequence"]))
        start = next((r for r in rs if r["env"]["kind"] == START), None)
        closed = any(r["env"]["kind"] == END for r in rs)
        more = any(r is not start for r in rs)
        ids = {r["env"]["event_id"]: r for r in rs}
        alerts = []
        for r in rs:
            if r["env"]["kind"] == "auth.result":
                chain, p = [r], r["env"].get("parent_event_id")
                while p in ids and ids[p] not in chain:   # la presentación y lo que la trajo, dentro de la sesión
                    chain.append(ids[p])
                    p = ids[p]["env"].get("parent_event_id")
                alerts.append({"rule": RULE, "evidence": [x["env"]["event_id"] for x in reversed(chain)]})
        out.append({"session_id": sid, "boot_id": rs[0]["env"]["boot_id"],
                    "src": start["data"].get("src") if start else None,
                    "dst": start["data"].get("dst") if start else None,
                    "interface": start["data"].get("interface") if start else None,
                    "events": [r["env"]["event_id"] for r in rs], "alerts": alerts,
                    "state": CLOSED if closed else NO_CLOSE if more else NO_CONTINUATION,
                    "_start": start, "_rows": rs})
    return sorted(out, key=lambda s: (s["_rows"][0]["received"], s["_rows"][0]["env"]["sequence"]))


def _huecos(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Un hueco por aviso de visibilidad, con su reanudación si llegó antes del corte."""
    out = []
    for r in rows:
        if r["env"]["kind"] == VISIBILITY and r["data"].get("event") == "heartbeat_overdue":
            notice = r["env"]["event_id"]
            resumed = next((x for x in rows if x["data"].get("event") == "reception_resumed"
                            and x["data"].get("after_event_id") == notice), None)
            ev = [r["data"]["last_event_id"], notice]
            if resumed is not None:
                ev += [resumed["data"]["event_id"], resumed["env"]["event_id"]]
            out.append({"sensor_id": r["data"]["sensor_id"], "last_received_at": r["data"]["last_received_at"],
                        "overdue_at": r["env"]["observed_at"],
                        "resumed_at": rfc3339(resumed["received"]) if resumed else None,
                        "evidence": ev, "_notice": notice,
                        "_resumed": resumed["env"]["event_id"] if resumed else None})
    return out


def _edges(rows, sessions, huecos, sensor, cut, computed_at) -> list[dict[str, Any]]:
    def edge(kind, source, target, semantics, rule, evidence):
        return {"type": kind, "source": source, "target": target, "semantics": semantics, "rule": rule,
                "evidence": evidence, "computed_at": computed_at}
    out = []
    for s in sessions:
        if s["_start"]:
            eid = s["_start"]["env"]["event_id"]
            out.append(edge("CONNECTED_TO", f"connection:{eid}", f"asset:{s['interface']}/{s['dst']}",
                            "observed", "sensor", [eid]))
        for r in s["_rows"]:
            if r["env"]["kind"] == "auth.result":
                eid = r["env"]["event_id"]
                out.append(edge("PART_OF_SESSION", f"action:{eid}", f"session:{s['session_id']}",
                                "observed", "sensor", [eid]))
    started = [s for s in sessions if s["_start"] and s["src"]]
    for i, a in enumerate(started):
        for b in started[i + 1:]:
            if _host(a["src"]) == _host(b["src"]):   # pivote técnico: nunca concluye nada sobre una persona
                out.append(edge("SHARES_SOURCE", f"session:{a['session_id']}", f"session:{b['session_id']}",
                                "derived", "ip-eq/1", [a["_start"]["env"]["event_id"], b["_start"]["env"]["event_id"]]))
    for s in sessions:
        if s["state"] != NO_CONTINUATION or not s["_start"]:
            continue
        start = s["_start"]["env"]
        beats = [r for r in rows if r["env"]["kind"] == "sensor.heartbeat"
                 and r["env"]["boot_id"] == start["boot_id"] and r["env"]["sequence"] > start["sequence"]]
        seen = [r for r in rows if r["env"]["kind"] == VISIBILITY and r["received"] >= s["_start"]["received"]]
        ev = [start["event_id"]] + [r["env"]["event_id"] for r in beats[-1:] + seen]
        out.append(edge("NO_FURTHER_OBSERVATION", f"session:{s['session_id']}", f"cut:{rfc3339(cut)}",
                        "derived", "snapshot/1", ev))
    for h in huecos:
        out.append(edge("VISIBILITY_GAP", f"sensor:{sensor}", f"interval:{h['_notice']}", "derived", "timeout/1",
                        h["evidence"]))
        if h["_resumed"]:
            out.append(edge("VISIBILITY_GAP", f"interval:{h['_notice']}", f"resumption:{h['_resumed']}", "derived",
                            "timeout/1", h["evidence"]))
    return out


def _node(tenant: str, ref: str) -> dict[str, str]:
    kind, _, ident = ref.partition(":")
    return {"tenant": tenant, "type": kind, "id": ident}


def _page(tenant: str, case_id: str, sensor: str, edges: list[dict[str, Any]], budget: int | None,
          cursor: int) -> tuple[list[dict[str, Any]], list[dict[str, str]], int | None]:
    """Aristas desde `cursor` mientras sus extremos quepan en el presupuesto de nodos. Una página
    lleva al menos una arista, para que el cursor siempre avance."""
    refs = [f"case:{case_id}", f"sensor:{sensor}"]
    taken: list[dict[str, Any]] = []
    i = cursor
    while i < len(edges):
        new = [r for r in (edges[i]["source"], edges[i]["target"]) if r not in refs]
        if budget is not None and taken and len(refs) + len(set(new)) > budget:
            break
        refs += list(dict.fromkeys(new))
        taken.append(edges[i])
        i += 1
    if budget is not None and len(refs) > budget:   # caso y sensor ceden sitio a la arista
        refs = [r for r in refs if any(r in (e["source"], e["target"]) for e in taken)]
    return taken, [_node(tenant, r) for r in refs], i if i < len(edges) else None


def _notes(c: Any, tenant: str, case_id: str, kind: str) -> list[dict[str, Any]]:
    return [body | {"actor": actor, "at": rfc3339(at)} for actor, at, body in c.execute(
        """SELECT actor, at, body FROM case_notes WHERE tenant_id=%s AND case_id=%s AND kind=%s ORDER BY id""",
        (tenant, case_id, kind))]


def _public(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if not k.startswith("_")}


def reconstruct(st: Store, tenant: str, case_id: str, inferred: bool = False, graph: bool = True,
                budget: int | None = None, cursor: int = 0, conn: Any = None) -> dict[str, Any]:
    """Las cuatro vistas del caso al corte. `inferred` muestra las anotaciones del analista (ocultas por
    defecto); `graph` incluye nodos y aristas, paginados por `budget` nodos desde `cursor`. Con `conn`
    lee dentro de esa transacción (la exportación la necesita para que vistas y originales coincidan)."""
    if budget is not None and not 1 <= budget <= MAX_BUDGET or cursor < 0:
        raise CaseError("invalid_page")
    with nullcontext(conn) if conn is not None else st.connect() as c:
        sensor, cut, revision = _case(c, tenant, case_id)
        rows = _received_by_cut(c, tenant, sensor, cut)
        expired = tombstones(c, tenant, sensor, cut)
        decisions = _notes(c, tenant, case_id, "decision")
        notes = _notes(c, tenant, case_id, "inference") if inferred and graph else []
    sessions, huecos = _sessions(rows), _huecos(rows)
    out = {"case_id": case_id, "sensor_id": sensor, "cut": rfc3339(cut), "rules_revision": revision,
           "events": [_event(r) for r in rows], "sessions": [_public(s) for s in sessions],
           "huecos": [_public(h) for h in huecos], "decisions": decisions, "expired": expired,
           # El piloto IT no recoge artefactos: la ausencia se dice, no se deja en blanco.
           "artifacts": {"collected": [], "state": "ningún artefacto recogido"}}
    if graph:
        edges = _edges(rows, sessions, huecos, sensor, cut, rfc3339(st.now()))
        edges += [{"type": "INFERRED_RELATED_TO", "source": n["source"], "target": n["target"],
                   "semantics": "inferred", "rule": "analyst", "evidence": n["evidence"],
                   "justification": n["justification"], "alternative": n["alternative"],
                   "confidence": "sin calibrar", "author": n["actor"], "computed_at": n["at"]} for n in notes]
        out["edges"], out["nodes"], out["next_cursor"] = _page(tenant, case_id, sensor, edges, budget, cursor)
    return out


def event(st: Store, tenant: str, case_id: str, event_id: str) -> dict[str, Any]:
    """Detalle de un ID del caso con su recibo firmado. El original va aparte, con su propio permiso."""
    with st.connect() as c:
        sensor, cut, _ = _case(c, tenant, case_id)
        rows = _received_by_cut(c, tenant, sensor, cut)
    r = next((r for r in rows if r["env"]["event_id"] == event_id), None)
    if r is None:
        raise CaseError("not_found")
    return _event(r) | {"receipt": r["receipt"], "original": {"available": False, "requires": "raw.read"}}


def _cited(c: Any, tenant: str, case_id: str, evidence: Any) -> list[str]:
    sensor, cut, _ = _case(c, tenant, case_id)
    if not isinstance(evidence, list) or not evidence or not all(isinstance(e, str) for e in evidence):
        raise CaseError("evidence_required")
    known = {r["env"]["event_id"] for r in _received_by_cut(c, tenant, sensor, cut)}
    if not set(evidence) <= known:
        raise CaseError("evidence_outside_case")
    return evidence


def _text(v: Any, error: str) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > MAX_TEXT:
        raise CaseError(error)
    return v


def decide(st: Store, tenant: str, case_id: str, actor: str, decision: Any, justification: Any,
           evidence: Any) -> dict[str, Any]:
    """Decisión del analista: actividad prevista, investigar o visibilidad insuficiente, con justificación
    y evidencias del propio caso."""
    if decision not in DECISIONS:
        raise CaseError("invalid_decision")
    body = {"decision": decision, "justification": _text(justification, "justification_required")}
    with st.connect() as c:
        body["evidence"] = _cited(c, tenant, case_id, evidence)
        return _note(c, tenant, case_id, "decision", actor, st.now(), body)


def annotate(st: Store, tenant: str, case_id: str, actor: str, source: Any, target: Any, justification: Any,
             alternative: Any, evidence: Any) -> dict[str, Any]:
    """Inferencia del analista (INFERRED_RELATED_TO): con alternativa, sin calibrar, nunca fusiona."""
    if not all(isinstance(n, str) and NODE.fullmatch(n) for n in (source, target)):
        raise CaseError("invalid_node")
    body = {"source": source, "target": target, "justification": _text(justification, "justification_required"),
            "alternative": _text(alternative, "alternative_required")}
    with st.connect() as c:
        body["evidence"] = _cited(c, tenant, case_id, evidence)
        return _note(c, tenant, case_id, "inference", actor, st.now(), body)


def _note(c: Any, tenant: str, case_id: str, kind: str, actor: str, at: datetime,
          body: dict[str, Any]) -> dict[str, Any]:
    c.execute("INSERT INTO case_notes (tenant_id, case_id, kind, actor, at, body) VALUES (%s,%s,%s,%s,%s,%s)",
              (tenant, case_id, kind, actor, at, Jsonb(body)))
    return body | {"actor": actor, "at": rfc3339(at)}


def main() -> None:
    import argparse
    from store import new_signing_key
    ap = argparse.ArgumentParser(description="Vistas de un caso al corte: línea temporal, sesiones, huecos y aristas.")
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--inferred", action="store_true", help="incluye las inferencias del analista")
    a = ap.parse_args()
    r = reconstruct(Store(a.dsn, "case", new_signing_key()), a.tenant, a.case, a.inferred)
    ref = {e["event_id"]: f"#{i}" for i, e in enumerate(r["events"], 1)}

    def refs(ids: list[str]) -> str:
        return ",".join(ref.get(i, i[:8]) for i in ids)
    print(f"CASO {r['case_id']} · sensor {r['sensor_id']} · corte {r['cut']} · reglas {r['rules_revision']}")
    print("Línea temporal")
    for e in r["events"]:
        fixed = e["corrected_at"]
        print(f"  {ref[e['event_id']]:<4}{e['producer']} {e['boot_id'][:8]}:{e['sequence']:<3} {e['kind']:<24}"
              f" obs={e['observed_at']} rec={e['received_at']}"
              + (f" corregida≈{fixed['at']}±{fixed['uncertainty_s']}s" if fixed else "")
              + f" sesión={e['session_id'] or '—'} recibo={e['receipt_id'][:8]} {e['summary']}")
    print("Sesiones")
    for s in r["sessions"]:
        print(f"  {s['session_id']}: {s['src']} → {s['dst']} ({s['interface']}) [{refs(s['events'])}] {s['state']}"
              + "".join(f" · ALERTA {al['rule']} [{refs(al['evidence'])}]" for al in s["alerts"]))
    print("Huecos de visibilidad")
    for h in r["huecos"]:
        print(f"  {h['sensor_id']}: en duda desde {h['last_received_at']} · aviso {h['overdue_at']}"
              f" · reanudación {h['resumed_at'] or 'pendiente al corte'} [{refs(h['evidence'])}]")
    print("Aristas")
    for e in r["edges"]:
        print(f"  {e['source']} → {e['target']}  {e['type']} ({e['semantics']}, {e['rule']}) [{refs(e['evidence'])}]"
              + (f" alternativa: {e['alternative']} · {e['confidence']}" if e["semantics"] == "inferred" else ""))
    print(f"Artefactos: {r['artifacts']['state'] if not r['artifacts']['collected'] else len(r['artifacts']['collected'])}")
    for d in r["decisions"]:
        print(f"Decisión {d['at']} {d['actor']}: {d['decision']} — {d['justification']} [{refs(d['evidence'])}]")


if __name__ == "__main__":
    main()
