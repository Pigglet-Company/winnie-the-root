"""Caso del piloto IT (H03; diseño §10 «Eventos», «Cronología», «Grafo»).

Un caso fija un sensor y un corte: todo se lee del snapshot de originales recibidos hasta el corte,
los del sensor y los que el colector produjo sobre él. De ahí salen cuatro vistas que citan los
mismos event_id: la línea temporal, las sesiones técnicas, los huecos de visibilidad y la tabla de
aristas. Cada arista lleva semántica (observada, derivada o inferida), fuentes y regla.

La vista no incluye los bytes del original: abrirlo exige un permiso aparte.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from typing import Any

from psycopg.types.json import Jsonb

from agent import rfc3339
from store import Store
from view import RULE, _parse

CASE_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
NODE = re.compile(r"[a-z]+:[^\s]{1,200}")
DECISIONS = ("actividad_prevista", "investigar", "visibilidad_insuficiente")
MAX_TEXT = 2000
# Lo que la vista enseña de cada original: campos del perfil mínimo, nunca el original entero.
SUMMARY = {
    "network.connection.start": ("src", "dst", "interface", "transport"),
    "network.connection.end": ("reason",),
    "protocol.request": ("class", "credential", "outcome", "status"),
    "auth.result": ("method", "outcome", "status"),
    "sensor.lifecycle": ("event",),
    "sensor.heartbeat": ("queued", "lost", "lost_unknown"),
    "collector.visibility": ("event", "sensor_id"),
}


class CaseError(ValueError):
    pass


def open_case(st: Store, tenant: str, case_id: str, sensor: str, cut: datetime, actor: str) -> dict[str, Any]:
    """Abre un caso con su corte. El corte no se reescribe: otro corte es otro caso."""
    if not CASE_ID.fullmatch(case_id or "") or not CASE_ID.fullmatch(sensor or ""):
        raise CaseError("invalid_id")
    if cut.tzinfo is None:
        raise CaseError("invalid_cut")
    with st.connect() as c:
        n = c.execute("""INSERT INTO cases (tenant_id, case_id, sensor_id, cut, opened_by, opened_at)
                         VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                      (tenant, case_id, sensor, cut, actor, st.now())).rowcount
    if not n:
        raise CaseError("exists")
    return {"case_id": case_id, "sensor_id": sensor, "cut": rfc3339(cut)}


def _case(c: Any, tenant: str, case_id: str) -> tuple[str, datetime]:
    row = c.execute("SELECT sensor_id, cut FROM cases WHERE tenant_id=%s AND case_id=%s", (tenant, case_id)).fetchone()
    if row is None:   # ajeno o inexistente: lo mismo
        raise CaseError("not_found")
    return row[0], row[1]


def _snapshot(c: Any, tenant: str, sensor: str, cut: datetime) -> list[dict[str, Any]]:
    rows = c.execute("""SELECT envelope, raw, received_at, receipt_id FROM originals
                        WHERE tenant_id=%s AND received_at <= %s AND (
                          (sensor_id=%s AND kind <> 'collector.visibility') OR
                          (kind = 'collector.visibility' AND convert_from(raw, 'UTF8')::jsonb->>'sensor_id' = %s))""",
                     (tenant, cut, sensor, sensor)).fetchall()
    out = []
    for env, raw, received, receipt in rows:
        data = json.loads(bytes(raw))
        out.append({"env": env, "data": data, "received": received, "receipt_id": str(receipt)})
    out.sort(key=lambda r: (r["received"], r["env"]["kind"] == "collector.visibility",
                            r["env"]["sensor_id"], r["env"]["boot_id"], r["env"]["sequence"]))
    return out


def _event(r: dict[str, Any]) -> dict[str, Any]:
    env, obs = r["env"], r["env"].get("observed_at")
    clock = env.get("clock") or {}
    corrected = None
    if obs and isinstance(clock.get("offset_ms"), int) and clock["offset_ms"]:
        unc = clock.get("uncertainty_ms")
        corrected = {"at": rfc3339(_parse(obs) - timedelta(milliseconds=clock["offset_ms"])),
                     "uncertainty_s": unc / 1000 if isinstance(unc, int) else None,
                     "basis": "offset declarado por el sensor"}
    return {"event_id": env["event_id"], "producer": env["sensor_id"], "boot_id": env["boot_id"],
            "sequence": env["sequence"], "kind": env["kind"], "session_id": env.get("session_id"),
            "parent_event_id": env.get("parent_event_id"), "observed_at": obs,
            "received_at": rfc3339(r["received"]),
            "apparent_skew_s": round((_parse(obs) - r["received"]).total_seconds()) if obs else None,
            "clock": clock, "corrected_at": corrected, "receipt_id": r["receipt_id"],
            "summary": {k: r["data"][k] for k in SUMMARY.get(env["kind"], ()) if k in r["data"]}}


def _host(endpoint: str) -> str:
    return endpoint.rsplit(":", 1)[0].strip("[]")


def _sessions(snap: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, list[dict[str, Any]]] = {}
    for r in snap:
        sid = r["env"].get("session_id")
        if sid and r["env"]["kind"] != "collector.visibility":
            by_id.setdefault(sid, []).append(r)
    out = []
    for sid, rs in by_id.items():
        rs.sort(key=lambda r: (r["env"]["boot_id"], r["env"]["sequence"]))
        start = next((r for r in rs if r["env"]["kind"] == "network.connection.start"), None)
        closed = any(r["env"]["kind"] == "network.connection.end" for r in rs)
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
                    "state": "cerrada" if closed else "sin cierre observado al corte" if more
                    else "sin continuación observada al corte", "_start": start, "_rows": rs})
    return sorted(out, key=lambda s: (s["_rows"][0]["received"], s["_rows"][0]["env"]["sequence"]))


def _gaps(snap: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in snap:
        if r["env"]["kind"] == "collector.visibility" and r["data"].get("event") == "heartbeat_overdue":
            e5 = r["env"]["event_id"]
            e7 = next((x for x in snap if x["data"].get("event") == "reception_resumed"
                       and x["data"].get("after_event_id") == e5), None)
            ev = [r["data"]["last_event_id"], e5]
            if e7 is not None:
                ev += [e7["data"]["event_id"], e7["env"]["event_id"]]
            out.append({"sensor_id": r["data"]["sensor_id"], "last_received_at": r["data"]["last_received_at"],
                        "overdue_at": r["env"]["observed_at"],
                        "resumed_at": rfc3339(e7["received"]) if e7 else None,
                        "evidence": ev,
                        "_alert": e5, "_resumed": e7["env"]["event_id"] if e7 else None})
    return out


def _edges(snap, sessions, gaps, sensor, cut, computed_at) -> list[dict[str, Any]]:
    def edge(kind, source, target, semantics, rule, evidence):
        return {"type": kind, "source": source, "target": target, "semantics": semantics, "rule": rule,
                "evidence": evidence, "computed_at": computed_at}
    out = []
    for s in sessions:
        st = s["_start"]
        if st:
            out.append(edge("CONNECTED_TO", f"session:{s['session_id']}", f"service:{s['interface']}/{s['dst']}",
                            "observed", "sensor", [st["env"]["event_id"]]))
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
        if s["state"] != "sin continuación observada al corte" or not s["_start"]:
            continue
        st = s["_start"]["env"]
        beats = [r for r in snap if r["env"]["kind"] == "sensor.heartbeat" and r["env"]["boot_id"] == st["boot_id"]
                 and r["env"]["sequence"] > st["sequence"]]
        seen = [r for r in snap if r["env"]["kind"] == "collector.visibility"
                and r["received"] >= s["_start"]["received"]]
        ev = [st["event_id"]] + [r["env"]["event_id"] for r in beats[-1:] + seen]
        out.append(edge("NO_FURTHER_OBSERVATION", f"session:{s['session_id']}", f"cut:{rfc3339(cut)}",
                        "derived", "snapshot/1", ev))
    for g in gaps:
        out.append(edge("VISIBILITY_GAP", f"sensor:{sensor}", f"gap:{g['_alert']}", "derived", "timeout/1",
                        g["evidence"]))
        if g["_resumed"]:
            out.append(edge("VISIBILITY_GAP", f"gap:{g['_alert']}", f"recovery:{g['_resumed']}", "derived",
                            "timeout/1", g["evidence"]))
    return out


def _notes(c: Any, tenant: str, case_id: str, kind: str) -> list[dict[str, Any]]:
    return [body | {"actor": actor, "at": rfc3339(at)} for actor, at, body in c.execute(
        """SELECT actor, at, body FROM case_notes WHERE tenant_id=%s AND case_id=%s AND kind=%s ORDER BY id""",
        (tenant, case_id, kind))]


def reconstruct(st: Store, tenant: str, case_id: str, inferred: bool = False) -> dict[str, Any]:
    """Las cuatro vistas del caso al corte. `inferred` muestra las anotaciones del analista (ocultas por defecto)."""
    with st.connect() as c:
        sensor, cut = _case(c, tenant, case_id)
        snap = _snapshot(c, tenant, sensor, cut)
        decisions = _notes(c, tenant, case_id, "decision")
        notes = _notes(c, tenant, case_id, "inference") if inferred else []
    sessions, gaps = _sessions(snap), _gaps(snap)
    edges = _edges(snap, sessions, gaps, sensor, cut, rfc3339(st.now()))
    edges += [{"type": "INFERRED_RELATED_TO", "source": n["source"], "target": n["target"], "semantics": "inferred",
               "rule": "analyst", "evidence": n["evidence"], "justification": n["justification"],
               "alternative": n["alternative"], "confidence": "sin calibrar", "author": n["actor"],
               "computed_at": n["at"]} for n in notes]
    return {"case_id": case_id, "sensor_id": sensor, "cut": rfc3339(cut),
            "events": [_event(r) for r in snap],
            "sessions": [{k: v for k, v in s.items() if not k.startswith("_")} for s in sessions],
            "gaps": [{k: v for k, v in g.items() if not k.startswith("_")} for g in gaps],
            "edges": edges, "decisions": decisions, "artifacts": []}


def _cited(c: Any, tenant: str, case_id: str, evidence: Any) -> list[str]:
    sensor, cut = _case(c, tenant, case_id)
    if not isinstance(evidence, list) or not evidence or not all(isinstance(e, str) for e in evidence):
        raise CaseError("evidence_required")
    known = {r["env"]["event_id"] for r in _snapshot(c, tenant, sensor, cut)}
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
        return _note(st, c, tenant, case_id, "decision", actor, body)


def annotate(st: Store, tenant: str, case_id: str, actor: str, source: Any, target: Any, justification: Any,
             alternative: Any, evidence: Any) -> dict[str, Any]:
    """Hipótesis del analista (INFERRED_RELATED_TO): con alternativa, sin calibrar, nunca fusiona."""
    if not all(isinstance(n, str) and NODE.fullmatch(n) for n in (source, target)):
        raise CaseError("invalid_node")
    body = {"source": source, "target": target, "justification": _text(justification, "justification_required"),
            "alternative": _text(alternative, "alternative_required")}
    with st.connect() as c:
        body["evidence"] = _cited(c, tenant, case_id, evidence)
        return _note(st, c, tenant, case_id, "inference", actor, body)


def _note(st: Store, c: Any, tenant: str, case_id: str, kind: str, actor: str, body: dict[str, Any]) -> dict[str, Any]:
    at = st.now()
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
    print(f"CASO {r['case_id']} · sensor {r['sensor_id']} · corte {r['cut']}")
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
    for g in r["gaps"]:
        print(f"  {g['sensor_id']}: en duda desde {g['last_received_at']} · aviso {g['overdue_at']}"
              f" · reanudación {g['resumed_at'] or 'pendiente al corte'} [{refs(g['evidence'])}]")
    print("Aristas")
    for e in r["edges"]:
        print(f"  {e['source']} → {e['target']}  {e['type']} ({e['semantics']}, {e['rule']}) [{refs(e['evidence'])}]"
              + (f" alternativa: {e['alternative']} · {e['confidence']}" if e["semantics"] == "inferred" else ""))
    print("Artefactos: " + ("ninguno recogido" if not r["artifacts"] else str(len(r["artifacts"]))))
    for d in r["decisions"]:
        print(f"Decisión {d['at']} {d['actor']}: {d['decision']} — {d['justification']} [{refs(d['evidence'])}]")


if __name__ == "__main__":
    main()
