#!/usr/bin/env python3
"""Vista mínima del piloto IT (H01; diseño §9, «Salud y control» y «Tiempo y orden»).

Por sensor, tres fuentes que no se mezclan:
  latido    lo que el sensor declara en su último latido (producidos, en cola, perdidos…)
  colector  lo que mide el colector con su propio reloj de recepción: activo, silencio y huecos
  red       monitor de red: este candidato no tiene, y lo dice («sin_fuente»)
Más arranques con sus faltas de secuencia, incidencias, rechazos y eventos de ciclo de vida.

Por evento: hora observada tal cual, recepción del colector, desfase aparente, recibo y marca de
«recepción tardía» si llegó tras otro posterior del mismo arranque.

    python3 it/view.py --dsn ... --tenant T1 [--sensor S1 --events 20]
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from agent import rfc3339
from store import OVERDUE_S, Store

RULE = "it.credential_presented"   # regla del piloto: una presentación de credencial abre alerta; un sondeo no


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


NETWORK_SILENCE_S = 3 * 60   # tres lecturas perdidas del monitor de red, que lee cada minuto


def _faltas(seqs: list[int]) -> list[tuple[int, int]]:
    out, expected = [], 1
    for s in sorted(set(seqs)):
        if s > expected:
            out.append((expected, s - 1))
        expected = s + 1
    return out


def _network(c: Any, tenant: str, sensor: str, now: datetime, limit: float = NETWORK_SILENCE_S) -> dict[str, Any]:
    """Monitor de red: lo que cuentan los contadores de la pasarela entre las dos últimas lecturas.
    No depende de lo que declare el guest, así que puede contradecir su latido."""
    rows = c.execute("""SELECT received_at, from_sensor, to_sensor, dropped FROM network_observations
                        WHERE tenant_id=%s AND sensor_id=%s ORDER BY id DESC LIMIT 2""", (tenant, sensor)).fetchall()
    if not rows:
        return {"state": "sin_fuente"}
    at, out_, in_, dropped = rows[0]
    if (now - at).total_seconds() > limit:
        return {"state": "silencio", "since": at}
    if len(rows) == 1:
        return {"state": "primera_lectura", "at": at}
    _, out0, in0, dropped0 = rows[1]

    def delta(new: int, old: int) -> int:   # contadores reiniciados (ACL recargada): cuenta desde cero
        return new - old if new >= old else new
    d_out = delta(out_, out0)
    return {"state": "trafico" if d_out else "sin_trafico", "at": at, "from_sensor": d_out,
            "to_sensor": delta(in_, in0), "dropped": {k: delta(v, dropped0.get(k, 0)) for k, v in dropped.items()}}


def sensors(st: Store, tenant: str, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    limit = OVERDUE_S
    with st.connect() as c:
        names = [r[0] for r in c.execute(
            """SELECT sensor_id FROM originals WHERE tenant_id=%s AND kind <> 'collector.visibility' UNION
               SELECT sensor_id FROM sensor_certs WHERE tenant_id=%s ORDER BY 1""", (tenant, tenant))]
        out = []
        for s in names:
            beats = c.execute("""SELECT received_at, raw FROM originals WHERE tenant_id=%s AND sensor_id=%s
                                 AND kind='sensor.heartbeat' ORDER BY received_at""", (tenant, s)).fetchall()
            # Hueco: de la última recepción de latido a la reanudación, la primera recepción tras el plazo.
            huecos = [(a[0], c.execute("""SELECT min(received_at) FROM originals WHERE tenant_id=%s AND sensor_id=%s
                                          AND received_at > %s""",
                                       (tenant, s, a[0] + timedelta(seconds=limit))).fetchone()[0])
                      for a, b in zip(beats, beats[1:]) if (b[0] - a[0]).total_seconds() > limit]
            if not beats:
                col = {"state": "nunca_visto", "since": None, "huecos": []}
            elif (now - beats[-1][0]).total_seconds() > limit:
                col = {"state": "silencio", "since": beats[-1][0], "huecos": huecos}
            else:
                col = {"state": "activo", "since": None, "huecos": huecos}
            boots = []
            for boot, first, seqs in c.execute(
                    """SELECT boot_id, min(received_at), array_agg(sequence) FROM originals
                       WHERE tenant_id=%s AND sensor_id=%s GROUP BY boot_id ORDER BY 2, 1""", (tenant, s)):
                boots.append({"boot_id": boot, "first_received_at": first, "received": len(seqs),
                              "last_sequence": max(seqs), "faltas": _faltas(seqs)})
            lifecycle = [json.loads(bytes(r[0])).get("event") for r in c.execute(
                """SELECT raw FROM originals WHERE tenant_id=%s AND sensor_id=%s AND kind='sensor.lifecycle'
                   ORDER BY received_at""", (tenant, s))]
            incidents = c.execute("SELECT count(*) FROM incidents WHERE tenant_id=%s AND sensor_id=%s",
                                  (tenant, s)).fetchone()[0]
            rejections = dict(c.execute("""SELECT reason, sum(n)::bigint FROM rejections WHERE tenant_id=%s
                                           AND sensor_id=%s GROUP BY 1""", (tenant, s)).fetchall())
            latido = json.loads(bytes(beats[-1][1])) if beats else None
            cred = c.execute("""SELECT bool_or(revoked_at IS NULL AND not_after > %s), bool_or(revoked_at IS NULL),
                                count(*) FROM sensor_certs WHERE tenant_id=%s AND sensor_id=%s""",
                             (now, tenant, s)).fetchone()
            credencial = ("sin_alta" if not cred[2] else "activa" if cred[0] else
                          "caducada" if cred[1] else "revocada")
            out.append({"sensor_id": s, "credencial": credencial, "latido": latido, "colector": col, "red": _network(c, tenant, s, now),
                        "boots": boots, "lifecycle": lifecycle, "incidents": incidents, "impugnada": incidents > 0,
                        "rejections": rejections})
    return out


def alerts(st: Store, tenant: str) -> list[dict[str, Any]]:
    """Alertas de la regla RULE: cada auth.result (presentación de credencial) con sus evidencias,
    la propia presentación y la petición que la trajo, y el recibo del colector."""
    with st.connect() as c:
        rows = c.execute("""SELECT a.sensor_id, a.event_id, a.envelope, a.received_at, a.receipt_id, p.event_id
                            FROM originals a LEFT JOIN originals p
                              ON p.tenant_id = a.tenant_id AND p.event_id = a.envelope->>'parent_event_id'
                            WHERE a.tenant_id=%s AND a.kind='auth.result' ORDER BY a.received_at""",
                         (tenant,)).fetchall()
    # El padre sólo se resuelve dentro del tenant: uno ajeno cuenta como uno que aún no llegó.
    return [{"rule": RULE, "sensor_id": s, "session_id": env.get("session_id"), "received_at": rfc3339(rec),
             "observed_at": env.get("observed_at"), "receipt_id": str(receipt),
             "evidence": [str(eid)] + ([str(parent)] if parent else []),
             "parent": "pendiente" if env.get("parent_event_id") and not parent else None}
            for s, eid, env, rec, receipt, parent in rows]


def events(st: Store, tenant: str, sensor: str, limit: int = 100) -> list[dict[str, Any]]:
    with st.connect() as c:
        rows = c.execute("""SELECT envelope, received_at, receipt_id FROM originals WHERE tenant_id=%s AND sensor_id=%s
                            ORDER BY received_at DESC LIMIT %s""", (tenant, sensor, limit)).fetchall()
    out = []
    for env, received, receipt in rows:
        obs = env.get("observed_at")
        out.append({"event_id": env["event_id"], "kind": env["kind"], "session_id": env.get("session_id"),
                    "parent_event_id": env.get("parent_event_id"), "boot_id": env["boot_id"],
                    "sequence": env["sequence"], "observed_at": obs, "received_at": rfc3339(received),
                    "apparent_skew_s": round((parse_ts(obs) - received).total_seconds()) if obs else None,
                    "clock": env.get("clock"), "receipt_id": str(receipt), "_received": received})
    for e in out:   # «recepción tardía»: llegó tras otro de secuencia mayor del mismo arranque
        e["late"] = any(o["boot_id"] == e["boot_id"] and o["sequence"] > e["sequence"]
                        and o["_received"] < e["_received"] for o in out)
    for e in out:
        del e["_received"]
    return sorted(out, key=lambda e: (e["boot_id"], e["sequence"]))


def main() -> None:
    from store import new_signing_key
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--sensor")
    ap.add_argument("--events", type=int, default=20)
    a = ap.parse_args()
    st = Store(a.dsn, "view", new_signing_key())
    for al in alerts(st, a.tenant):
        if not a.sensor or al["sensor_id"] == a.sensor:
            print(f"ALERTA {al['rule']} {al['sensor_id']} sesión={al['session_id']} obs={al['observed_at']}"
                  f" rec={al['received_at']} recibo={al['receipt_id'][:8]} evidencias={','.join(al['evidence'])}"
                  + (" padre=pendiente" if al["parent"] else ""))
    for s in sensors(st, a.tenant):
        if a.sensor and s["sensor_id"] != a.sensor:
            continue
        col, lat = s["colector"], s["latido"] or {}
        print(f"{s['sensor_id']}: credencial={s['credencial']} · colector={col['state']}"
              + (f" desde {rfc3339(col['since'])}" if col["since"] else "")
              + f" · latido: producidos={lat.get('produced', '?')} en_cola={lat.get('queued', '?')}"
              f" perdidos={lat.get('lost', '?')}{' (magnitud desconocida)' if lat.get('lost_unknown') else ''}"
              f" · red={s['red']['state']} · incidencias={s['incidents']}{' (fuente impugnada)' if s['impugnada'] else ''}"
              f" · rechazos={s['rejections']}")
        for b, e in col["huecos"]:
            print(f"   hueco {rfc3339(b)} → reanudado {rfc3339(e)}")
        for b in s["boots"]:
            print(f"   arranque {b['boot_id']} desde {rfc3339(b['first_received_at'])}: {b['received']} recibidos,"
                  f" faltan {b['faltas'] or 'ninguna'}")
        for e in events(st, a.tenant, s["sensor_id"], a.events):
            print(f"   {e['boot_id'][:8]}#{e['sequence']:<5} {e['kind']:<18} obs={e['observed_at']}"
                  f" rec={e['received_at']} desfase≈{e['apparent_skew_s']}s reloj={e['clock']['state']}"
                  f" recibo={e['receipt_id'][:8]}{' recepción-tardía' if e['late'] else ''}")


if __name__ == "__main__":
    main()
