"""Instrumentación del piloto IT (H05; diseño «Acta de piloto» y «Operación de release»).

Lo entregable en el repositorio, separado de la evidencia del cliente:

- check_plan(): huecos del preacuerdo (caso de uso, segmento, escáneres previstos, población, operadores,
  ventanas, datos permitidos, método de comparación, responsables y parada).
- assign(): triage con logs y con consola en escenarios comparables. Cada operador hace cada escenario una
  vez, la mitad en cada brazo, y cada escenario pasa por los dos brazos; el orden sale de una semilla registrada.
  Quien adjudica sólo ve un código opaco por tarea, ni el brazo ni el operador (comparación ciega). La
  semilla reproduce los códigos: la guarda quien coordina el piloto hasta cerrar la adjudicación.
- measure(): p50/p90/p95/p99 por métrica con n e intervalo del 95 % sin suponer distribución, o
  «pendiente» con el n que haría falta; proporciones con intervalo de Wilson; intentos fallidos contados
  aparte. Sólo cuentan observaciones en vivo del tenant del piloto: lo sintético nunca sustituye al piloto
  (investigación, «Variables desconocidas y cómo medirlas sin falsa precisión»).
- psirt(): ejercicio del titular y el suplente del PSIRT, de la recepción CVD al informe final, contra
  los plazos del art. 14 del Reglamento (UE) 2024/2847 (CRA): aviso inicial 24 h y notificación 72 h desde
  el conocimiento; informe final 14 días tras la medida correctora (vulnerabilidad explotada
  activamente) o un mes tras la notificación (incidente grave). Cada envío necesita su acuse. Si el
  supuesto aplica lo decide su responsable, a la fecha de la release: sin esa decisión, pendiente.
- record(): el acta de piloto en borrador. Separa lo observado, los objetivos acordados (SLO sólo sobre lo
  medido; PLUG-001: el objetivo se fija después del piloto) y lo pendiente. Promover exige todas las
  mediciones y un ejercicio PSIRT superado; si falta algo, la decisión queda pendiente y el acta dice qué
  observación la resolvería. Corregir/repetir nombra el hallazgo que lo exige. Las firmas son de personas.

    python3 it/pilot.py plan plan.json                       # huecos del preacuerdo (sale con 1 si hay)
    python3 it/pilot.py assign plan.json --scenarios escenarios.txt --seed N \
        --out asignacion.json --adjudication adjudicacion.json   # la segunda, sólo para quien adjudica
    python3 it/pilot.py measure plan.json observaciones.jsonl
    python3 it/pilot.py psirt ejercicio.json
    python3 it/pilot.py record plan.json observaciones.jsonl --psirt ejercicio.json [--psirt …] \
        --proposal propuesta.json --out acta.json
"""
from __future__ import annotations

import hashlib
import math
import argparse
import calendar
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

ARMS = ("logs", "consola")
COMPARISONS = ("ciega", "contrabalanceada")
# métrica -> cuantiles (tiempos y cargas), proporciones (por intento) y totales
QUANTILES = {"install_s": (0.5, 0.9), "first_event_s": (0.5, 0.9), "search_ms": (0.95,),
             "ingest_eps": (0.5, 0.95, 0.99), "queue_bytes": (0.95,), "recovery_s": (0.5, 0.9)}
PROPORTIONS = ("decision_ok", "attribution_ok", "session_resolved", "export_verified", "source_covered")
TOTALS = ("events_produced", "events_lost", "cost_eur", "support_h")
LIVE = "live"            # clase de procedencia, como ingest.provenance del laboratorio
Z95 = 1.959964
# CRA art. 14: apartados 2 (vulnerabilidad explotada activamente) y 4 (incidente grave)
SITUATIONS = {"vulnerabilidad explotada activamente": ("recepcion_cvd", "conocimiento", "triaje", "mitigacion",
                                                      "medida_correctora"),
             "incidente grave": ("conocimiento", "triaje", "mitigacion")}
SUBMISSIONS = ("aviso_inicial", "notificacion", "informe_final")
REPORTING_FROM = "2026-09-11"   # art. 71.2: obligaciones de notificación del art. 14
DECISIONS = ("promover", "corregir_repetir", "suspender")
PLAN_TEXT = ("pilot_id", "tenant_id", "version", "use_case", "segment", "allowed_data",
             "network_owner", "data_owner", "stop_mechanism")


class PilotError(ValueError):
    pass


def _when(s: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _windows_ok(windows: Any) -> bool:
    if not isinstance(windows, list) or not windows:
        return False
    for w in windows:
        a, b = (_when(w.get("from")), _when(w.get("to"))) if isinstance(w, dict) else (None, None)
        if a is None or b is None or a.tzinfo is None or b.tzinfo is None or b <= a:
            return False
    return True


def check_plan(plan: dict[str, Any]) -> list[str]:
    """Campos del preacuerdo que faltan o no valen. Vacío: el preacuerdo está completo."""
    gaps = [k for k in PLAN_TEXT if not isinstance(plan.get(k), str) or not plan[k].strip()]
    if not isinstance(plan.get("expected_scanners"), list):
        gaps.append("expected_scanners")   # se declaran aunque no haya ninguno
    pop = plan.get("population")
    if not isinstance(pop, dict) or not all(isinstance(pop.get(k), int) and pop[k] > 0
                                            for k in ("sensors", "consoles")):
        gaps.append("population")
    ops = plan.get("operators")
    if not isinstance(ops, list) or len({o.get("id") for o in ops if isinstance(o, dict) and o.get("id")}) < 2:
        gaps.append("operators")           # dos operadores distintos (diseño: «tareas de los dos operadores»)
    if not _windows_ok(plan.get("windows")):
        gaps.append("windows")
    if plan.get("comparison") not in COMPARISONS:
        gaps.append("comparison")
    return gaps


def assign(plan: dict[str, Any], scenarios: list[str], seed: int) -> dict[str, Any]:
    """Asignación contrabalanceada de escenarios a operadores y brazos, con códigos para adjudicar a ciegas."""
    gaps = check_plan(plan)
    if gaps:
        raise PilotError("plan_incomplete:" + ",".join(gaps))
    if len(scenarios) < 2 or len(scenarios) % 2 or len(set(scenarios)) != len(scenarios):
        raise PilotError("scenarios_unbalanced")   # número par de escenarios distintos: mitad por brazo
    ops = [o["id"] for o in plan["operators"]]
    rng = random.Random(seed)
    tasks = []
    for i, op in enumerate(ops):
        order = list(scenarios)
        rng.shuffle(order)
        for n, sc in enumerate(order, 1):
            arm = ARMS[(i + scenarios.index(sc)) % 2]
            code = hashlib.sha256(f"{plan['pilot_id']}|{seed}|{op}|{sc}".encode()).hexdigest()[:12]
            tasks.append({"operator": op, "scenario": sc, "arm": arm, "order": n, "code": code})
    adjudication = [{"code": t["code"], "scenario": t["scenario"]} for t in tasks]
    rng.shuffle(adjudication)
    return {"pilot_id": plan["pilot_id"], "comparison": plan["comparison"], "seed": seed,
            "tasks": tasks, "adjudication": adjudication}


def _ranks(n: int, q: float) -> tuple[int, int] | None:
    """Rangos (1..n) de los estadísticos de orden que acotan el cuantil q con confianza >= 95 %.

    Con B ~ Bin(n, q): el inferior es el mayor r con P(B < r) <= 0,025 y el superior el menor r con
    P(B >= r) <= 0,025. No existen si (1-q)^n o q^n pasan de 0,025.
    """
    cdf, acc = [], 0.0                              # cdf[k] = P(B <= k); pmf en logaritmos (sin subdesbordar)
    for k in range(n + 1):
        acc += math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
                        + k * math.log(q) + (n - k) * math.log1p(-q))
        cdf.append(acc)
    lo = [r for r in range(1, n + 1) if cdf[r - 1] <= 0.025]
    hi = [r for r in range(1, n + 1) if 1 - cdf[r - 1] <= 0.025]
    return (lo[-1], hi[0]) if lo and hi else None


def _need_n(q: float) -> int:
    """Menor n con el que el intervalo del cuantil q existe: max(q, 1-q)^n <= 0,025."""
    n = math.ceil(math.log(0.025) / math.log(max(q, 1 - q)))
    while _ranks(n, q) is None:                    # por redondeo en el límite
        n += 1
    return n


def _quantile(values: list[float], q: float) -> dict[str, Any]:
    xs, n = sorted(values), len(values)
    out: dict[str, Any] = {"n": n, "value": xs[math.ceil(q * n) - 1] if n else None, "ci95": None}
    r = _ranks(n, q) if n else None
    if r:
        out.update(ci95=[xs[r[0] - 1], xs[r[1] - 1]], status="medido")
    else:
        out.update(status="pendiente", need_n=_need_n(q))
    return out


def _wilson(k: int, n: int) -> dict[str, Any]:
    if not n:
        return {"n": 0, "value": None, "ci95": None, "status": "pendiente"}
    p = k / n
    d = 1 + Z95 ** 2 / n
    c = (p + Z95 ** 2 / (2 * n)) / d
    h = Z95 * math.sqrt(p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) / d
    return {"n": n, "value": p, "ci95": [c - h, c + h], "status": "medido"}


def measure(plan: dict[str, Any], observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Resumen por métrica de las observaciones en vivo del tenant del piloto."""
    rejected: dict[str, int] = {}
    by: dict[str, list[dict[str, Any]]] = {}
    for o in observations:
        why = ("otro tenant" if o.get("tenant_id") != plan["tenant_id"] else
               None if o.get("provenance") == LIVE else str(o.get("provenance") or "sin clase de procedencia"))
        if why is None and o.get("metric") not in (*QUANTILES, *PROPORTIONS, *TOTALS):
            why = "métrica desconocida"
        if why:
            rejected[why] = rejected.get(why, 0) + 1
        else:
            by.setdefault(o["metric"], []).append(o)
    metrics: dict[str, Any] = {}
    for name, qs in QUANTILES.items():
        rows = by.get(name, [])
        ok = [float(o["value"]) for o in rows if o.get("ok", True) and o.get("value") is not None]
        m: dict[str, Any] = {"attempts": len(rows), "failed": len(rows) - len(ok), "success": _wilson(len(ok), len(rows))}
        for q in qs:
            m[f"p{round(q * 100)}"] = _quantile(ok, q)
        metrics[name] = m
    for name in PROPORTIONS:
        rows = by.get(name, [])
        metrics[name] = _wilson(sum(o.get("value") is True for o in rows), len(rows))
    for name in TOTALS:
        vals = [o.get("value") for o in by.get(name, [])]
        metrics[name] = {"n": len(vals), "value": None if not vals or None in vals else sum(vals),
                         "status": "pendiente" if not vals else "desconocida" if None in vals else "medido"}
    prod, lost = metrics["events_produced"], metrics["events_lost"]
    if prod["status"] == "pendiente" or lost["status"] == "pendiente":
        metrics["loss"] = {"value": None, "status": "pendiente"}
    elif "desconocida" in (prod["status"], lost["status"]) or not prod["value"]:
        metrics["loss"] = {"value": None, "status": "desconocida"}   # una pérdida de tamaño desconocido no es cero
    else:
        metrics["loss"] = {"value": lost["value"] / prod["value"], "status": "medido"}
    cost = metrics["cost_eur"]
    metrics["cost_per_sensor"] = {"value": cost["value"] / plan["population"]["sensors"]
                                  if cost["status"] == "medido" else None, "status": cost["status"]}
    return {"pilot_id": plan["pilot_id"], "tenant_id": plan["tenant_id"], "metrics": metrics, "rejected": rejected}


def _rfc(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plus_month(d: datetime) -> datetime:
    y, m = (d.year + 1, 1) if d.month == 12 else (d.year, d.month + 1)
    return d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))


def psirt(x: dict[str, Any]) -> dict[str, Any]:
    """Resultado de un ejercicio PSIRT: plazos, acuses, pasos y participación del titular y el suplente."""
    situation = x.get("situation")
    if situation not in SITUATIONS:
        raise PilotError("unknown_situation")
    first: dict[str, dict[str, Any]] = {}
    for e in sorted(x.get("events", []), key=lambda e: _when(e.get("at")) or datetime.max.replace(tzinfo=timezone.utc)):
        if _when(e.get("at")) is not None:
            first.setdefault(e.get("step"), e)
    at = {k: _when(e["at"]) for k, e in first.items()}
    app = x.get("applicability") or {}
    decided = all(app.get(k) for k in ("decided_by", "as_of", "basis")) and isinstance(app.get("applies"), bool)
    aware = at.get("conocimiento")
    due: dict[str, datetime | None] = {"aviso_inicial": aware and aware + timedelta(hours=24),
                                       "notificacion": aware and aware + timedelta(hours=72)}
    if situation == "incidente grave":
        due["informe_final"] = at.get("notificacion") and _plus_month(at["notificacion"])
    else:
        due["informe_final"] = at.get("medida_correctora") and at["medida_correctora"] + timedelta(days=14)
    deadlines = {}
    for k in SUBMISSIONS:
        if decided and not app["applies"]:
            status = "no aplicable"
        elif due[k] is None or k not in at:
            status = "pendiente"
        else:
            status = "cumplido" if at[k] <= due[k] else "incumplido"
        deadlines[k] = {"due": due[k] and _rfc(due[k]), "at": k in at and _rfc(at[k]) or None, "status": status}
    missing_steps = [k for k in SITUATIONS[situation] if k not in at]
    missing_acks = [k for k in SUBMISSIONS if k in first and not (first[k].get("ack") or {}).get("from")]
    who = {e.get("by") for e in first.values()}
    participants = {"holder": bool(x.get("holder")) and x["holder"] in who,
                    "deputy": bool(x.get("deputy")) and x["deputy"] in who and x["deputy"] != x.get("holder")}
    if not decided:
        result = "pendiente"
    elif missing_steps or missing_acks or not all(participants.values()) or \
            any(d["status"] in ("incumplido", "pendiente") for d in deadlines.values()):
        result = "no superado"
    else:
        result = "no aplicable" if not app["applies"] else "superado"
    return {"exercise_id": x.get("exercise_id"), "situation": situation, "applicability": app if decided else None,
            "reporting_obligations_from": REPORTING_FROM, "deadlines": deadlines, "missing_steps": missing_steps,
            "missing_acks": missing_acks, "participants": participants, "result": result}


def _observed(measured: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out = {}
    for name, m in measured["metrics"].items():
        if name in QUANTILES:
            out[f"{name}.success"] = m["success"]
            out.update({f"{name}.{k}": v for k, v in m.items() if k.startswith("p")})
        else:
            out[name] = m
    return out


def record(plan: dict[str, Any], measured: dict[str, Any], exercises: list[dict[str, Any]],
           proposal: dict[str, Any]) -> dict[str, Any]:
    """Acta de piloto (borrador sin firmar) con la decisión que sostienen los datos."""
    gaps = check_plan(plan)
    if gaps:
        raise PilotError("plan_incomplete:" + ",".join(gaps))
    if measured.get("tenant_id") != plan["tenant_id"] or measured.get("pilot_id") != plan["pilot_id"]:
        raise PilotError("measures_of_another_pilot")
    requested = proposal.get("decision")
    if requested not in DECISIONS:
        raise PilotError("unknown_decision")
    findings = [f for f in proposal.get("repeat_findings") or [] if isinstance(f, str) and f.strip()]
    if requested == "corregir_repetir" and not findings:
        raise PilotError("repeat_without_finding")
    observed = _observed(measured)
    slo = proposal.get("slo") or {}
    for k in slo:
        if observed.get(k, {}).get("status") != "medido":
            raise PilotError(f"slo_unmeasured:{k}")
    pending: list[dict[str, Any]] = []
    for k, m in observed.items():
        if k.endswith(".success") or m["status"] == "medido":
            continue
        if "need_n" in m:
            pending.append({"what": k, "have_n": m["n"], "need_n": m["need_n"]})
        elif m["status"] == "desconocida":
            pending.append({"what": k, "need": "medir su magnitud: hay observaciones de tamaño desconocido"})
        else:
            pending.append({"what": k, "need": "observaciones en vivo del piloto"})
    if not any(x.get("result") in ("superado", "no aplicable") for x in exercises):
        pending.append({"what": "psirt", "need": "un ejercicio superado o no aplicable por decisión de su responsable"})
    decision = "pendiente" if requested == "promover" and pending else requested
    return {"format": "winnie-pilot-record/1", "pilot_id": plan["pilot_id"], "tenant_id": plan["tenant_id"],
            "version": plan["version"], "status": "borrador sin firmar", "requested": requested,
            "decision": decision, "observed": observed, "excluded": measured.get("rejected", {}),
            "targets": {"slo": slo, "support": proposal.get("support")},
            "psirt": [{"exercise_id": x.get("exercise_id"), "situation": x.get("situation"), "result": x.get("result")}
                      for x in exercises],
            "pending": pending, "repeat_findings": findings,
            "signatures_pending": ["cliente", plan["network_owner"], plan["data_owner"],
                                   "responsable de aplicabilidad (CRA)", "responsable de producto"]}


# -- CLI ----------------------------------------------------------------------------------------------
def _load(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _lines(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _write(path: str, doc: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", help="comprueba el preacuerdo")
    p.add_argument("plan")
    a = sub.add_parser("assign", help="asignación contrabalanceada y códigos para adjudicar a ciegas")
    a.add_argument("plan")
    a.add_argument("--scenarios", required=True, help="un escenario de triage por línea")
    a.add_argument("--seed", type=int, required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--adjudication", required=True)
    m = sub.add_parser("measure", help="resumen de las observaciones en vivo")
    m.add_argument("plan")
    m.add_argument("observations")
    x = sub.add_parser("psirt", help="resultado de un ejercicio PSIRT")
    x.add_argument("exercise")
    r = sub.add_parser("record", help="acta de piloto en borrador")
    r.add_argument("plan")
    r.add_argument("observations")
    r.add_argument("--psirt", action="append", default=[])
    r.add_argument("--proposal", required=True)
    r.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            gaps = check_plan(_load(args.plan))
            print("falta en el preacuerdo: " + ", ".join(gaps) if gaps else "preacuerdo completo")
            return 1 if gaps else 0
        plan = _load(args.plan) if hasattr(args, "plan") else None
        if args.cmd == "assign":
            with open(args.scenarios, encoding="utf-8") as f:
                scenarios = [c.strip() for c in f if c.strip()]
            doc = assign(plan, scenarios, args.seed)
            _write(args.adjudication, {"pilot_id": doc["pilot_id"], "adjudication": doc["adjudication"]})
            _write(args.out, {k: v for k, v in doc.items() if k != "adjudication"})
            print(f"{len(doc['tasks'])} tareas; semilla {args.seed} (guárdala hasta cerrar la adjudicación)")
        elif args.cmd == "measure":
            print(json.dumps(measure(plan, _lines(args.observations)), ensure_ascii=False, indent=2))
        elif args.cmd == "psirt":
            print(json.dumps(psirt(_load(args.exercise)), ensure_ascii=False, indent=2))
        else:
            acta = record(plan, measure(plan, _lines(args.observations)), [psirt(_load(e)) for e in args.psirt],
                          _load(args.proposal))
            _write(args.out, acta)
            print(f"acta {args.out}: decisión {acta['decision']}; pendiente {len(acta['pending'])}")
    except (PilotError, OSError, ValueError) as err:
        print(f"rechazado: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
