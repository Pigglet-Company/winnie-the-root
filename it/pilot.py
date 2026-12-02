#!/usr/bin/env python3
"""Instrumentación del piloto IT (H05; diseño «Acta de piloto» y «Operación de release»).

Lo entregable en el repositorio, separado de la evidencia del cliente:

- check_plan(): huecos del preacuerdo (caso de uso, segmento, escáneres previstos, población, topología,
  perfil, operadores, ventanas, datos permitidos, método de comparación, responsables y parada).
- assign(): triage con logs y con consola en escenarios comparables. Cada operador hace cada escenario una
  vez, la mitad en cada brazo, y cada escenario pasa por los dos brazos. El orden alterna los brazos y el
  brazo con el que se empieza cambia de un operador al siguiente (orden contrabalanceado). Cada tarea lleva
  un código opaco (HMAC con la semilla): con comparación ciega, quien adjudica sólo ve código y escenario.
  La semilla, larga y secreta, reproduce la asignación: la guarda quien coordina hasta cerrar la adjudicación.
- measure(): cuantiles por métrica con n e intervalo del 95 % sin suponer distribución, o «pendiente» con
  el n que haría falta; la carga, además, por sensor y protocolo; proporciones con intervalo de Wilson, y
  las del triage por brazo; intentos fallidos contados aparte; coste por sensor y mes desglosado. Sólo
  cuentan observaciones en vivo del tenant del piloto y dentro de sus ventanas: lo sintético nunca sustituye
  al piloto (investigación, «Variables desconocidas y cómo medirlas sin falsa precisión»).
- psirt(): ejercicio del titular y el suplente del PSIRT, de la recepción CVD al informe final, contra
  los plazos del art. 14 del Reglamento (UE) 2024/2847 (CRA): aviso inicial 24 h y notificación 72 h desde
  el conocimiento; informe final 14 días tras la medida correctora (vulnerabilidad explotada
  activamente) o un mes tras la notificación (incidente grave). Cada envío necesita su acuse. Si el
  supuesto aplica lo decide su responsable para una release y a una fecha: sin esa decisión, pendiente.
- record(): el acta de piloto en borrador. Separa lo observado, los objetivos acordados (SLO sólo sobre lo
  medido; PLUG-001: el objetivo se fija después del piloto), lo pendiente y los límites (este cliente,
  perfil y topología). Promover exige todas las mediciones, la comparación por brazo y un ejercicio PSIRT
  superado para la versión pilotada; si falta algo, la decisión queda pendiente y el acta dice qué
  observación la resolvería. Corregir/repetir nombra el hallazgo que lo exige. Las firmas son de personas.

    python3 it/pilot.py plan plan.json                       # huecos del preacuerdo (sale con 1 si hay)
    python3 it/pilot.py assign plan.json --scenarios escenarios.txt [--seed S] \
        --out asignacion.json --adjudication adjudicacion.json   # la segunda, sólo para quien adjudica
    python3 it/pilot.py measure plan.json observaciones.jsonl [--assignment asignacion.json]
    python3 it/pilot.py psirt ejercicio.json
    python3 it/pilot.py record plan.json observaciones.jsonl --assignment asignacion.json \
        --psirt ejercicio.json [--psirt …] --proposal propuesta.json --out acta.json
"""
from __future__ import annotations

import argparse
import calendar
import hashlib
import hmac
import json
import math
import random
import secrets
import sys
from datetime import date, datetime, timedelta, timezone
from typing import Any

ARMS = ("logs", "consola")
COMPARISONS = ("contrabalanceada", "ciega")   # ciega: además, quien adjudica no ve el brazo
MIN_SEED = 16
# Carga (investigación, «Carga prevista»): p50/p95/p99, también por sensor y protocolo
LOAD = ("ingest_eps", "bytes_per_event", "artifact_bytes_day", "concurrent_sessions", "ingest_search_ms",
        "index_growth_bytes_day")
# métrica -> cuantiles (tiempos, acciones y cargas), proporciones (por intento o tarea) y totales
QUANTILES = {"install_s": (0.5, 0.9), "install_actions": (0.5, 0.9), "first_event_s": (0.5, 0.9),
             "search_ms": (0.95,), **{k: (0.5, 0.95, 0.99) for k in LOAD}, "queue_bytes": (0.95,),
             "recovery_s": (0.5, 0.9)}
TASK_PROPORTIONS = ("decision_ok", "attribution_ok", "session_resolved")   # por tarea de triage
PROPORTIONS = (*TASK_PROPORTIONS, "export_verified", "source_covered")
TOTALS = ("events_produced", "events_lost", "cost_eur", "support_h")
LIVE = "live"            # clase de procedencia, como ingest.provenance del laboratorio
Z95 = 1.959964
MEASURED, PENDING, UNKNOWN = "medido", "pendiente", "desconocida"
PASSED, FAILED, NOT_APPLICABLE = "superado", "no superado", "no aplicable"
# CRA art. 14: apartados 2 (vulnerabilidad explotada activamente) y 4 (incidente grave)
SITUATIONS = {"vulnerabilidad explotada activamente": ("recepcion_cvd", "conocimiento", "triaje", "mitigacion",
                                                      "medida_correctora"),
              "incidente grave": ("conocimiento", "triaje", "mitigacion")}
SUBMISSIONS = ("aviso_inicial", "notificacion", "informe_final")
REPORTING_FROM = "2026-09-11"   # art. 71.2: desde aquí obligan las notificaciones del art. 14
DECISIONS = ("promover", "corregir_repetir", "suspender")
PLAN_TEXT = ("pilot_id", "tenant_id", "version", "use_case", "segment", "profile", "topology", "allowed_data",
             "network_owner", "data_owner", "stop_mechanism")


class PilotError(ValueError):
    pass


def _when(s: Any) -> datetime | None:
    """Instante con zona horaria; sin ella no se sabe cuándo fue y no vale."""
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None


def _windows(plan: dict[str, Any]) -> list[tuple[datetime, datetime]] | None:
    ws = plan.get("windows")
    if not isinstance(ws, list) or not ws or not all(isinstance(w, dict) for w in ws):
        return None
    out = [(_when(w.get("from")), _when(w.get("to"))) for w in ws]
    return out if all(a and b and a < b for a, b in out) else None   # type: ignore[misc]


def check_plan(plan: Any) -> list[str]:
    """Campos del preacuerdo que faltan o no valen. Vacío: el preacuerdo está completo."""
    if not isinstance(plan, dict):
        return ["plan"]
    gaps = [k for k in PLAN_TEXT if not isinstance(plan.get(k), str) or not plan[k].strip()]
    if not isinstance(plan.get("expected_scanners"), list):
        gaps.append("expected_scanners")   # se declaran aunque no haya ninguno
    pop = plan.get("population")
    if not isinstance(pop, dict) or not all(isinstance(pop.get(k), int) and not isinstance(pop[k], bool)
                                            and pop[k] > 0 for k in ("sensors", "consoles")):
        gaps.append("population")
    ops = plan.get("operators")
    ids = [o.get("id") if isinstance(o, dict) else None for o in ops] if isinstance(ops, list) else []
    if len(ids) < 2 or not all(isinstance(i, str) and i.strip() for i in ids) or len(set(ids)) != len(ids):
        gaps.append("operators")           # dos o más operadores distintos (diseño: «tareas de los dos operadores»)
    if _windows(plan) is None:
        gaps.append("windows")
    if plan.get("comparison") not in COMPARISONS:
        gaps.append("comparison")
    return gaps


def _require_plan(plan: Any) -> None:
    gaps = check_plan(plan)
    if gaps:
        raise PilotError("plan_incomplete:" + ",".join(gaps))


def assign(plan: dict[str, Any], scenarios: list[str], seed: str) -> dict[str, Any]:
    """Asignación contrabalanceada de escenarios a operadores y brazos, con códigos para adjudicar a ciegas."""
    _require_plan(plan)
    if not isinstance(seed, str) or len(seed) < MIN_SEED:
        raise PilotError("weak_seed")      # una semilla corta se adivina probando, y con ella los códigos
    if len(scenarios) < 2 or len(scenarios) % 2 or len(set(scenarios)) != len(scenarios):
        raise PilotError("scenarios_unbalanced")   # número par de escenarios distintos: mitad por brazo
    rng = random.Random(seed)
    flipped = set(rng.sample(scenarios, len(scenarios) // 2))
    tasks = []
    for i, op in enumerate(o["id"] for o in plan["operators"]):
        by_arm: dict[str, list[str]] = {arm: [] for arm in ARMS}
        for sc in scenarios:
            by_arm[ARMS[(i + (sc in flipped)) % 2]].append(sc)
        for group in by_arm.values():
            rng.shuffle(group)
        first, second = ARMS[i % 2], ARMS[(i + 1) % 2]   # alterna brazos; el primero cambia por operador
        order = [pair for both in zip(by_arm[first], by_arm[second]) for pair in ((both[0], first), (both[1], second))]
        for n, (sc, arm) in enumerate(order, 1):
            code = hmac.new(seed.encode(), f"{plan['pilot_id']}|{op}|{sc}".encode(), hashlib.sha256).hexdigest()[:16]
            tasks.append({"operator": op, "scenario": sc, "arm": arm, "order": n, "code": code})
    blind = plan["comparison"] == "ciega"
    adjudication = [{"code": t["code"], "scenario": t["scenario"], **({} if blind else {"arm": t["arm"]})}
                    for t in tasks]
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
        out.update(ci95=[xs[r[0] - 1], xs[r[1] - 1]], status=MEASURED)
    else:
        out.update(status=PENDING, need_n=_need_n(q))
    return out


def _quantiles(values: list[float], qs: tuple[float, ...]) -> dict[str, Any]:
    return {f"p{round(q * 100)}": _quantile(values, q) for q in qs}


def _wilson(k: int, n: int) -> dict[str, Any]:
    if not n:
        return {"n": 0, "value": None, "ci95": None, "status": PENDING}
    p = k / n
    d = 1 + Z95 ** 2 / n
    c = (p + Z95 ** 2 / (2 * n)) / d
    h = Z95 * math.sqrt(p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) / d
    return {"n": n, "value": p, "ci95": [c - h, c + h], "status": MEASURED}


def _amount(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def _valid(o: dict[str, Any]) -> bool:
    """El valor tiene la forma de su métrica: un dato mal formado se rechaza, no se interpreta."""
    metric, v, ok = o["metric"], o.get("value"), o.get("ok", True)
    if metric in PROPORTIONS:
        return isinstance(v, bool)
    if metric in TOTALS:
        good = v is None or _amount(v)     # None: hubo algo de tamaño desconocido
        if metric == "cost_eur":
            month, item = o.get("month"), o.get("item")
            good = good and isinstance(item, str) and bool(item.strip()) and isinstance(month, str) \
                and _when(f"{month}-01T00:00:00+00:00") is not None and len(month) == 7
        return good
    return ok is False or (ok is True and _amount(v))


def _assignment_arms(plan: dict[str, Any], assignment: Any) -> dict[str, str]:
    if assignment is None:
        return {}
    if not isinstance(assignment, dict) or assignment.get("pilot_id") != plan["pilot_id"]:
        raise PilotError("assignment_of_another_pilot")
    tasks = assignment.get("tasks")
    if not isinstance(tasks, list) or not all(isinstance(t, dict) and isinstance(t.get("code"), str)
                                              and t.get("arm") in ARMS for t in tasks):
        raise PilotError("invalid_assignment")
    return {t["code"]: t["arm"] for t in tasks}


def measure(plan: dict[str, Any], observations: list[Any], assignment: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resumen por métrica de las observaciones en vivo del tenant del piloto, dentro de sus ventanas."""
    _require_plan(plan)
    windows = _windows(plan) or []
    arm_of = _assignment_arms(plan, assignment)
    rejected: dict[str, int] = {}
    rows_of: dict[str, list[dict[str, Any]]] = {}
    for i, o in enumerate(observations, 1):
        if not isinstance(o, dict):
            raise PilotError(f"invalid_observation:{i}")
        at = _when(o.get("at"))
        why = ("otro tenant" if o.get("tenant_id") != plan["tenant_id"] else
               str(o.get("provenance") or "sin clase de procedencia") if o.get("provenance") != LIVE else
               "fuera de ventana" if at is None or not any(a <= at <= b for a, b in windows) else
               "métrica desconocida" if o.get("metric") not in (*QUANTILES, *PROPORTIONS, *TOTALS) else
               "código de tarea desconocido" if arm_of and "code" in o and o["code"] not in arm_of else None)
        if why:
            rejected[why] = rejected.get(why, 0) + 1
            continue
        if not _valid(o):
            raise PilotError(f"invalid_observation:{i}")
        rows_of.setdefault(o["metric"], []).append(o)
    metrics: dict[str, Any] = {}
    for name, qs in QUANTILES.items():
        rows = rows_of.get(name, [])
        done = [o for o in rows if o.get("ok", True)]
        m: dict[str, Any] = {"attempts": len(rows), "failed": len(rows) - len(done),
                             "success": _wilson(len(done), len(rows)),
                             "quantiles": _quantiles([float(o["value"]) for o in done], qs)}
        if name in LOAD:
            groups: dict[str, list[float]] = {}
            for o in done:
                key = f"{o.get('sensor') or 'sin sensor'}/{o.get('protocol') or 'sin protocolo'}"
                groups.setdefault(key, []).append(float(o["value"]))
            m["by_sensor_protocol"] = {k: _quantiles(v, qs) for k, v in sorted(groups.items())}
        metrics[name] = m
    for name in PROPORTIONS:
        rows = rows_of.get(name, [])
        metrics[name] = _wilson(sum(o["value"] for o in rows), len(rows))
    for name in TOTALS:
        vals = [o.get("value") for o in rows_of.get(name, [])]
        metrics[name] = {"n": len(vals), "value": None if not vals or None in vals else sum(vals),
                         "status": PENDING if not vals else UNKNOWN if None in vals else MEASURED}
    prod, lost = metrics["events_produced"], metrics["events_lost"]
    if PENDING in (prod["status"], lost["status"]):
        metrics["loss"] = {"value": None, "status": PENDING}
    elif UNKNOWN in (prod["status"], lost["status"]) or not prod["value"]:
        metrics["loss"] = {"value": None, "status": UNKNOWN}   # una pérdida de tamaño desconocido no es cero
    else:
        metrics["loss"] = {"value": lost["value"] / prod["value"], "status": MEASURED}
    costs, cost = rows_of.get("cost_eur", []), metrics["cost_eur"]
    months = sorted({o["month"] for o in costs})
    by_item: dict[str, float] = {}
    for o in costs:
        if o.get("value") is not None:
            by_item[o["item"]] = by_item.get(o["item"], 0) + o["value"]
    metrics["cost_per_sensor_month"] = {
        "value": cost["value"] / plan["population"]["sensors"] / len(months) if cost["status"] == MEASURED else None,
        "status": cost["status"], "months": months, "by_item": by_item if cost["status"] == MEASURED else None}
    by_arm = {arm: {name: _wilson(sum(o["value"] for o in rows_of.get(name, []) if arm_of.get(o.get("code")) == arm),
                                  sum(arm_of.get(o.get("code")) == arm for o in rows_of.get(name, [])))
                    for name in TASK_PROPORTIONS} for arm in ARMS} if arm_of else None
    return {"pilot_id": plan["pilot_id"], "tenant_id": plan["tenant_id"], "metrics": metrics,
            "by_arm": by_arm, "tasks": len(arm_of) if arm_of else None, "rejected": rejected}


def _rfc(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plus_month(d: datetime) -> datetime:
    y, m = (d.year + 1, 1) if d.month == 12 else (d.year, d.month + 1)
    return d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))


def _applicability(app: Any) -> dict[str, Any] | None:
    """La decisión de aplicabilidad completa (quién, base, para qué release y a qué fecha), o None."""
    if not isinstance(app, dict) or not isinstance(app.get("applies"), bool) or \
            not all(isinstance(app.get(k), str) and app[k].strip() for k in ("decided_by", "basis", "release")):
        return None
    try:
        as_of = date.fromisoformat(str(app.get("as_of")))
    except ValueError:
        return None
    return {**app, "as_of": as_of.isoformat()}


def psirt(exercise: Any) -> dict[str, Any]:
    """Resultado de un ejercicio PSIRT: plazos, acuses, pasos y participación del titular y el suplente."""
    if not isinstance(exercise, dict) or exercise.get("situation") not in SITUATIONS:
        raise PilotError("unknown_situation")
    situation = exercise["situation"]
    events = exercise.get("events", [])
    if not isinstance(events, list):
        raise PilotError("invalid_events")
    timed = []
    for i, e in enumerate(events, 1):
        when = _when(e.get("at")) if isinstance(e, dict) else None
        if when is None or not isinstance(e.get("step"), str):
            raise PilotError(f"invalid_event:{i}")   # sin zona horaria no se sabe si llegó en plazo
        timed.append((when, e))
    first: dict[str, dict[str, Any]] = {}
    happened: dict[str, datetime] = {}
    for when, e in sorted(timed, key=lambda t: t[0]):
        if e["step"] not in first:
            first[e["step"]], happened[e["step"]] = e, when
    app = _applicability(exercise.get("applicability"))
    aware = happened.get("conocimiento")
    due: dict[str, datetime | None] = {"aviso_inicial": aware and aware + timedelta(hours=24),
                                       "notificacion": aware and aware + timedelta(hours=72)}
    if situation == "incidente grave":
        notified = happened.get("notificacion")
        due["informe_final"] = notified and _plus_month(notified)
    else:
        corrected = happened.get("medida_correctora")
        due["informe_final"] = corrected and corrected + timedelta(days=14)
    applies = app is not None and app["applies"]
    deadlines = {}
    for k in SUBMISSIONS:
        if app is not None and not applies:
            status = NOT_APPLICABLE
        elif due[k] is None or k not in happened:
            status = PENDING
        else:
            status = "cumplido" if happened[k] <= due[k] else "incumplido"   # type: ignore[operator]
        deadlines[k] = {"due": due[k] and _rfc(due[k]), "at": _rfc(happened[k]) if k in happened else None,
                        "status": status}
    missing_steps = [k for k in SITUATIONS[situation] if k not in happened]
    missing_acks = [k for k in SUBMISSIONS if k in first and not (first[k].get("ack") or {}).get("from")]
    who = {e.get("by") for e in first.values()}
    holder, deputy = exercise.get("holder"), exercise.get("deputy")
    participants = {"holder": bool(holder) and holder in who,
                    "deputy": bool(deputy) and deputy in who and deputy != holder}
    if app is None:
        result = PENDING
    elif not applies:
        result = NOT_APPLICABLE            # lo decidió su responsable: no hay plazos que ensayar
    elif missing_steps or missing_acks or not all(participants.values()) or \
            any(d["status"] in ("incumplido", PENDING) for d in deadlines.values()):
        result = FAILED
    else:
        result = PASSED
    return {"exercise_id": exercise.get("exercise_id"), "situation": situation, "applicability": app,
            "reporting_obligations_in_force": app["as_of"] >= REPORTING_FROM if app else None,
            "deadlines": deadlines, "missing_steps": missing_steps, "missing_acks": missing_acks,
            "participants": participants, "result": result}


def _observed(measured: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out = {}
    for name, m in measured["metrics"].items():
        if name in QUANTILES:
            out[f"{name}.success"] = m["success"]
            out.update({f"{name}.{k}": v for k, v in m["quantiles"].items()})
        else:
            out[name] = m
    return out


def _pending_entry(what: str, m: dict[str, Any]) -> dict[str, Any]:
    if "need_n" in m:
        return {"what": what, "have_n": m["n"], "need_n": m["need_n"]}
    if m["status"] == UNKNOWN:
        return {"what": what, "need": "medir su magnitud: hay observaciones de tamaño desconocido"}
    return {"what": what, "need": "observaciones en vivo del piloto"}


def record(plan: dict[str, Any], measured: dict[str, Any], exercises: list[dict[str, Any]],
           proposal: dict[str, Any]) -> dict[str, Any]:
    """Acta de piloto (borrador sin firmar) con la decisión que sostienen los datos."""
    _require_plan(plan)
    if measured.get("tenant_id") != plan["tenant_id"] or measured.get("pilot_id") != plan["pilot_id"]:
        raise PilotError("measures_of_another_pilot")
    if not isinstance(proposal, dict) or proposal.get("decision") not in DECISIONS:
        raise PilotError("unknown_decision")
    requested = proposal["decision"]
    findings = [f for f in proposal.get("repeat_findings") or [] if isinstance(f, str) and f.strip()]
    if requested == "corregir_repetir" and not findings:
        raise PilotError("repeat_without_finding")
    observed = _observed(measured)
    slo = proposal.get("slo") or {}
    for k in slo:
        if observed.get(k, {}).get("status") != MEASURED:
            raise PilotError(f"slo_unmeasured:{k}")
    pending = [_pending_entry(k, m) for k, m in observed.items()
               if not k.endswith(".success") and m["status"] != MEASURED]
    by_arm = measured.get("by_arm")
    if by_arm is None:
        pending.append({"what": "comparación por brazo",
                        "need": "la asignación del triage y los resultados con el código de su tarea"})
    else:
        pending += [_pending_entry(f"{arm}.{name}", m) for arm, ms in by_arm.items() for name, m in ms.items()
                    if m["status"] != MEASURED]
    if not any(x.get("result") in (PASSED, NOT_APPLICABLE) and (x.get("applicability") or {}).get("release")
               == plan["version"] for x in exercises):
        pending.append({"what": "psirt", "need": "un ejercicio superado, o no aplicable por decisión de su "
                                                 "responsable, para la versión pilotada"})
    decision = PENDING if requested == "promover" and pending else requested
    return {"format": "winnie-pilot-record/1", "pilot_id": plan["pilot_id"], "tenant_id": plan["tenant_id"],
            "version": plan["version"], "status": "borrador sin firmar", "requested": requested,
            "decision": decision, "observed": observed, "excluded": measured.get("rejected", {}),
            "comparison": {"method": plan["comparison"], "operators": [o["id"] for o in plan["operators"]],
                           "tasks": measured.get("tasks"), "by_arm": by_arm},
            "limits": {"profile": plan["profile"], "topology": plan["topology"], "population": plan["population"],
                       "windows": plan["windows"],
                       "scope": "sólo este cliente, perfil y topología; otro perfil necesita su propio piloto"},
            "targets": {"slo": slo, "support": proposal.get("support")},
            "psirt": [{"exercise_id": x.get("exercise_id"), "situation": x.get("situation"), "result": x.get("result"),
                       "release": (x.get("applicability") or {}).get("release")} for x in exercises],
            "pending": pending, "repeat_findings": findings,
            "signatures_pending": ["cliente", plan["network_owner"], plan["data_owner"],
                                   "responsable de aplicabilidad (CRA)", "responsable de producto"]}


# -- CLI ----------------------------------------------------------------------------------------------
def _load(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _lines(path: str) -> list[Any]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _dumps(doc: Any) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2)


def _write(path: str, doc: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(_dumps(doc) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    plan_cmd = sub.add_parser("plan", help="comprueba el preacuerdo")
    plan_cmd.add_argument("plan")
    assign_cmd = sub.add_parser("assign", help="asignación contrabalanceada y códigos para adjudicar a ciegas")
    assign_cmd.add_argument("plan")
    assign_cmd.add_argument("--scenarios", required=True, help="un escenario de triage por línea")
    assign_cmd.add_argument("--seed", help=f"secreta, de {MIN_SEED} caracteres o más (por defecto, una al azar)")
    assign_cmd.add_argument("--out", required=True)
    assign_cmd.add_argument("--adjudication", required=True)
    measure_cmd = sub.add_parser("measure", help="resumen de las observaciones en vivo")
    measure_cmd.add_argument("plan")
    measure_cmd.add_argument("observations")
    measure_cmd.add_argument("--assignment", help="asignación del triage, para separar los brazos")
    psirt_cmd = sub.add_parser("psirt", help="resultado de un ejercicio PSIRT")
    psirt_cmd.add_argument("exercise")
    record_cmd = sub.add_parser("record", help="acta de piloto en borrador")
    record_cmd.add_argument("plan")
    record_cmd.add_argument("observations")
    record_cmd.add_argument("--assignment")
    record_cmd.add_argument("--psirt", action="append", default=[])
    record_cmd.add_argument("--proposal", required=True)
    record_cmd.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            gaps = check_plan(_load(args.plan))
            print("falta en el preacuerdo: " + ", ".join(gaps) if gaps else "preacuerdo completo")
            return 1 if gaps else 0
        if args.cmd == "psirt":
            print(_dumps(psirt(_load(args.exercise))))
            return 0
        plan = _load(args.plan)
        if args.cmd == "assign":
            with open(args.scenarios, encoding="utf-8") as f:
                scenarios = [c.strip() for c in f if c.strip()]
            seed = args.seed or secrets.token_hex(16)
            doc = assign(plan, scenarios, seed)
            _write(args.adjudication, {"pilot_id": doc["pilot_id"], "adjudication": doc["adjudication"]})
            _write(args.out, {k: v for k, v in doc.items() if k != "adjudication"})
            print(f"{len(doc['tasks'])} tareas; la semilla está en {args.out}: guárdala hasta cerrar la adjudicación")
            return 0
        assignment = _load(args.assignment) if args.assignment else None
        measured = measure(plan, _lines(args.observations), assignment)
        if args.cmd == "measure":
            print(_dumps(measured))
            return 0
        acta = record(plan, measured, [psirt(_load(e)) for e in args.psirt], _load(args.proposal))
        _write(args.out, acta)
        print(f"acta {args.out}: decisión {acta['decision']}; pendiente {len(acta['pending'])}")
    except (OSError, ValueError) as err:   # PilotError y JSON mal formado son ValueError
        print(f"rechazado: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
