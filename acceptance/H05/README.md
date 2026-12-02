# H05 · Piloto medido y decisión de promoción

La ficha distingue la **instrumentación entregable en el repositorio**, que está aquí y la prueban las
suites, de la **evidencia del cliente**: la autorización, las mediciones del piloto real, los ejercicios
con su PSIRT y el acta firmada. Nada de esto último lo puede producir el repositorio, y por eso queda
pendiente de personas al final de esta página.

```bash
python3 it/pilot.py plan plan.json                    # huecos del preacuerdo; sale con 1 si falta algo
python3 it/pilot.py assign plan.json --scenarios escenarios.txt --seed N \
    --out asignacion.json --adjudication adjudicacion.json
python3 it/pilot.py measure plan.json observaciones.jsonl
python3 it/pilot.py psirt ejercicio.json
python3 it/pilot.py record plan.json observaciones.jsonl --psirt ejercicio.json \
    --proposal propuesta.json --out acta.json
cd tests && python3 -m unittest test_it_pilot -v
```

## Ficheros del piloto

| Fichero | Lo prepara | Contenido |
|---|---|---|
| `plan.json` (preacuerdo) | Producto con el cliente, antes de empezar | `pilot_id`, `tenant_id`, `version` (digest aceptado), caso de uso IT (`use_case`), segmento donde se espera actividad excepcional, escáneres previstos (lista, vacía si no hay), población (`sensors`, `consoles`), al menos dos operadores, ventanas con zona horaria, datos permitidos (perfil), método de comparación (`ciega` o `contrabalanceada`), responsables de red y de datos, mecanismo de parada |
| `escenarios.txt` | Quien coordina | Escenarios de triage comparables, uno por línea, en número par |
| `asignacion.json` | `assign` | Por operador: escenario, brazo (`logs` o `consola`), orden y código. Para los operadores |
| `adjudicacion.json` | `assign` | Sólo código y escenario, barajados. Para quien adjudica, sin brazo ni operador |
| `observaciones.jsonl` | El cliente, durante el piloto | Una línea por observación: `metric`, `value`, `tenant_id`, `provenance` (clase de procedencia: sólo cuenta `live`) y, en los intentos, `ok` (los fallidos se conservan) |
| `ejercicio.json` | PSIRT | Supuesto notificable (`situation`), titular, suplente, decisión de aplicabilidad (quién, a qué fecha de release, si aplica y por qué) y pasos con hora, autor y acuse |
| `propuesta.json` | Responsables | Decisión pedida (`promover`, `corregir_repetir`, `suspender`), SLO, soporte financiable y hallazgos que exigen repetir |

De dónde sale cada métrica en el piloto IT:

| Métrica | De dónde sale |
|---|---|
| `install_s`, `first_event_s` | Cronómetro del operador desde `release.py verify` hasta `update.py status` sano y el primer evento en la vista |
| `search_ms` | Tiempo de respuesta de la vista (`view.py`) en las búsquedas del triage |
| `ingest_eps`, `queue_bytes`, `events_produced`, `events_lost` | Contadores del agente en el latido (`produced`, `lost`, `queued_bytes`); una pérdida de tamaño desconocido va con `value: null` |
| `recovery_s` | Del corte al cierre del hueco (reanudación) en la vista |
| `decision_ok`, `attribution_ok`, `session_resolved` | Adjudicación de las tareas del triage, por código |
| `export_verified` | Salida de `verify.py` sobre cada paquete exportado |
| `source_covered` | Fuentes previstas en el preacuerdo que la vista muestra con datos |
| `cost_eur`, `support_h` | Coste del piloto y horas de soporte registradas |

## Pruebas de la ficha

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Preacuerdo del caso de uso, segmento, escáneres, población, operadores, ventanas, datos y método | Cada pieza que falta se nombra; los escáneres previstos se declaran aunque no haya | `test_each_missing_piece_of_the_pre_agreement_is_named`, `test_expected_scanners_must_be_declared_even_if_there_are_none` |
| Triage con logs y consola en casos comparables, contrabalanceado o ciego | Cada operador hace cada escenario una vez, la mitad en cada brazo; cada escenario pasa por los dos brazos; quien adjudica sólo ve códigos | `test_each_operator_triages_every_scenario_once_with_half_of_them_on_each_arm`, `test_the_adjudicator_sees_codes_and_scenarios_but_neither_arm_nor_operator`, `test_the_pilot_runs_from_files_and_the_adjudicator_file_carries_no_arm` |
| Intentos fallidos además de éxitos, tamaño de muestra | Los fallidos cuentan aparte con su proporción de éxito (Wilson) | `test_failed_attempts_are_kept_and_counted_apart_from_the_durations` |
| p50/p90 de instalación, latencia, carga, cola, recuperación con incertidumbre | Cuantil con n e intervalo del 95 % sin suponer distribución; si la muestra no lo acota, «pendiente» con el n necesario (p90: 36) | `test_a_quantile_comes_with_its_sample_size_and_a_distribution_free_interval`, `test_a_quantile_the_sample_cannot_bound_stays_pending_and_says_how_many_are_needed` |
| Pérdida y recuperación | Una pérdida de tamaño desconocido deja la pérdida «desconocida», nunca cero | `test_a_loss_of_unknown_size_makes_the_loss_unknown_not_zero` |
| Ensayo PSIRT: recepción CVD, triaje, mitigación, avisos y acuses con titular y suplente | Falta un paso, un acuse o el suplente: no superado | `test_a_missing_ack_step_or_deputy_fails_the_exercise` |
| Art. 14 CRA: aviso inicial 24 h, seguimiento 72 h, cierre en plazo | Vulnerabilidad explotada: final a 14 días de la medida correctora; incidente grave: un mes tras la notificación; un minuto tarde, incumplido | `test_an_exercise_within_the_article_14_clock_with_both_people_and_acks_passes`, `test_a_late_notification_fails_the_exercise`, `test_a_severe_incident_closes_one_month_after_its_notification` |
| Aplicabilidad a la fecha de release | Sin decisión de su responsable, el ejercicio queda pendiente; si no aplica, «no aplicable» | `test_without_an_applicability_decision_the_exercise_stays_pending` |
| Acta: SLO, soporte, aplicabilidad y decisión | Separa observado, objetivos y pendiente; SLO sólo sobre lo medido; sin firmar | `test_a_measured_pilot_with_a_passed_psirt_exercise_records_its_promotion_unsigned`, `test_an_slo_is_only_fixed_on_something_measured` |
| Si faltan datos, promoción pendiente con la observación que la resolvería | `decision: pendiente`, `requested: promover` y, p. ej., `install_s.p90` con 20 de 36 | `test_missing_data_leaves_the_promotion_pending_and_names_the_observation_that_resolves_it`, `test_without_a_passed_psirt_exercise_promotion_stays_pending` |
| No sustituir el acta por un benchmark sintético | Lo sintético se excluye y se cuenta; la promoción queda pendiente | `test_synthetic_and_foreign_observations_never_count`, `test_a_synthetic_benchmark_never_stands_in_for_the_pilot` |
| Corregir/repetir o suspender | Repetir exige el hallazgo que lo motiva; suspender no necesita datos | `test_repeating_needs_the_finding_that_demands_it_and_suspending_needs_no_data` |

## Límites

- `pilot.py` no recoge las observaciones: las resume. Que sean del piloto real (clase de procedencia
  `live`) lo responde quien las registra; el acta cuenta aparte las excluidas.
- Los plazos del art. 14 se comprueban en las horas del ejercicio. Si un supuesto aplica, y desde qué fecha
  para el producto (las obligaciones de notificación rigen desde el 11 de septiembre de 2026), lo decide su
  responsable: la herramienta no lo deduce.
- Un intervalo del 95 % por métrica no corrige comparaciones múltiples, y el contrabalanceo no sustituye a
  casos comparables: la comparabilidad de los escenarios la acuerdan producto y cliente en el preacuerdo.

## Pendiente de personas

- Autorización del entorno, responsable de red y de datos, operadores y mecanismo de parada.
- Ejecución del piloto, registro de observaciones en vivo y adjudicación ciega del triage.
- Ejercicio PSIRT con el titular y el suplente reales, acuses de los destinatarios de ensayo y decisión de
  aplicabilidad del responsable a la fecha de release.
- Acta firmada por el cliente y los responsables con SLO, soporte financiable, aplicabilidad y decisión:
  promover, corregir/repetir o suspender.
