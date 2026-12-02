# Cierre H05 · Entregar y aceptar la versión comercial on-prem

Como en H05, se separa lo **entregable en el repositorio** (la herramienta que arma y comprueba el expediente
de entrega, la plantilla y la guía, probadas por las suites) de la **entrega concreta**: el acta favorable
del piloto, el bundle aceptado, las pruebas de despliegue en el cliente y las firmas. El repositorio no puede
producirlas, y por eso la entrega queda **candidata** con lo pendiente al final de esta página.

```bash
python3 it/delivery.py scope alcance.json                          # huecos del alcance; sale con 1 si hay
python3 it/delivery.py diff pilotado.tar.gz candidato.tar.gz       # diferencias y suites a repetir
python3 it/delivery.py dossier expediente.json                     # 0 sólo si queda aceptada
cd tests && python3 -m unittest test_it_delivery -v
```

Guía para el cliente (qué llega, cómo verifica el digest, actualización, copia y migración antes del fin de soporte y
verificación histórica después): [docs/it-delivery.md](../../docs/it-delivery.md). Plantilla del expediente:
[it/delivery.example.json](../../it/delivery.example.json).

## Criterios y pruebas

| Criterio de la ficha | Lo que se comprueba | Pruebas (`tests/test_it_delivery.py`) |
|---|---|---|
| Alcance: matriz SO/ABI y versiones, SLO, canal de soporte, responsables PSIRT, parches, avisos y fin de soporte | Cada elemento que falta es un hueco; titular y suplente del PSIRT son personas distintas; el fin de soporte es una fecha | `test_a_complete_scope_has_no_gaps`, `test_each_missing_element_of_the_approved_scope_is_a_gap`, `test_owner_and_deputy_of_the_psirt_are_different_people`, `test_a_scope_without_platforms_or_with_a_bad_eol_is_incomplete` |
| Derechos por activo: licencia, avisos, destinatario, derechos, propósito, vigencia y retirada | Cerrado sólo con todo y la aprobación de una persona; si no, pendiente con su dueño; los seis activos del diseño deben constar | `test_a_delivered_asset_with_every_right_recorded_and_approved_is_closed`, `test_an_asset_without_approval_stays_pending_with_its_owner_and_what_is_missing`, `test_an_asset_not_delivered_is_recorded_as_such_and_not_promised`, `test_every_asset_of_the_design_must_be_declared_and_a_pending_one_needs_an_owner` |
| Si cambió el build respecto del piloto, enumerar diferencias y repetir las pruebas afectadas | Diferencias por huella en la procedencia de los dos bundles; un módulo pide las suites que lo importan, una dependencia todas y la instalación sin red, una guía su revisión | `test_the_same_build_has_no_differences_and_nothing_to_repeat`, `test_a_changed_module_lists_the_difference_and_the_suites_that_exercise_it`, `test_a_changed_dependency_repeats_every_suite_and_the_offline_install`, `test_a_changed_guide_asks_for_review_instead_of_a_suite`, `test_a_bundle_without_provenance_is_refused`, `test_a_build_changed_since_the_pilot_needs_its_affected_suites_repeated`, `test_a_changed_guide_must_be_reviewed_and_does_not_demand_every_suite`, `test_a_build_diff_of_other_bundles_or_a_hand_written_same_does_not_count` |
| Cuatro expedientes enlazados | Aceptada sólo con repo/build, despliegue, piloto y humano completos, enlazados por la versión pilotada y los digests pilotado, aceptado y entregado; una licencia de terceros pendiente deja el repo pendiente de quien la decide | `test_a_delivery_with_every_record_closed_is_accepted_for_the_accepted_digest`, `test_a_failed_test_fails_its_record_and_the_delivery_stays_candidate`, `test_a_pending_third_party_license_keeps_the_candidate_with_who_decides` |
| Piloto: caso, métricas, costes y decisión | El acta es de la versión pilotada, promueve sin pendientes, mide el coste por sensor, acuerda el soporte, lleva un ejercicio PSIRT superado de esa versión y los SLO que promete el alcance, la firman todos los que pedía y el caso se puede reproducir | `test_the_pilot_record_counts_only_promoted_signed_and_with_the_slo_of_the_scope` |
| Humano; si falta aprobación, identificar al dueño y conservar candidata | Cada aprobación con quién, fecha y canal; derechos abiertos o huecos del alcance también la dejan pendiente; nada pendiente sin dueño | `test_a_missing_client_acceptance_keeps_the_candidate_and_names_its_owner`, `test_open_rights_or_scope_gaps_keep_the_human_record_pending`, `test_a_pending_item_without_an_owner_is_refused`, `test_without_the_holders_distribution_authorization_nothing_is_accepted`, `test_the_template_for_the_client_is_a_candidate_with_every_approval_pending` |
| Qué activo llega, cómo verifica su digest y qué cobertura recibe; digest entregado = aceptado | Sensor, consola y reglas con el digest del bundle y `release.py verify`; los informes, que genera el cliente, con `verify.py`; cada uno con su cobertura; otro digest no se acepta | `test_each_delivered_asset_says_how_the_client_verifies_it`, `test_a_delivered_digest_other_than_the_accepted_one_is_not_accepted` |
| No prometer ML, SaaS ni OT | Activos no entregados y modalidades aplazadas constan como no prometidos | `test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised` |
| Interfaz | Sale con 0 sólo aceptada, 1 con huecos o pendiente, 2 con su motivo si la entrada es inválida | `test_the_dossier_exits_zero_only_when_accepted`, `test_scope_gaps_exit_one_and_malformed_input_is_refused_with_its_reason` |

Las suites de H01–H04 (`release`, `update`, `retention`, `verify` y la instalación sin red de CI) son la
evidencia de repo/build y la parte de despliegue que se puede ensayar en laboratorio; el expediente sólo
enlaza su referencia.

## Límites

- `delivery.py` comprueba que cada pieza consta, está aprobada y es coherente con las demás; no juzga si una
  licencia, un SLO o un plazo son los correctos. Eso lo decide quien firma.
- La correspondencia de módulos a suites sale de los `import` de las pruebas: una prueba que ejercita un
  módulo de forma indirecta (por subproceso) sólo se repite si cambian dependencias o se ejecutan todas.
- El digest aceptado lo aporta el acta o la aceptación del cliente; la herramienta no lo deduce. Tampoco
  recalcula `build`: comprueba que compara los digests pilotado y entregado, y quien firma el expediente de
  repo/build responde de que es la salida de `delivery.py diff`.
- La verificación de un paquete prueba integridad, no completitud, reloj correcto ni identidad de personas
  ([guía](../../docs/it-delivery.md) §4).

## Pendiente de personas

- Acta favorable de H05 firmada (decisión de promover) y bundle aceptado por digest.
- Instalación offline en el cliente, ACL, revocación, ejercicio de pérdida del host y restore con sus
  claves, rollback y validación del ZIP por un tercero.
- Revisión de seguridad, aplicabilidad de obligaciones y plazos (CRA), responsables PSIRT reales,
  condiciones de soporte, decisión de derechos por activo y de licencias de terceros (`it/licenses.json`, hoy
  pendientes), y autorización de distribución del titular.
- Aceptación del cliente por canal autorizado. Hasta entonces la versión sigue **candidata**.
