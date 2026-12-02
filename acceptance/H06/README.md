# H06 · Evaluar ML local y retirar el modelo si pierde utilidad

Se separa lo **entregable en el repositorio** (construcción del snapshot sin fuga, evaluación contra los
baselines, alias en sombra y vuelta a la regla, probados con datos generados) de lo que **sólo pueden hacer
personas** con datos reales: autorización, adjudicaciones, K, coste aceptable y la evaluación en sí. Sin eso,
la regla sigue activa. Guía: [docs/it-ml.md](../../docs/it-ml.md).

```bash
pip install -r ml/requirements.txt
cd tests && python3 -m unittest test_ml -v
```

## Criterios y pruebas

| Criterio de la ficha | Lo que se comprueba | Pruebas (`tests/test_ml.py`) |
|---|---|---|
| Si falta habilitación, registrar qué falta y conservar la regla; separar finalidades | Finalidad fuera de los usos, que no permite construir (servicio) o entrenar (investigación), permiso vencido o pre-registro incompleto se nombran; no se construye ni se entrena | `test_without_enablement_nothing_is_built_and_what_is_missing_is_named`, `test_a_service_purpose_or_no_preregistration_does_not_build`, `test_only_the_tenants_own_training_purpose_trains_a_model`, `test_build_evaluate_and_shadow_from_files_and_without_enablement_the_rule_stays` |
| Snapshot Parquet por tenant con diccionario, manifiesto firmado, ficha y retirada | Parquet + diccionario + ficha con retirada; firma ajena, Parquet alterado o permiso vencido se rechazan | `test_the_snapshot_is_parquet_with_a_signed_manifest_and_tampering_or_expiry_is_detected` |
| Un evento tardío o una feature del cierre futuro dejan el prefijo intacto o hacen fallar la construcción | Tardío no cambia el prefijo; feature disponible después del instante o identificadora aborta; esquema desconocido o hueco de captura abstienen | `test_a_late_event_observed_before_the_cutoff_leaves_the_prefix_intact`, `test_a_feature_encoding_the_future_closure_of_the_shift_fails_the_build`, `test_identifying_features_are_refused`, `test_an_unknown_kind_in_the_prefix_makes_the_model_abstain`, `test_a_declared_capture_gap_makes_the_model_abstain` |
| Campañas compartidas entre splits abortan | Una campaña en train y test aborta, se anote en la adjudicación o en los eventos | `test_a_campaign_shared_between_splits_aborts_the_build`, `test_a_campaign_declared_on_unlabelled_events_also_counts` |
| Instantes, embargo, revisores y adjudicación del anexo; test futuro y sensor retenido | Particiones por tiempo con embargo; el sensor retenido nunca entrena; desacuerdo sin adjudicar, etiqueta tardía o revisión que vio el score dan desconocida; la etiqueta guarda fuente, fecha, motivo y versión; sintético, sin clase y otro tenant fuera | `test_splits_are_by_time_with_an_embargo_and_the_held_out_sensor_is_never_trained_on`, `test_a_disagreement_is_adjudicated_and_a_late_or_unresolved_label_is_unknown`, `test_labels_keep_their_source_time_and_reason_and_a_review_that_saw_the_score_does_not_count`, `test_synthetic_and_foreign_sessions_never_reach_the_evaluation`, `test_a_session_without_a_declared_class_is_not_used_and_a_mixed_one_counts_as_synthetic` |
| Cronológico y regla 401 contra logística regularizada; límite inferior del 95 % > 0 en futuro y sensor retenido, sin empeorar recall crítico ni coste acordado | Un modelo mejor es apto con los dos límites positivos y el informe completo; uno peor es no apto; un coste por encima del pre-registrado también; el intervalo remuestrea bloques de turno y campaña | `test_a_better_model_is_apt_with_a_positive_lower_bound_on_future_test_and_held_out_sensor`, `test_a_worse_model_is_not_apt_and_the_rule_stays`, `test_a_cost_above_the_preregistered_one_is_not_apt`, `test_the_interval_resamples_shifts_joined_by_a_campaign_as_one_block` |
| K acordado antes del test | K, coste y semilla van pre-registrados (quién y cuándo) en el manifiesto firmado; la evaluación se registra antes de mirar el test y no se repite | `test_a_service_purpose_or_no_preregistration_does_not_build`, `test_the_frozen_test_is_evaluated_only_once` |
| Registrar desconocidos, abstenciones, cobertura, calibración cuando proceda y minutos | Campos del informe, con recall, falsos negativos y su coste; calibración sólo si se muestran probabilidades | `test_a_better_model_is_apt_…`, `test_calibration_is_reported_only_when_probabilities_are_shown` |
| Muestra insuficiente: publicar límites y aplazar | Menos de 10 turnos: aplazado, con el informe | `test_an_insufficient_sample_is_deferred_with_its_limits_and_the_rule_stays` |
| Entorno, commit, vectores de prueba, ficha del modelo; dictamen | Modelo JSON declarativo que debe reproducir sus vectores; entorno con versiones, lockfile, CPU e imagen; dictamen firmado; ficha y commit en la CLI | `test_the_model_is_a_declarative_artifact_that_must_reproduce_its_test_vectors`, `test_the_verdict_is_signed_and_an_altered_one_is_refused`, `test_build_evaluate_and_shadow_from_files_…` |
| Alias local en sombra | Apto a sombra, no apto no; activa una persona tras dos turnos revisados | `test_an_apt_model_goes_to_shadow_and_a_worse_one_leaves_the_rule`, `test_only_a_person_activates_after_reviewed_shadow_shifts` |
| Permiso vencido, drift o degradación devuelven a baseline | Permiso del manifiesto, esquema, drift, coste o dos turnos revisados por debajo (seguidos o no) vuelven a la regla con acciones pendientes | `test_expired_permission_schema_change_drift_cost_or_two_reviewed_shifts_below_the_rule_return_to_it` |
| Distribuir pesos exige formato, memorización y derechos | Uso, formato aprobado, revisión de memorización y contrato | `test_distributing_weights_needs_the_use_an_approved_format_a_memorization_review_and_specific_rights` |
| Transferencia entre clientes sólo con cliente retenido y permiso | El dictamen declara la transferencia «no evaluada» y que no predice ataques | `test_a_better_model_is_apt_…` |
| Interfaz | Entrada malformada: sale con 2 y su motivo, sin traza | `test_malformed_input_is_refused_with_its_reason`, `test_build_evaluate_and_shadow_from_files_…` |
| Expediente comercial sólo para activos que superen su puerta | Ningún activo de ML la supera aquí: datasets y pesos siguen «no entregado» en `it/delivery.py` y `ml/` queda fuera del bundle | `test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised` (`test_it_delivery.py`) |

## Límites

- Los datos de las pruebas son generados: demuestran las puertas, no que un modelo mejore la cola de un
  cliente real. El umbral de 10 turnos es un valor inicial.
- No se ofrece deep learning: exigiría ablaciones, evidencia secuencial, derechos y presupuesto del anexo.
- Los dos turnos en sombra antes de activar son una exigencia de este repositorio (valor inicial), no del
  diseño; el responsable puede pedir más.
- Las campañas casi duplicadas que nadie anotó no se detectan solas: el SOC las marca al adjudicar o en el
  caso.

## Pendiente de personas

| Qué | Quién |
|---|---|
| Autorización del dueño de los datos: licencia, usos, finalidad y vencimiento | Cliente (dueño de los datos) |
| Revisores y adjudicación de las sesiones reales | SOC del cliente |
| Pre-registro: K por turno, coste aceptable por caso y coste por falso negativo, antes de abrir el test | Responsable del SOC |
| Construir el snapshot real, evaluar y decidir la sombra | Responsable de ML con el SOC |
| Activar el modelo tras los turnos en sombra | Responsable del SOC |
