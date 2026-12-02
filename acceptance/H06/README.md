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
| Si falta habilitación, registrar qué falta y conservar la regla | Finalidad fuera de los usos o permiso vencido se nombran; no se construye nada | `test_without_enablement_nothing_is_built_and_what_is_missing_is_named`, `test_build_evaluate_and_shadow_from_files_and_without_enablement_the_rule_stays` |
| Snapshot Parquet por tenant con diccionario, manifiesto firmado, ficha y retirada | Parquet + diccionario + ficha con retirada; firma ajena, Parquet alterado o permiso vencido se rechazan | `test_the_snapshot_is_parquet_with_a_signed_manifest_and_tampering_or_expiry_is_detected` |
| Un evento tardío o una feature del cierre futuro dejan el prefijo intacto o hacen fallar la construcción | Tardío no cambia el prefijo; feature disponible después del instante o identificadora aborta; esquema desconocido abstiene | `test_a_late_event_observed_before_the_cutoff_leaves_the_prefix_intact`, `test_a_feature_encoding_the_future_closure_of_the_shift_fails_the_build`, `test_identifying_features_are_refused`, `test_an_unknown_kind_in_the_prefix_makes_the_model_abstain` |
| Campañas compartidas entre splits abortan | Una campaña en train y test aborta | `test_a_campaign_shared_between_splits_aborts_the_build` |
| Instantes, embargo, revisores y adjudicación del anexo; test futuro y sensor retenido | Particiones por tiempo con embargo; el sensor retenido nunca entrena; desacuerdo sin adjudicar o etiqueta tardía es desconocida; sintético y otro tenant fuera | `test_splits_are_by_time_with_an_embargo_and_the_held_out_sensor_is_never_trained_on`, `test_a_disagreement_is_adjudicated_and_a_late_or_unresolved_label_is_unknown`, `test_synthetic_and_foreign_sessions_never_reach_the_evaluation` |
| Cronológico y regla 401 contra logística regularizada; límite inferior del 95 % > 0 en futuro y sensor retenido, sin empeorar recall crítico ni coste | Un modelo mejor es apto con los dos límites positivos y el informe completo; uno peor no se promueve; sin coste acordado o con coste mayor tampoco | `test_a_better_model_is_apt_with_a_positive_lower_bound_on_future_test_and_held_out_sensor`, `test_a_worse_model_is_not_promoted_and_the_rule_stays`, `test_without_an_agreed_cost_or_with_a_higher_one_nothing_is_promoted` |
| Registrar desconocidos, abstenciones, cobertura, calibración cuando proceda y minutos | Campos del informe; calibración sólo si se muestran probabilidades | `test_a_better_model_is_apt_…`, `test_calibration_is_reported_only_when_probabilities_are_shown` |
| Muestra insuficiente: publicar límites y aplazar | Menos de 10 turnos: aplazado, con el informe | `test_an_insufficient_sample_is_deferred_with_its_limits_and_the_rule_stays` |
| Entorno, commit, vectores de prueba, ficha del modelo | Modelo JSON declarativo que debe reproducir sus vectores; ficha y commit en la CLI | `test_the_model_is_a_declarative_artifact_that_must_reproduce_its_test_vectors`, `test_build_evaluate_and_shadow_from_files_…` |
| Alias local en sombra; un test se usa una vez | Apto a sombra, peor no; segundo uso del test rechazado; activa una persona tras dos ventanas revisadas | `test_an_apt_model_goes_to_shadow_and_a_worse_one_leaves_the_rule`, `test_the_frozen_test_is_evaluated_only_once`, `test_only_a_person_activates_after_reviewed_shadow_windows` |
| Permiso vencido, drift o degradación devuelven a baseline | Permiso, esquema, drift, coste o dos ventanas revisadas por debajo vuelven a la regla con acciones pendientes | `test_expired_permission_schema_change_drift_cost_or_two_reviewed_windows_below_the_rule_return_to_it` |
| Separar finalidades; distribuir pesos exige formato, memorización y derechos | Uso, formato aprobado, revisión de memorización y contrato | `test_distributing_weights_needs_the_use_an_approved_format_a_memorization_review_and_specific_rights` |
| Transferencia entre clientes sólo con cliente retenido y permiso | El veredicto declara la transferencia «no evaluada» y que no predice ataques | `test_a_better_model_is_apt_…` |
| Expediente comercial sólo para activos que superen su puerta | Ningún activo de ML la supera aquí: datasets y pesos siguen «no entregado» en `it/delivery.py` y `ml/` queda fuera del bundle | `test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised` (`test_it_delivery.py`) |

## Límites

- Los datos de las pruebas son generados: demuestran las puertas, no que un modelo mejore la cola de un
  cliente real. El umbral de 10 turnos es un valor inicial.
- No se ofrece deep learning: exigiría ablaciones, evidencia secuencial, derechos y presupuesto del anexo.

## Pendiente de personas

| Qué | Quién |
|---|---|
| Autorización del dueño de los datos: licencia, usos, finalidad y vencimiento | Cliente (dueño de los datos) |
| Revisores y adjudicación de las sesiones reales | SOC del cliente |
| K por turno y coste aceptable por caso, fijados antes de abrir el test | Responsable del SOC |
| Construir el snapshot real, evaluar y decidir la sombra | Responsable de ML con el SOC |
| Activar el modelo tras las ventanas en sombra | Responsable del SOC |
