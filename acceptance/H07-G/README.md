# H07-G · Evaluar gestionado o híbrido bajo demanda

Modalidad evaluada: **híbrida**. Gestionado no se evalúa y queda deshabilitado. Se separa lo **entregable en el
repositorio** (la puerta de habilitación, la bandeja de salida por tenant, el lado proveedor y el monitor de
salida, probados con datos generados) de lo que **sólo pueden hacer personas**: validar la necesidad, acordar
el contrato de salida, revisar y decidir. Sin eso sigue el on-prem dedicado. Guía:
[docs/it-hybrid.md](../../docs/it-hybrid.md).

```bash
cd tests && python3 -m unittest test_hybrid -v
```

## Criterios y pruebas

| Criterio de la ficha | Lo que se comprueba | Pruebas (`tests/test_hybrid.py`) |
|---|---|---|
| Sólo ante necesidad validada, alcance y responsable; define la modalidad | Por defecto, on-prem dedicado; el expediente vacío nombra todo lo que falta; gestionado se rechaza | `test_by_default_the_hybrid_modality_is_disabled_and_the_dedicated_on_prem_stays`, `test_managed_is_not_evaluated_here_and_stays_disabled` |
| Lista exacta de campos, finalidad, destinos y flujos, incluidos salud y features | Contrato sin finalidad, vencido, sin destinos o con comodines se nombra | `test_a_contract_without_fields_destinations_or_purpose_or_already_expired_is_named` |
| Residencia, soporte, incidentes, exportación, borrado y contratos | Forman parte del expediente; completo habilita | `test_a_complete_record_enables_the_hybrid_modality` |
| Revisión independiente y decisión humana | Deben constar, ser posteriores a la necesidad y de la versión del contrato de salida en vigor | `test_a_review_or_decision_dated_before_the_contract_need_is_not_valid`, `test_a_review_and_decision_of_another_contract_version_do_not_enable_the_new_one` |
| Intercalar clientes con IDs iguales | Cada trabajo sale con su tenant hacia sus destinos; en el proveedor cada tenant lee lo suyo | `test_interleaved_tenants_with_equal_ids_each_leave_under_their_own_contract`, `test_tenants_with_equal_ids_only_read_their_own_data` |
| Cambiar de contexto entre creación y ejecución del job | En otro contexto no se envía nada | `test_a_job_run_under_another_tenant_context_sends_nothing` |
| Revocar antes de la descarga | Revocado, vencido o con otra versión: no sale nada; sin expediente completo no se encola ni se entrega | `test_revoking_or_changing_the_contract_before_delivery_sends_nothing`, `test_without_a_complete_record_nothing_is_queued_or_sent_even_with_a_valid_contract` |
| Separación de datos, restauración con clave correcta y retirada por cliente | Backup cifrado que sólo se restaura en su tenant y con su clave; la retirada borra y bloquea, también en otra instancia del proveedor | `test_a_backup_restores_only_with_its_tenants_key_and_into_its_tenant`, `test_withdrawing_a_client_removes_its_data_and_key_and_leaves_the_others` |
| Desde monitor externo, sólo salen campos y destinos autorizados, también ante errores | La medida externa es parte del expediente. Dos receptores TCP aparte (destino de t1 y de t2) con un envío que falla a medias, uno en otro contexto y uno revocado: el de t2 no ve nada y lo visto cumple el contrato; el monitor nombra destino, campo, flujo, tenant, versión, claves fuera del sobre, valores anidados o basura | `test_without_an_external_egress_measure_the_record_is_incomplete`, `test_only_the_contract_fields_leave_and_only_to_its_destinations`, `test_external_receivers_see_only_authorized_fields_and_destinations_even_on_errors`, `test_a_retry_after_a_partial_failure_only_goes_to_the_destinations_still_missing`, `test_the_monitor_names_unauthorized_destinations_fields_flows_and_tenants`, `test_a_send_error_keeps_the_job_and_its_reason_carries_no_data`, `test_a_flow_or_tenant_outside_the_contract_is_refused_at_enqueue` |
| Interfaz | Expediente incompleto sale con 1 y lo nombra; entrada malformada sale con 2 | `test_enablement_and_monitor_from_files` |
| Si falta, mantén deshabilitada y conserva el on-prem dedicado | Ver la primera fila; `it/delivery.py` sigue listando «gestionado o híbrido (H07)» como no prometido | `test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised` (`test_it_delivery.py`) |

## Límites

- Gestionado no se evalúa: exigiría llevar los límites de tenant a búsqueda, agregados, cachés, workers, jobs,
  modelos, descargas, claves y backups de un servicio que el producto no opera.
- El lado proveedor es una referencia en memoria para las pruebas, no un servicio.
- La prueba del monitor usa receptores locales; la medida real se hace en la red del cliente con WAN controlada.
- Los contadores externos de conexiones del producto entero durante instalación, error, investigación, export y
  actualización (diseño, prueba de egreso) se miden en esa red: aquí sólo se prueba la bandeja de salida.
- Revocar no borra lo ya recibido en el proveedor: eso lo cubren el borrado acordado y la retirada del cliente.

## Pendiente de personas

| Qué | Quién |
|---|---|
| Validar la necesidad, el alcance y el responsable | Cliente |
| Acordar el contrato de salida (campos, finalidad, destinos, flujos) y los acuerdos (DPA, anexos) | Cliente y proveedor |
| Medir la salida desde un monitor fuera del cliente, también ante errores | Cliente con el proveedor |
| Revisión independiente | Tercero independiente |
| Decidir habilitar la modalidad | Cliente |
