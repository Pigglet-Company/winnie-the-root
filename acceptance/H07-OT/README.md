# H07-OT · Evaluar un perfil industrial separado

Lo **entregable en el repositorio** es el perfil industrial separado y cerrado por defecto: la puerta del sensor,
el expediente de emplazamiento firmado por el responsable OT y el rechazo de paquetes con proxy o control hacia
el proceso, todo probado en local con paquetes firmados y puertos reales. Lo que **sólo pueden hacer personas**
es el laboratorio autorizado, la revisión OT y de seguridad funcional y la decisión. Hasta entonces el perfil
queda deshabilitado. Guía: [docs/it-ot.md](../../docs/it-ot.md).

```bash
cd tests && python3 -m unittest test_it_ot -v
```

## Criterios y pruebas

| Criterio de la ficha | Lo que se comprueba | Pruebas (`tests/test_it_ot.py`) |
|---|---|---|
| Expediente por emplazamiento con propietario, gemelo/laboratorio, disponibilidad y seguridad funcional, ventana de cambio, límites de red y parada independiente | Sin expediente o incompleto, cerrado; se nombra lo que falta | `test_without_a_dossier_or_with_an_incomplete_one_the_industrial_profile_stays_closed`, `test_check_names_what_the_dossier_lacks_and_rejects_malformed_input` |
| Sólo con responsable OT identificado | Firma del responsable OT, para este sensor y dentro de la ventana; otra clave, otro sensor o fuera de ventana se rechaza | `test_a_complete_lab_dossier_signed_by_the_ot_owner_opens_it_for_its_sensor_and_window`, `test_a_dossier_signed_by_another_key_for_another_sensor_or_outside_its_window_is_refused` |
| El trabajo en planta necesita una decisión posterior | `environment: planta` se rechaza | `test_work_in_a_real_plant_needs_a_later_decision_and_is_refused_here` |
| En instalación IT, incluso el administrador recibe rechazo antes de abrir listener si falta el expediente | Perfil de sensor que activa el plugin industrial: queda `rechazado` y el puerto nunca acepta conexiones | `test_even_an_admin_signed_profile_is_refused_before_the_listener_opens_without_the_dossier` |
| En laboratorio autorizado, verificar desde fuera | Con expediente, un cliente TCP externo recibe el saludo; al cerrarse la ventana se para y el puerto se cierra | `test_in_an_authorized_lab_it_listens_and_is_seen_from_outside`, `test_when_the_change_window_closes_it_is_stopped_without_a_new_profile` |
| Ausencia de proxy o control hacia proceso real | Paquete industrial con campos de proxy/destino rechazado; el perfil de catálogo es sólo `industrial` | `test_an_industrial_package_that_declares_a_proxy_or_upstream_to_the_process_is_rejected` |
| Perfil industrial separado y cerrado por defecto | Un perfil de sensor no mezcla industrial e IT; el núcleo no trae plugins industriales | `test_a_profile_cannot_mix_industrial_and_it_plugins`, `test_the_core_catalogue_offers_no_industrial_plugin` |
| No impide cerrar una release IT dedicada | Suite IT completa sin cambios de comportamiento; `it/delivery.py` sigue listando «OT (H07)» como no prometido | `test_deferred_modalities_and_assets_not_delivered_are_listed_and_not_promised` (`test_it_delivery.py`) |

## Límites

- El aislamiento se prueba en local (loopback). El de red y la ausencia de tráfico hacia el proceso se verifican
  en el laboratorio autorizado, con captura externa en la VLAN de laboratorio y la topología simulada.
- La ausencia de proxy se comprueba en la declaración del paquete. Que el código no abra conexiones salientes lo
  tiene que confirmar la captura del laboratorio.
- No hay plugin industrial real: las pruebas usan el banner, firmado como industrial.

## Pendiente de personas

| Qué | Quién |
|---|---|
| Validar la necesidad e identificar al responsable OT | Cliente |
| Preparar el expediente de emplazamiento y firmarlo | Responsable OT |
| Ejecutar en laboratorio autorizado con captura externa (aislamiento, sin proxy ni control) | Cliente con el proveedor |
| Revisar el resultado | Responsable OT y seguridad funcional |
| Decidir el siguiente paso; si la evidencia es insuficiente, documentar la carencia y dejar el perfil deshabilitado | Cliente |
