# H02 · Control de flota: identidad, perfil firmado, aislamiento y contención

Registro de la unidad H02 (ENTREGAS H02; [design.md](../../docs/design.md) §1 «Supón control total del
guest», hito «Control de flota» y §9 «Salud y control»; V2 backlog H02: «Sensor comprometido sólo alcanza
servicios aprobados. Denegación cruzada incluso en descargas. Revocar con conexión abierta y aislar vNIC.
Si falla, cortar zona y retirar perfil»). Se construye sobre el camino de [H01](../H01/README.md), en `it/`.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (H02a) | Renovación del certificado de sensor; revocación sobre conexión abierta; mismo `sensor_id` en dos tenants | En PR |
| 2 (H02b) | API de gestión separada del buzón: OIDC del IdP, roles → permisos, MFA reciente para escribir, objeto ajeno = inexistente, rastro de cada acción | En PR |
| 3 (H02c) | Perfil declarativo firmado (Ed25519) desde la web con `If-Match`; deseado, aplicado y error | En PR |
| 4 (H02d) | Supervisor: un proceso por plugin con límites, cuota que descarta registros y no servicio, reinicio, salud en el latido | En PR |
| 5 (H02e) | Matriz de conectividad, ACL nftables exterior, sonda, corte; tenant en relaciones; tope de conexiones | Este corte |

## Aceptación

| Criterio de ENTREGAS | Cómo se comprueba | Resultado |
|---|---|---|
| Token de un uso, huella, renovación y revocación | `test_it_collector`: `one_use_token_enrolls_once`, `wrong_fingerprint_aborts_before_sending_the_token`, `renewal_issues_a_new_certificate_and_retires_the_previous_one`, `a_revoked_sensor_cannot_renew` | OK |
| Revocar con conexión abierta | `revocation_applies_to_the_next_batch_on_an_open_connection`: el segundo lote sobre la misma conexión TLS se rechaza | OK |
| Dos tenants con IDs coincidentes | `two_tenants_with_the_same_sensor_id_are_separate_identities`; en gestión, revocar uno no toca al otro; `test_it_view.a_relation_never_crosses_tenants`: un padre de otro tenant cuenta como no llegado | OK |
| Buzón separado de la gestión | `the_sensor_mailbox_does_not_expose_the_management_api`; en la matriz, el sensor sólo alcanza el buzón | OK |
| IdP, MFA y roles | `tokens_that_must_not_authenticate` (none, HMAC, caducado, otro emisor o audiencia), `a_role_without_the_permission_is_refused`, `revocation_needs_its_own_permission_and_recent_mfa` | OK |
| Ocultación de objeto ajeno | `a_foreign_object_looks_exactly_like_a_missing_one`: misma respuesta 404 | OK |
| Perfil obsoleto | `writing_a_profile_needs_the_current_etag`: sin `If-Match`, 428; con revisión obsoleta, 412 y la vigente | OK |
| Perfil firmado y estados | `what_the_sensor_refuses_and_why`, `a_profile_the_sensor_refuses_shows_as_error_and_keeps_what_was_applied` | OK |
| Plugin bloqueado mientras el otro sigue | `a_hung_plugin_does_not_stop_the_other_and_shows_as_unresponsive`, `a_crashed_plugin_is_reported_and_restarted`, `the_quota_drops_records_not_service_and_counts_what_it_dropped` | OK |
| Sólo destinos aprobados IPv4/IPv6; se bloquean pares, gestión, metadatos y terceros | `test_it_containment.NetworkTest`: ACL real cargada con nft en una pasarela de espacios de red. Sin ACL todo responde (control); con ACL sólo el buzón en v4 y v6 | OK en banco |
| Gestión no autorizada y entrada | Desde fuera, sólo la lista exacta de gestión llega al puerto de gestión y sólo `decoy_sources` al señuelo | OK en banco |
| Desconexión y corte | `the_cut_stops_an_open_connection_and_new_ones`: una conexión abierta al buzón deja de entregar y no se abren nuevas | OK en banco |
| **Prueba autorizada en la infraestructura del piloto**, desde fuera, con VM sensor controlada | `containment.py probe` desde la VM, contadores de la tabla y desconexión de la vNIC en el hipervisor real, según [docs/it-containment.md](../../docs/it-containment.md) | **Pendiente**: requiere infraestructura, autorización y un segundo operador humano |
| Reautorización de descargas | — | No aplica aún: las descargas llegan con H03; el criterio se repite entonces |

Si la prueba de infraestructura falla, se aísla la zona y se retira el perfil (procedimiento de corte), siempre con datos sintéticos.

## Comprobaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Antes: `test_it_view.a_relation_never_crosses_tenants` | Rojo: la alerta citaba como evidencia el `parent_event_id` declarado sin comprobar que existiera en el tenant |
| Antes: tope de conexiones | Rojo: la conexión por encima del tope quedaba abierta con su hilo |
| Antes: banco de red sin ACL | Todo responde, incluida la suplantación de origen. Es el control del banco |
| Después: `python -m unittest discover -s tests -p 'test_it_*.py'` | 104 pruebas OK |
| `ruff check it tests` | Sin hallazgos |
| `containment.py render` y `cut` con `nft -c` | Válidos (nftables 1.1.7) |

## Límites conocidos

- La ACL se ha probado en un banco de espacios de red, no en el hipervisor del piloto. Esa prueba es humana y sigue pendiente.
- La ACL asume vNIC enrutada y aislada (dirección /32 o /128). Un puente compartido sin aislamiento de puerto deja hablar a los pares sin pasar por ella.
- Tope de 64 conexiones simultáneas por servidor, fijo. Por encima, la conexión se cierra sin respuesta; aún no hay contador visible en la vista.
- Los avisos `ResourceWarning` de `test_it_acceptance` existían antes de H02 (sockets y SQLite que no se cierran en la propia prueba).
- No hay trabajos en segundo plano por tenant en el piloto, aparte de la entrega del agente, que tiene una sola identidad. Cuando los haya, se repite la comprobación de tenant.

## Siguiente acción verificable

Prueba de infraestructura autorizada, con `probe` desde la VM y corte de la vNIC en el hipervisor real. Después, H03.
