# H04 · Candidata distribuible y recuperable

## H04a · Contrato de plugin firmado y banner como segundo protocolo

Un plugin externo es un paquete (`it/plugins/banner/`) con su declaración (`plugin.json`: versión, ABI
compatible, sistema y versión mínima de Python, transporte del puerto, registros de interacción que puede enviar, límites de memoria y
descriptores y su entrada del catálogo) y la firma Ed25519 de la clave de distribución (`plugin.sig`), que
cubre la declaración y el hash de cada fichero. El banner sólo usa la biblioteca estándar: saluda con una
línea fija, cuenta y descarta lo que recibe y registra la conexión y su cierre observado.

```bash
python3 it/plugin.py sign --key distribucion.pem it/plugins/banner
python3 it/plugin.py verify --key distribucion.pub.pem it/plugins   # 0 todo verificado, 1 algún rechazo
python3 it/sensor.py run … --plugins-dir it/plugins --distribution-key distribucion.pub.pem
python3 it/admin.py … --plugins-dir it/plugins --distribution-key distribucion.pub.pem
cd tests && python3 -m unittest test_it_plugin -v
```

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Habilita el nuevo plugin sin recompilar núcleo | El perfil nombra `banner`; corre en su propio proceso y sus registros llegan a la cola | `test_the_banner_runs_from_its_package_in_its_own_process_without_touching_the_core`: saludo de 20 bytes, `network.connection.start` y `.end` enlazados |
| Rechaza antes de abrir puerto el incompatible | ABI fuera de rango: no se lanza, el puerto rechaza la conexión, la salud dice `rechazado` con el motivo y el catálogo no lo ofrece | `test_an_incompatible_package_is_rejected_before_its_port_opens_and_reported_in_the_latido` |
| Continuidad del HTTP al detener el banner | Revisión del perfil con el banner desactivado: el HTTP mantiene su proceso y sigue respondiendo 401 | `test_http_keeps_serving_while_the_banner_is_stopped` |
| Firma incorrecta | Otra clave `bad_signature`, fichero cambiado tras firmar `file_mismatch`, sin firma `unsigned` | `test_a_package_signed_by_another_key_or_altered_after_signing_is_rejected` |
| Permisos y límites | Pedir un tipo fuera de los registros de interacción `kind_not_allowed`; límites por encima del núcleo `limit_exceeded`; ofrecer más captura que el núcleo `capture_not_allowed`; en ejecución un tipo no declarado, un campo fuera del esquema del tipo o un valor de otro tipo se descartan y se cuentan | `test_a_package_cannot_ask_…`, `test_a_package_cannot_offer_more_capture_than_the_core`, `test_the_banner_can_only_send_the_kinds_and_fields_its_package_declares` |
| Compatibilidad | Otro sistema o Python más antiguo `platform_incompatible`; una declaración mal formada `bad_declaration` sin tumbar la carga del resto | `test_a_package_for_another_platform_or_with_a_malformed_declaration_is_rejected` |
| Procedencia | Cada registro del banner lleva `producer: plugin:banner` y su versión | `test_the_banner_runs_from_its_package_…` |
| Paquete cambiado en ejecución | Se reverifica antes de cada arranque: si cae tras cambiar en disco, no vuelve y queda `rechazado` (`file_mismatch`) | `test_a_package_changed_on_disk_does_not_come_back_after_it_stops` |
| Perfil y puertos | Dos plugins activos en el mismo puerto `port_taken`; un perfil firma sólo el digest de las entradas que nombra, así un paquete que sólo un lado ofrece bloquea sólo los perfiles que lo usan | `test_two_active_plugins_never_share_a_port`, `test_a_plugin_only_one_side_offers_blocks_only_the_profiles_that_name_it` |

Límites de este corte:

- La clave de distribución es una sola clave Ed25519. La raíz offline, la delegación revocable y el veto
  de versiones llegan con el bundle firmado (H04b).
- El repositorio guarda el paquete sin firmar: cada release lo firma con su clave.
- Gestión y sensor deben cargar el mismo directorio de plugins con la misma clave: el perfil firmado lleva
  el digest de las entradas del catálogo que nombra, y si difieren el sensor rechaza ese perfil
  (`manifest_mismatch` o `unknown_plugin`), no los que no usan el plugin.
- Contención del proceso del plugin: memoria y descriptores limitados y lanzado con `python -I`, con el
  mismo usuario que el sensor. Las salidas de red se cortan con la contención exterior del sensor (H02,
  [docs/it-containment.md](../../docs/it-containment.md)); CPU por cgroup y usuario propio por plugin
  quedan para el empaquetado (H04b–c).
- La prueba en dos VM limpias con un segundo operador (pasos, tiempos y p50/p90 de PLUG-001) está
  **pendiente**: la hace una persona.
