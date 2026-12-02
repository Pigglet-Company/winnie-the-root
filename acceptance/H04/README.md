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

- La clave de distribución es una sola clave Ed25519. Desde H04b la raíz offline la delega con propósito
  `plugin` y `release.py plugin-key` la exporta sólo mientras esa delegación sigue vigente; el sensor sigue
  recibiendo el fichero PEM, sin leer el documento de confianza.
- El repositorio guarda el paquete sin firmar: cada release lo firma con su clave.
- Gestión y sensor deben cargar el mismo directorio de plugins con la misma clave: el perfil firmado lleva
  el digest de las entradas del catálogo que nombra, y si difieren el sensor rechaza ese perfil
  (`manifest_mismatch` o `unknown_plugin`), no los que no usan el plugin.
- Contención del proceso del plugin: memoria y descriptores limitados según el paquete, pila fija de 2 MB
  para todo plugin (cada hilo reserva esa pila contra el límite de memoria; acota también la recursión) y
  lanzado con `python -I`, con el
  mismo usuario que el sensor. Las salidas de red se cortan con la contención exterior del sensor (H02,
  [docs/it-containment.md](../../docs/it-containment.md)); CPU por cgroup y usuario propio por plugin
  quedan para el empaquetado (H04b–c).
- La prueba en dos VM limpias con un segundo operador (pasos, tiempos y p50/p90 de PLUG-001) está
  **pendiente**: la hace una persona.

## H04b · Bundle firmado, SBOM, licencias, procedencia, raíz offline y veto

`it/release.py` construye el bundle de release desde un árbol identificado por commit y lo firma con una
clave de release delegada; la clave raíz, offline, sólo firma el documento de confianza (`trust.json`):
delegaciones con caducidad, claves revocadas y versiones vetadas, con número de serie creciente.
`it/licenses.json` guarda la decisión de licencia de cada componente y versión, con quién decide lo pendiente;
`it/requirements.txt` fija el cierre completo de dependencias.

```bash
python3 it/release.py keygen --out raiz.pem                 # en el equipo offline de la raíz
python3 it/release.py keygen --out release.pem
python3 it/release.py delegate --root raiz.pem --trust trust.json --key release.pub.pem --not-after 2027-06-30
python3 it/release.py delegate --root raiz.pem --trust trust.json --key distribucion.pub.pem --not-after 2027-06-30 --purpose plugin
python3 it/release.py plugin-key --root raiz.pub.pem --trust trust.json --out distribucion.pub.pem
python3 it/release.py build --key release.pem --version 0.4.0-rc1 --out dist --advisories boletin.json
python3 it/release.py verify --root raiz.pub.pem --trust trust.json --state serie.txt dist/winnie-it-0.4.0-rc1.release.json
python3 it/release.py veto --root raiz.pem --trust trust.json --version 0.4.0-rc1
cd tests && python3 -m unittest test_it_release -v
```

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Bundle con SBOM y procedencia | Verifica frente a la raíz; contiene sensor, agente, consola, plugins, verificador y decisiones, sin tests, claves ni ficheros que git no sigue; SBOM SPDX 2.3 con cada fichero propio y su huella, cada tercero con versión, licencia declarada, decisión y dependencias (directas desde el producto), las bibliotecas nativas que trae cada wheel y lo que no se distribuye (GeoIP); procedencia con commit, árbol limpio y huella de cada fichero. El SBOM pasa el validador `spdx-tools` sin errores | `test_a_candidate_bundle_verifies_against_the_root_and_carries_its_sbom_and_provenance` |
| Build reproducible | El mismo árbol produce los mismos bytes | `test_the_same_tree_builds_the_same_bytes` |
| Firma incorrecta | Clave nunca delegada `not_delegated`; declaración alterada `bad_signature`; un byte del bundle cambiado `bundle_mismatch` | `test_a_release_signed_by_a_key_the_root_never_delegated_or_altered_is_refused` |
| Raíz offline y delegación revocable | Documento firmado por otra raíz `bad_trust`; revisión anterior a la vista `stale_trust`; documento caducado `trust_expired`; clave revocada `revoked`; delegación caducada `delegation_expired` | `test_what_verification_refuses_and_why` |
| Release vetada | Bien firmada pero vetada `vetoed`; vetar otra versión no la afecta; volver a presentar el documento anterior al veto `stale_trust` | `test_what_verification_refuses_and_why` |
| Veto en la instalación | `verify --state` recuerda el documento vigente aunque rechace la release: tras el veto, volver a presentar el documento anterior da `stale_trust`; la clave privada se crea con modo 600 | `test_the_command_line_remembers_the_trust_it_saw_even_when_it_refuses_the_release` |
| Clave de plugins bajo la raíz | Se exporta mientras está delegada con propósito `plugin`; no firma releases (`not_delegated`); revocada no se exporta | `test_the_plugin_distribution_key_hangs_from_the_root_and_cannot_sign_releases` |
| Dependencia sin licencia resuelta | Sin decisión `license_undeclared` (ningún canal); estado desconocido `bad_decision`; licencia distinta de la que declara el componente `license_mismatch`; resuelta sin quién ni cuándo `license_unsigned` (también la propia); pendiente en `release` `license_pending`; sin fijar `not_pinned`; en el boletín `vulnerable` (también el producto); `release` sin boletín `no_advisories` o con árbol sucio `dirty_tree`; nada sale | `test_what_the_release_gates_refuse` |
| Canal release con todo resuelto | Sale y la licencia concluida consta en el SBOM | `test_the_release_channel_comes_out_with_every_decision_resolved_and_a_bulletin` |
| Marcadores de dependencias | `~=`, preversiones y versiones con ceros finales según PEP 440; variable desconocida rechazada | `test_markers_compare_versions_as_pep_440_says` |
| Cierre según el Python de destino | `typing-extensions` sólo con Python < 3.13 | `test_the_dependency_closure_follows_the_target_python` |

Qué puede distribuirse y quién decide lo pendiente: todas las decisiones de `it/licenses.json` están
**pendientes**. La licencia del producto (`winnie-it`) la decide el titular del producto en el cierre H05; las
de terceros, el responsable de licencias. Hasta entonces sólo sale el canal `candidata`, que las declara en el
SBOM (`licenseConcluded: NOASSERTION` y quién decide). Los wheels de `psycopg-binary` y `cryptography` incluyen
bibliotecas nativas (libpq, OpenSSL, Kerberos, LDAP, SASL…): constan en el SBOM como paquetes contenidos, con la
licencia declarada cuando se ha comprobado (libpq, OpenSSL) y `NOASSERTION` en las demás, que el responsable de
licencias debe completar. La base GeoIP no se distribuye en el bundle IT y así consta en el SBOM.
`it/licenses.json` registra la decisión, no la firma: la aprobación de quien decide consta en la revisión del PR
que la anota, y la procedencia fija el commit.

Límites de este corte:

- El bundle lleva el código; las dependencias las instala el operador desde `requirements.txt`. Los wheels
  con sus hashes para la instalación sin red y la imagen OCI por digest llegan en H04d.
- El boletín de vulnerabilidades es un fichero que aporta quien construye (identificador, paquete y versiones
  afectadas); su obtención y su política de excepciones son de la operación de release (cierre H05).
- `verify --state` recuerda el mayor número de serie aceptado y cada revisión del documento de confianza caduca
  (90 días por defecto): un documento viejo no oculta un veto más allá de ese plazo. En la instalación lo
  hace `update.py` (H04c).
- La reproducibilidad es para el mismo intérprete y plataforma: la procedencia los registra porque deciden el
  cierre de dependencias.
- Custodia de la raíz offline, ceremonia de delegación y suplente: **pendiente** de los responsables.

## H04c · Actualización por anillos, salud, migración compatible, reversión, fin de soporte y retirada

`it/update.py` instala en un directorio base las releases que verifica `release.py`: cada versión queda
extraída en `releases/<versión>` junto a su declaración y bundle firmados (`signed/`), `current` apunta a la que
está en servicio y se cambia de forma atómica (cada instalación o reversión vuelve a extraer el código de los
bytes verificados), `data/` guarda la cola y ninguna operación la toca, `trust/`
archiva cada documento de confianza aceptado (claves públicas históricas) y `state.json` recuerda la versión en
servicio, el mayor número de serie visto, la última versión que falló y el historial. La cola declara su
esquema (`PRAGMA user_version`) y cada versión, en su declaración firmada, qué esquema escribe y qué rango lee.
Un cambio de formato va en tres releases: expandir (lee N y N+1, escribe N), escribir N+1 (sólo se instala sobre
una que ya lo lee: si no, `no_expand_step`) y contraer. Así la versión anterior a cada paso sabe leer lo que hay
en disco, tanto para la vuelta automática como para la reversión.

```bash
python3 it/update.py install  --base /opt/winnie --root raiz.pub.pem --trust trust.json \
        --health-cmd "systemctl restart winnie-sensor && sleep 15 && winnie-latido-ok" dist/winnie-it-0.4.1.release.json
python3 it/update.py rollback --base /opt/winnie --root raiz.pub.pem --trust trust.json --to 0.4.0
python3 it/update.py status   --base /opt/winnie
python3 it/update.py next     --plan plan.json --reports informes.json     # siguiente anillo, esperar o parar
python3 it/release.py eol     --root raiz.pem --trust trust.json --version 0.4.0 --date 2027-06-30
python3 it/update.py retire   --base /opt/winnie [--discard-queue]         # y collector.py revoke del sensor
cd tests && python3 -m unittest test_it_update -v
```

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Esquema de cola | La cola guarda su esquema; una versión no abre la escrita por un esquema que no sabe leer y no la toca | `test_a_queue_written_by_a_newer_schema_is_not_opened` |
| Instalación verificada | La release verificada queda en servicio y se recuerda el número de serie del documento | `test_a_verified_release_is_installed_and_becomes_current` |
| Update fallido y retorno | Una versión que no arranca no pasa la comprobación de salud (`health_failed`): vuelve sola a la anterior, se comprueba que ésta vuelve a estar sana, la cola queda igual, el documento de confianza sigue archivado y el estado dice qué versión falló | `test_a_failed_update_goes_back_by_itself_and_keeps_the_queue` |
| Migración compatible | Escribir un esquema nuevo sin expandir antes `no_expand_step`; tras expandir se vuelve a la anterior; con la cola ya en el esquema nuevo se vuelve a la expansión, no a la de antes (`schema_incompatible`); la cola no cambia | `test_a_queue_migration_goes_expand_then_write_so_the_previous_version_stays_a_rollback_target` |
| Reversión sólo al conjunto permitido | No instalada `not_installed`; nombre que no es una versión `bad_version` (y una declaración firmada con una versión así `bad_statement`); vetada `vetoed`; el documento anterior al veto `stale_trust`; un rechazo no cambia la versión en servicio; el código tocado en disco se reemplaza por el del bundle verificado; la cola y las claves públicas históricas se conservan | `test_rollback_only_goes_to_a_version_in_the_allowed_set`, `test_a_statement_whose_version_is_not_a_version_is_refused` |
| Fin de soporte | Hasta su último día se vuelve a ella; después ni se instala ni se vuelve (`eol`) | `test_a_version_past_its_end_of_support_is_neither_installed_nor_a_rollback_target` |
| Despliegue por anillos | Primero el canario; el siguiente anillo espera al rodaje; un canario enfermo, sin informe o cuyo update falló detiene el despliegue; el canario debe tener un sensor de cada zona (`canary_missing_zone`) y ningún anillo vacío (`bad_plan`) | `test_the_canary_ring_goes_first_soaks_and_a_sick_canary_stops_the_rollout`, `test_a_plan_needs_a_canary_in_every_zone_and_no_empty_ring` |
| Retirada | Con cola sin entregar se niega (`queue_not_empty`) salvo que se pida descartarla (las retenidas tras un rechazo constan aparte); deja constancia antes de borrar; borra código, cola y claves privadas; conserva estado y documentos de confianza; después no instala nada (`retired`) | `test_retiring_a_sensor_removes_code_data_and_private_keys_but_keeps_the_public_record` |
| Línea de comandos | Instala, informa y rechaza con motivo; `--health-cmd` del operador que falla deja la anterior y su motivo en el historial | `test_the_command_line_installs_reports_and_refuses_with_a_reason` |

Límites de este corte:

- La comprobación de salud por defecto arranca el código nuevo en un intérprete aislado y comprueba que lee la
  cola; reiniciar la unidad y esperar el latido es el `--health-cmd` del operador, que se prueba en las VM.
- Las releases anteriores a H04c no declaran esquema: se tratan como escritoras y lectoras del esquema 1.
- Los recibos viven en la base de la consola, que `update.py` no toca: el código de la consola se actualiza
  igual, pero la recepción con datos intactos sólo está probada para la cola del sensor. La migración de su esquema y el acta de
  restauración llegan en H04d.
- `next` decide con los informes que recibe (versión y desde cuándo de cada `status`, sano o no según la
  consola): el latido aún no lleva la versión instalada, así que el operador los reúne.
- La retirada sobrescribe y borra las claves privadas de `keys/`; en SSD o con copias no garantiza que no
  quede rastro. Revocar el certificado del sensor (`collector.py revoke`) es del operador.
- **Pendiente** de personas: update y vuelta en las dos VM limpias con un segundo operador, con tiempos y
  medición externa de conexiones con la WAN bloqueada.

## H04d · Instalación sin red, OCI por digest, esquema de la consola, acta de restauración y soporte offline

La consola guarda su **esquema** (`schema_meta`; una consola anterior sin él se lee como esquema 1) y cada
release declara, junto al de la cola, qué esquema de consola escribe y cuáles lee. `update.py` aplica a los dos
la misma regla de expandir → escribir → contraer (`no_expand_step`), el colector y la gestión no arrancan sobre datos
de un esquema que no saben leer (`console_schema:N`) y `retention.restore` sólo carga una copia en una
consola que lee su esquema. Con `--wheels`, el bundle firmado lleva un wheel por componente del cierre y un
`requirements.lock` con su huella, de modo que se instala con `pip --no-index --require-hashes` y, con
`it/Containerfile` (base fijada por digest y, con `--oci-base`, guardada dentro del bundle), como imagen OCI
construida sin registro (`--pull=false --network none`) y arrancada sin red.
Guía para el cliente sin salida: [docs/it-offline-support.md](../../docs/it-offline-support.md).

```bash
python3 -m pip download --only-binary=:all: -d wheels -r it/requirements.txt          # máquina de build
docker pull python:3.12.8-slim-bookworm@sha256:2199a6… && docker tag … python:3.12.8-slim-bookworm
docker save -o base.tar python:3.12.8-slim-bookworm                                    # opcional, para OCI
python3 it/release.py build --src . --version 0.4.2 --key release.pem --out dist --wheels wheels --oci-base base.tar
python3 it/retention.py backup  --tenant T1 --dsn "$DSN" --client-pub cliente.pub.pem --dir copias
python3 it/retention.py journal --tenant T1 --dsn "$DSN" --out registro.json
python3 it/retention.py restore --tenant T1 --dsn "$DSN_NUEVA" --backup copias/T1-<id>.wnb --client-key cliente.pem \
        --journal registro.json --key colector.pub.pem --operator "nombre" --record acta.json
./tests/check_it_offline_install.sh --oci                                             # (CI: job source)
cd tests && python3 -m unittest test_it_store test_it_update test_it_retention test_it_release -v
```

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Esquema de la consola | La consola registra su esquema y no abre uno que no sabe leer (`console_schema:N`); una anterior al registro es esquema 1 | `test_a_console_records_its_schema_and_refuses_one_it_cannot_read`, `test_a_console_from_before_the_schema_record_is_read_as_schema_1` |
| Migración compatible de la consola | Escribir un esquema nuevo de consola sin expandir antes es `no_expand_step`, igual que en la cola | `test_a_console_schema_change_also_needs_its_expand_step` |
| Restaurar en una consola compatible | Una copia de un esquema que la consola no lee se rechaza (`schema_incompatible:N`) sin cargar nada | `test_a_backup_is_only_restored_into_a_console_that_reads_its_schema` |
| Acta de restauración | `backup` → `journal` → `restore` por línea de comandos en una base nueva: el acta dice operador, duración, copia (huella y esquema), borrados reaplicados, caducados y recibos que verifican con la clave del colector (7/7) o no con otra (0/7), y lo que queda pendiente de personas | `test_the_restore_drill_runs_from_the_command_line_and_leaves_a_record` |
| Instalación sin red | Sin wheels el canal `release` no sale (`no_wheels`); con ellos, un wheel por componente con su huella en `requirements.lock`; un wheel que sobra o de otra versión (`wheel_unexpected`) o que falta (`wheel_missing`) se rechaza | `test_an_offline_bundle_carries_a_wheel_for_every_component_and_a_lock_with_its_hash`, `test_the_release_channel_comes_out_with_every_decision_resolved_and_a_bulletin` |
| Imagen base dentro del bundle | Con `--oci-base` el bundle firmado lleva la base que fija el Containerfile y su huella en la procedencia; un archivo que no es esa imagen `oci_base_mismatch`; sin decisión de licencia `license_undeclared` (hoy pendiente: sólo candidata) | `test_an_offline_bundle_can_carry_the_pinned_base_image_so_the_client_builds_without_a_registry` |
| Cero salida por fase | En un espacio de red cuya única salida es una interfaz ficticia con contador nftables (IPv4, IPv6 y DNS; el contador se comprueba antes con dos conexiones de prueba): instalación desde el bundle y, sobre el código del bundle, las suites de error (colector, agente), investigación (vistas, caso), export (evidencia, verificador, retención) y actualización (instalar, fallar y volver, revertir): **0 paquetes** de salida en 108 pruebas | `tests/check_it_offline_install.sh` (CI, job `source`) |
| OCI por digest | Sin la base en el almacén local, se carga desde el bundle; la imagen se construye con `--pull=false --network none`, arranca sin red y de sólo lectura e imprime su identificador (sha256 de su configuración) | `tests/check_it_offline_install.sh --oci` (CI; aquí no hay Docker sin contraseña) |

Límites de este corte:

- El contador de salida está en el propio host y no cuenta ICMPv6 (lo emite el núcleo al levantar la interfaz).
  Las fases son las suites sobre el código y las dependencias del bundle, no la consola en servicio con su UI.
- La comprobación de salud por defecto de `update.py` lee la cola del sensor; que una consola que no arranca
  sobre su esquema provoque la vuelta automática depende del `--health-cmd` del operador. La recepción
  con los recibos intactos tras un update fallido de la consola se prueba en las VM.
- `restore` acepta una copia por su esquema, no por la forma de cada tabla: con un único esquema (1) son lo
  mismo; el primer paso de expansión de la consola tendrá que convertir las copias del esquema anterior.
- Los wheels son del Python del build (`provenance.json`, `builder.python`): el cliente usa ese intérprete o el
  de la imagen, que tiene la misma versión.
- La imagen se construye en el cliente: la declaración firmada cubre el bundle (base incluida), no la imagen
  resultante, que se despliega por su identificador. Una imagen firmada por el proveedor en un registro queda
  fuera. Redistribuir la base (Debian y CPython) espera la decisión de licencia de su responsable.
- **Pendiente** de personas: instalación y update en las dos VM limpias con un segundo operador y tiempos;
  medición **externa** de conexiones con la WAN bloqueada en instalación, error, investigación, export y update;
  restauración con las claves propias del cliente, tras perder el host de la consola, y firma del acta por el
  cliente; revisión independiente de seguridad y autorización de red, finalidad y plazos antes de datos del cliente.
