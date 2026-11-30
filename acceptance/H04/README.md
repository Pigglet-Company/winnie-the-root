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
python3 it/release.py build --key release.pem --version 0.4.0-rc1 --out dist --advisories boletin.json
python3 it/release.py verify --root raiz.pub.pem --trust trust.json dist/winnie-it-0.4.0-rc1.release.json
python3 it/release.py veto --root raiz.pem --trust trust.json --version 0.4.0-rc1
cd tests && python3 -m unittest test_it_release -v
```

| Prueba de la ficha | Esperado | Observado |
|---|---|---|
| Bundle con SBOM y procedencia | Verifica frente a la raíz; contiene sensor, agente, consola, plugins, verificador y decisiones, sin tests ni claves; SBOM SPDX 2.3 con cada componente, versión, licencia declarada, decisión y dependencias; procedencia con commit, árbol limpio y huella de cada fichero | `test_a_candidate_bundle_verifies_against_the_root_and_carries_its_sbom_and_provenance` |
| Build reproducible | El mismo árbol produce los mismos bytes | `test_the_same_tree_builds_the_same_bytes` |
| Firma incorrecta | Clave nunca delegada `not_delegated`; declaración alterada `bad_signature`; un byte del bundle cambiado `bundle_mismatch` | `test_a_release_signed_by_a_key_the_root_never_delegated_or_altered_is_refused` |
| Raíz offline y delegación revocable | Documento firmado por otra raíz `bad_trust`; revisión anterior a la vista `stale_trust`; clave revocada `revoked`; delegación caducada `delegation_expired` | `test_what_verification_refuses_and_why` |
| Release vetada | Bien firmada pero vetada `vetoed`; vetar otra versión no la afecta | `test_what_verification_refuses_and_why` |
| Dependencia sin licencia resuelta | Sin decisión `license_undeclared` (ningún canal); pendiente en `release` `license_pending`; sin fijar `not_pinned`; en el boletín `vulnerable`; `release` sin boletín `no_advisories` o con árbol sucio `dirty_tree`; nada sale | `test_what_the_release_gates_refuse` |
| Release con todo resuelto | Sale y la licencia concluida consta en el SBOM | `test_a_release_with_every_decision_resolved_and_a_bulletin_comes_out` |
| Cierre según el Python de destino | `typing-extensions` sólo con Python < 3.13 | `test_the_dependency_closure_follows_the_target_python` |

Qué puede distribuirse y quién decide lo pendiente: todas las decisiones de `it/licenses.json` están
**pendientes**. La licencia del producto (`winnie-it`) la decide el titular del producto en el cierre H05; las
de terceros, el responsable de licencias. Hasta entonces sólo sale el canal `candidata`, que las declara en el
SBOM (`licenseConcluded: NOASSERTION` y quién decide). Los wheels de `psycopg-binary` y `cryptography` incluyen
bibliotecas nativas (libpq, OpenSSL, Kerberos, LDAP, SASL…) cuyas licencias deben constar por separado. La
base GeoIP no se distribuye en el bundle IT.

Límites de este corte:

- El bundle lleva el código; las dependencias las instala el operador desde `requirements.txt`. Los wheels
  con sus hashes para la instalación sin red y la imagen OCI por digest llegan con la instalación offline (H04d).
- El boletín de vulnerabilidades es un fichero que aporta quien construye (identificador, paquete y versiones
  afectadas); su obtención y su política de excepciones son de la operación de release (cierre H05).
- El número de serie mínimo que recuerda cada instalación y la vuelta sólo a versiones permitidas llegan con
  la actualización por anillos (H04c).
- Custodia de la raíz offline, ceremonia de delegación y suplente: **pendiente** de los responsables.
