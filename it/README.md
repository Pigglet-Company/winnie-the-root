# Piloto IT (candidato H01)

Camino del perfil `piloto/it-minimo` (diseño §9): listener HTTP → agente con cola local →
colector mTLS → PostgreSQL. Vive aparte de `modules/` y no forma parte del bundle académico: ni
`scripts/up.sh` ni las imágenes del TFM lo arrancan.

| Pieza | Qué hace |
|---|---|
| `listener.py` | Señuelo HTTP mínimo: siempre 401 con desafío Basic. Límites antes de leer (8 KiB de cabecera, 64 KiB de cuerpo declarado, sin chunked). Minimiza antes de emitir: clase, resultado, sesión técnica y perfil; nunca ruta, cabeceras, cuerpo ni credencial. TLS obligatorio fuera de loopback. |
| `agent.py` | Asigna event_id, boot y secuencia una vez y guarda los bytes exactos en SQLite (WAL). Exige volumen dm-crypt salvo `--allow-unencrypted-queue`. Lotes de 100 ítems / 1 MiB, resultado por ítem, cola de 256 MiB con pérdida contada e incidencia reservada, latido cada 10 s con contadores por arranque (producidos, admitidos, repetidos, rechazados, en conflicto, perdidos, descartados). |
| `contract.py` | Reglas del contrato v1.0 ([contracts/it-v1](../contracts/it-v1/README.md)). |

```bash
python3 it/listener.py --host 0.0.0.0 --port 8443 --cert c.pem --key k.pem \
  --queue /srv/winnie-queue/queue.db --tenant T1 --sensor S1
```

Pruebas: `python3 -m unittest discover -s tests -p 'test_it_*.py'`.

Colector (`collector.py`, `store.py`, `enroll.py`; dependencias en `requirements.txt`): alta con token de un uso y huella,
certificado de 7 días renovable con el vigente (`enroll.py --renew`; el anterior queda retirado), revocación
que actúa en el siguiente lote incluso sobre una conexión abierta, una transacción PostgreSQL por registro y
recibo Ed25519. La identidad es (tenant, sensor) del certificado: el mismo `sensor_id` en dos tenants son dos
sensores.

Gestión (`admin.py`, `oidc.py`): API distinta del buzón de sensores, en otra dirección y puerto. Autentica
con un token OIDC del IdP del cliente (ES256/RS256 del JWKS configurado; nunca `none` ni HMAC). El tenant sale
del token y un objeto ajeno responde igual que uno inexistente. Roles → permisos: `operator` fleet.read,
`responder` fleet.read + fleet.revoke, `admin` fleet.read + fleet.write, `analyst` events.read, `monitor` network.report. Toda sesión de persona
exige MFA (`amr` con `mfa`); revocar, dar de alta y publicar perfiles, además, MFA reciente (`auth_time` de
menos de 15 min). `monitor` es la cuenta de servicio de la pasarela y sólo puede informar contadores. Cada escritura, permitida o
denegada, queda en `admin_actions` con actor, tenant, operación, objetivo y contexto MFA.

Perfil declarativo (`profile.py`, `manifest.json`): la gestión publica revisiones del perfil deseado firmadas
con Ed25519 (`PUT /api/v1/sensors/{id}/profile` con `If-Match` de la revisión vigente; sin él, 428; con una
obsoleta, 412 y la vigente). El formulario sale del catálogo de plugins, firmado (`GET /api/v1/manifest`): sólo plugins y campos
tipados, sin órdenes ni texto libre. Revertir publica una revisión nueva con el contenido de otra anterior. El
sensor recoge el perfil por el buzón mTLS (`GET /v1/profile`), sólo aplica uno firmado por la clave recibida en
el alta, para su identidad, posterior al aplicado y válido contra su catálogo de plugins, e informa aplicado o error
(`POST /v1/profile/status`). La gestión muestra deseado, aplicado y error por separado; aplicado y error van marcados
`declared_by: sensor`, porque los afirma el guest.

Supervisor de plugins (`sensor.py run --queue Q --tenant T --sensor S --sensor-dir DIR --collector https://…`): cada plugin del perfil
aplicado (`http-basic`, `http-basic-tls`) corre en su propio proceso con límites de memoria y descriptores, y
sólo envía líneas JSON (latido cada 0,5 s y registros) al agente, que es quien asigna identidad y encola. Un
plugin colgado se marca `sin_respuesta` a los 2 s y uno caído se reinicia con espera creciente; el otro sigue
sirviendo. La cuota por plugin (`max_events_per_s`) descarta registros, nunca servicio, y lo descartado se
cuenta. Un plugin sólo puede enviar registros de interacción (`protocol.request`, `auth.result`…): latidos,
acciones de gestión o recibos falsos se descartan, y una línea de más de 64 KiB lo reinicia. `config_ref` nombra la revisión y el digest del perfil aplicado, y el latido lleva el estado de cada
plugin.

Plugins externos (`plugin.py`, `plugins/`; H04a): con `--plugins-dir DIR --distribution-key PUB.pem` el
sensor y la gestión añaden al catálogo cada paquete de `DIR` cuya firma, ficheros, ABI, permisos y límites se
verifican. Un paquete rechazado no se lanza ni abre su puerto y aparece en la salud como `rechazado` con su
motivo (`unsigned`, `bad_signature`, `file_mismatch`, `abi_incompatible`, `kind_not_allowed`,
`limit_exceeded`, `name_taken`, `bad_declaration`). El paquete corre como `python3 -I entrypoint --host H
--port P` con sus propios límites y sólo puede enviar los tipos que declara. `plugins/banner` es el segundo
protocolo de prueba. Detalle en [acceptance/H04](../acceptance/H04/README.md).

Bundle de release (`release.py`, `licenses.json`; H04b): `build` empaqueta sensor, agente, consola, plugins,
perfiles, verificador y guías en un tar determinista con su SBOM SPDX 2.3, su procedencia (commit, entorno,
puertas) y las decisiones de licencia, y firma la declaración con una clave de release delegada. Sólo sale si
cada componente del cierre de `requirements.txt` está fijado y tiene su decisión de licencia, y ninguno figura
en el boletín de vulnerabilidades; el canal `release` exige además árbol limpio, decisiones resueltas y boletín.
`verify` lo comprueba frente a la clave raíz offline y el documento de confianza (`delegate`, `revoke`, `veto`),
que también delega la clave de distribución de plugins (`delegate --purpose plugin`, `plugin-key`).

Actualización (`update.py`; H04c): `install` verifica la release, la extrae junto a las anteriores y la pone
en servicio; si no pasa la comprobación de salud vuelve sola a la que había sin tocar la cola. `rollback` sólo
vuelve al conjunto permitido (instalada, no vetada ni fuera de soporte, y capaz de leer el esquema de la cola),
`next` decide el siguiente anillo del despliegue y `retire` da de baja la instalación conservando su historial
y las claves públicas. El fin de soporte lo fija la raíz (`release.py eol`).

Sin red (H04d): `release.py build --wheels` mete en el bundle firmado un wheel por componente y un
`requirements.lock` con su huella (`pip --no-index --require-hashes`); `Containerfile` construye desde él una
imagen OCI con la base fijada por digest (que `--oci-base` mete en el bundle), sin registro ni red. La consola guarda su esquema y sigue, con la cola,
la regla de expandir → escribir → contraer; `retention.py restore` sólo carga copias de un esquema que lee y
deja el **acta de restauración**. Guía para el cliente sin salida: [docs/it-offline-support.md](../docs/it-offline-support.md).

Piloto (`pilot.py`; H05): comprueba el preacuerdo, asigna el triage con logs y con consola de forma
contrabalanceada con códigos para adjudicar a ciegas, resume las observaciones de clase en vivo dentro de las
ventanas (cuantiles con su intervalo, o pendientes con el n que haría falta; la carga por sensor y protocolo; el
triage por brazo; lo sintético no cuenta), comprueba el ejercicio PSIRT con
los plazos del art. 14 CRA y deja el acta de piloto en borrador, con la promoción pendiente si falta algún
dato. Ficheros y pruebas: [acceptance/H05](../acceptance/H05/README.md).

Entrega (`delivery.py`; cierre H05): comprueba el alcance aprobado (matriz SO/ABI, SLO, soporte, PSIRT,
parches, avisos y fin de soporte), cierra los derechos por activo, lista las diferencias del bundle candidato con el
pilotado y las suites a repetir, y arma el expediente de entrega con sus cuatro expedientes enlazados; sin
todas las aprobaciones queda candidata. Guía: [docs/it-delivery.md](../docs/it-delivery.md); pruebas:
[acceptance/H05-cierre](../acceptance/H05-cierre/README.md).

Contención exterior (`containment.py`, [docs/it-containment.md](../docs/it-containment.md)): de la matriz de
conectividad del sensor salen la ACL nftables para el hipervisor o la pasarela (nunca para el guest), el corte
de su vNIC y la sonda que, desde una VM controlada, comprueba que sólo alcanza el buzón en IPv4 e IPv6. `containment.py observe` lee los contadores
de la tabla en la pasarela y, con `--report URL`, los envía como monitor de red (`POST /api/v1/sensors/{id}/network`
con la cuenta `monitor`); la vista lo enseña como fuente propia (`sin_fuente`, `primera_lectura`, `silencio`,
`trafico`, `sin_trafico`) con los descartes entre las dos últimas lecturas. Listener,
buzón y gestión aceptan como mucho 64 conexiones simultáneas; por encima se cierran sin crear hilo.

Con `--collector https://… --sensor-dir DIR` el listener entrega la cola en segundo plano y reintenta
los mismos bytes si el colector no responde.

Vista (`view.py`): alertas de la regla `it.credential_presented` (cada presentación de credencial, con
sus evidencias y recibo; un sondeo sin credencial no la dispara); por sensor, fuente impugnada si hay conflicto, latido, temporizador del colector y monitor de red como fuentes
distintas; arranques con sus faltas de secuencia; por evento, hora observada, recepción, desfase
aparente, recibo y recepción tardía.

```bash
python3 it/view.py --dsn "$DSN" --tenant T1 --sensor S1 --events 20
```

Caso (`case.py`, H03a): el listener registra el inicio de cada conexión y su cierre sólo cuando lo ve;
el colector vigila cada fuente y, cuando vence el plazo de latido (tres intervalos), deja un **aviso de
visibilidad** como productor propio y, con la siguiente recepción, una **reanudación**. Un caso se abre
por sensor y **corte del caso**; su reconstrucción da línea temporal (hora observada, recepción, hora
corregida con incertidumbre si el reloj lo declara, recibo), sesiones con su estado al corte, huecos y
aristas con semántica (`observed`, `derived`, `inferred`), regla y evidencias. Las inferencias del
analista quedan ocultas salvo que se pidan y van «sin calibrar». Gestión: `POST /api/v1/cases`,
`GET /api/v1/cases/{id}[?inferred=1&budget=N&cursor=C]`, `GET …/events/{event_id}` (detalle con
recibo firmado), `POST …/decisions` y `POST …/annotations` (analista: `events.read`, `sessions.read`,
`graph.read`, `case.write`; nodos y aristas sólo con `graph.read` y `events.read`; escrituras con MFA
reciente y auditadas). El caso guarda la revisión de reglas con que se abrió. El cierre de conexión
dice quién cerró (`client`, `listener`, `unknown`) y los bytes en cada sentido.

```bash
python3 it/case.py --dsn "$DSN" --tenant T1 --case DEMO-1 [--inferred]
```

Custodia (`evidence.py`, H03b): el **original autorizado** (`POST /api/v1/cases/{id}/events/{event_id}/original`
con `purpose`) devuelve los bytes exactos y su recibo sólo a quien tiene `raw.read` (rol
`original_reader`, añadido al analista, o `custodian`) **para ese caso** (claim `raw_cases` del IdP); la
anotación en la **cadena de custodia** va en la misma transacción que la lectura y, si falla, la lectura
se bloquea (503). Los intentos denegados también entran en la cadena. La **exportación** (`POST
…/exports` con `purpose`, `recipient`, `expires_at` ≤ 24 h; `export.create` + `raw.export` + MFA
reciente) lee vistas y originales en una sola instantánea y genera el
ZIP evidence/1 con los miembros del diseño §10, firma `manifest.json` y cada recibo con la clave del
**custodio** (`--custodian-key`, distinta de la de recibos, cuya pública se pasa con `--receipt-pub`) y
declara watermark (corte, última recepción, originales y `commit_xmin` de la instantánea), revisión de
reglas, omisiones (artefactos) y **salvedades** (reloj, cobertura). Un original cuyo ID no sirve como
nombre de miembro bloquea el sellado. La **entrega** (`POST …/exports/{export_id}/delivery` con `purpose`
en el cuerpo, `raw.export` + MFA) anota el hash del manifiesto; una exportación caducada responde 410.
El paquete sellado se guarda en `exports` sólo hasta su caducidad de descarga. Todo intento, permitido o denegado, queda además en `admin_actions`.

Verificación offline (`verify.py`, H03c): un tercero comprueba el paquete sin el sistema, con
`python3 -I it/verify.py paquete.zip --export-key custodio.pem --receipt-key colector.pem`. Rechaza rutas
absolutas, traversal, enlaces, duplicados, expansión excesiva y miembros no listados; verifica la firma con la
raíz externa, bytes y SHA-256, recibos, enlaces original → adquisición → recibo, la proyección recalculada,
el watermark y que las salvedades derivadas estén declaradas. Sale con 0, 2 (salvedades) o 1 (fallo).

Caducidad (`retention.py`, H03d): un inventario da a cada tabla clase, responsable, plazo y acción; el
colector aplica los plazos cada hora y deja una **lápida** por borrado en el **registro de borrados**,
encadenado y firmado (el colector con su clave; la gestión con la suya, `--journal-key`, y
`collector.py revoke` con `--receipt-key`). Cada revocación nombra los certificados que revoca, así que
reaplicarla no toca un reingreso posterior. El sensor borra a los 7 d lo que tiene apartado (rechazado o en
conflicto) con su original. Un caso con originales caducados conserva sus
referencias y su exportación es un **paquete parcial**. `retention.backup` cifra la copia del tenant con la
clave X25519 del cliente; `retention.restore` la carga, reaplica borrados y revocaciones del registro
verificado y vuelve a pasar el job en una sola transacción. `retention.copies` confirma la caducidad en cada
copia bajo control y lista las copias entregadas con las obligaciones del receptor.

Aceptación de extremo a extremo y límites medidos: [acceptance/H01](../acceptance/H01/README.md);
caso DEMO-1: [acceptance/H03](../acceptance/H03/README.md).
