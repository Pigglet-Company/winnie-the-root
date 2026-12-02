# H03 · DEMO-1 en cuatro vistas (H03a)

Fixture reproducible del diseño §10 «Un caso en cuatro vistas»: T1/S1, dos conexiones desde
192.0.2.8 al señuelo, 401 en A, B sin continuación, último latido en el lote de E3, aviso del
colector C1 a los 30 s, nuevo boot con reloj +300 s (±2 s) y reanudación. Corte del caso
10:01:02Z.

```bash
cd tests && python3 -m unittest test_it_case -v
```

`CaseTest` construye E1–E7 con el agente, el buzón y el temporizador reales (relojes inyectados) y
comprueba línea temporal, sesiones, huecos, todas las aristas de la tabla del diseño, la inferencia
oculta por defecto y la decisión con evidencias del caso. `CaseApiTest` recorre la misma vía por la
API de gestión: permisos por rol (la pantalla «Sesión» con `sessions.read`; el grafo, además, con
`graph.read` y `events.read`), aislamiento entre tenants, MFA reciente y audit trail. El grafo se pide
por caso y corte con presupuesto de nodos y cursor (`?budget=&cursor=`); cada nodo lleva su clave
(tenant, tipo, id) y cada ID abre su detalle con el recibo firmado
(`GET /api/v1/cases/{id}/events/{event_id}`); el original queda tras `raw.read` (H03b).

Diferencias medidas con la tabla del diseño, a favor del sistema real:

- E4 declara `queued: 1`, no 0: el latido sale con E3 todavía en la cola del agente, en el mismo
  lote. El diseño dice «cola 0 en la muestra»; la vista enseña lo que el agente declaró, no lo que
  habría sido ideal. La salud del plugin (`plugins`) sí viaja en el latido.
- Artefactos: el catálogo IT no tiene ningún tipo de artefacto; la vista lo dice expresamente
  («ningún artefacto recogido») en lugar de dejarlo en blanco.

Salida de `it/case.py` sobre el fixture tras registrar la decisión «investigar»:

```text
CASO DEMO-1 · sensor S1 · corte 2026-11-25T10:01:02Z · reglas it.credential_presented/1;ip-eq/1;snapshot/1;timeout/1
Línea temporal
  #1  S1 52de7dc6:1   network.connection.start obs=2026-11-25T10:00:01Z rec=2026-11-25T10:00:02Z sesión=A recibo=d80831b6 {'src': '192.0.2.8:50101', 'dst': '192.0.2.20:8080', 'interface': 'decoy0', 'transport': 'tcp'}
  #2  S1 52de7dc6:2   auth.result              obs=2026-11-25T10:00:02Z rec=2026-11-25T10:00:03Z sesión=A recibo=1093f155 {'method': 'basic', 'outcome': 'failed', 'status': 401}
  #3  S1 52de7dc6:3   network.connection.start obs=2026-11-25T10:00:05Z rec=2026-11-25T10:00:06Z sesión=B recibo=1c6e16f0 {'src': '192.0.2.8:50102', 'dst': '192.0.2.20:8080', 'interface': 'decoy0', 'transport': 'tcp'}
  #4  S1 52de7dc6:4   sensor.heartbeat         obs=2026-11-25T10:00:05Z rec=2026-11-25T10:00:06Z sesión=— recibo=8976b36b {'queued': 1, 'lost': 0, 'lost_unknown': False, 'plugins': {'http': {'state': 'running', 'restarts': 0}}}
  #5  C1 afb8d990:1   collector.visibility     obs=2026-11-25T10:00:36Z rec=2026-11-25T10:00:36Z sesión=— recibo=b0eb1f9b {'event': 'heartbeat_overdue', 'sensor_id': 'S1'}
  #6  S1 42d17d5c:1   sensor.lifecycle         obs=2026-11-25T10:06:00Z rec=2026-11-25T10:01:01Z corregida≈2026-11-25T10:01:00Z±2.0s sesión=— recibo=f934f07b {'event': 'start'}
  #7  C1 afb8d990:2   collector.visibility     obs=2026-11-25T10:01:01Z rec=2026-11-25T10:01:01Z sesión=— recibo=dce89908 {'event': 'reception_resumed', 'sensor_id': 'S1'}
Sesiones
  A: 192.0.2.8:50101 → 192.0.2.20:8080 (decoy0) [#1,#2] sin cierre observado al corte · ALERTA it.credential_presented [#1,#2]
  B: 192.0.2.8:50102 → 192.0.2.20:8080 (decoy0) [#3] sin continuación observada al corte
Huecos de visibilidad
  S1: en duda desde 2026-11-25T10:00:06Z · aviso 2026-11-25T10:00:36Z · reanudación 2026-11-25T10:01:01Z [#4,#5,#6,#7]
Aristas
  connection:672be334-32e7-4149-a61b-7ad5db986cc8 → asset:decoy0/192.0.2.20:8080  CONNECTED_TO (observed, sensor) [#1]
  action:b46e65b8-722f-4aa8-817b-f8cd10d94b51 → session:A  PART_OF_SESSION (observed, sensor) [#2]
  connection:9f11b300-99e4-4942-b76e-1bac590bd398 → asset:decoy0/192.0.2.20:8080  CONNECTED_TO (observed, sensor) [#3]
  session:A → session:B  SHARES_SOURCE (derived, ip-eq/1) [#1,#3]
  session:B → cut:2026-11-25T10:01:02Z  NO_FURTHER_OBSERVATION (derived, snapshot/1) [#3,#4,#5,#7]
  sensor:S1 → interval:2f49c20b-4298-4ed9-94c6-2a6531084940  VISIBILITY_GAP (derived, timeout/1) [#4,#5,#6,#7]
  interval:2f49c20b-4298-4ed9-94c6-2a6531084940 → resumption:e5cd7212-f655-4ee5-9f53-ba5b50fc7f67  VISIBILITY_GAP (derived, timeout/1) [#4,#5,#6,#7]
Artefactos: ningún artefacto recogido
Decisión 2026-11-25T10:01:07Z analista@T1: investigar — Autenticación denegada en A; B sin continuación; silencio con causa pendiente [#1,#2,#5,#7]
```

## H03b · original autorizado y evidence/1

`tests/test_it_evidence.py` reproduce DEMO-1 y comprueba:

- Original: sin `raw.read` 403; sin finalidad 422; con `original_reader` pero sin el caso en
  `raw_cases` 403; con el caso 200 con los bytes exactos y el recibo, que verifica; otro tenant 404.
  Cada intento, también denegado, queda en la cadena de custodia con rol y finalidad. Si la cadena no
  admite la anotación, la lectura se bloquea (503) y no sale ningún byte.
- Exportación (custodio con MFA reciente; analista 403; MFA antigua 403): el ZIP contiene exactamente
  los miembros del diseño §10 más `raw/<event_id>.json` por original, sin nombres repetidos;
  `manifest.sig` verifica con la clave del custodio; cada miembro coincide en bytes y SHA-256 con el
  manifiesto; watermark `{cut 10:01:02Z, last_received_at 10:01:01Z, originals 7, commit_xmin}`; salvedades
  temporal [E6] y de cobertura [E4,E5,E6,E7]; omisión «artefactos: ningún artefacto recogido».
  Un recibo que no verifica con la clave de recibos declarada impide sellar, igual que un ID de
  original que no es un nombre de miembro seguro (`../…`). Caducidad de descarga ≤ 24 h (H4).
- Entrega (`POST …/delivery`, finalidad en el cuerpo): anota `export.deliver` con el hash del
  manifiesto y el destinatario; caducada 410; otro tenant 404; sin finalidad 422 y anotada como denegada. Las entregas posteriores no entran en el paquete (sin autofirma
  circular): `custody.ndjson` sólo lleva la solicitud.

## H03c · verificador offline

`it/verify.py` sólo usa la biblioteca estándar y `cryptography`; la raíz de confianza (claves del custodio
y de recibos) llega por otro canal y las copias de `keys/` no se usan:

```
python3 -I it/verify.py paquete.zip --export-key custodio.pem --receipt-key colector.pem [--json]
```

Da un resultado por eje (estructura, confianza, integridad, trazabilidad, cobertura, temporal) y sale con
0 verificable sin reservas, 2 íntegro con salvedades o 1 fallo. `tests/test_it_verify.py` ejecuta los
ensayos del diseño §10 sobre DEMO-1:

| Ensayo | Resultado |
|---|---|
| Paquete íntegro con la raíz conocida | 2: cobertura [E4,E5,E6,E7], temporal [E6]; 7 originales |
| Caso con corte tras E3 (sin hueco ni desfase) | 0 |
| Un byte cambiado en `raw/E2` | 1: integridad de `raw/<E2>.json` y enlace con el recibo de E2; la firma sigue válida |
| Paquete re-firmado con otra clave y `keys/export.pub` sustituida | 1: confianza (los hashes cuadran) |
| Recibos verificados con otra clave de colector | 1: confianza |
| Re-firmado por el custodio con un recibo repetido, una salvedad que los datos no sostienen, un ausente declarado que está presente, un reloj distinto de la proyección o una versión de proyección no admitida | 1 |
| Contenido firmado pero malformado (watermark que no es un objeto) | 1: estructura, con informe por eje |
| Proyección cambiada y re-firmada por el custodio | 1: `events.ndjson` no se sigue del original de E2 |
| Salvedad de cobertura retirada del manifiesto | 1 |
| Paquete parcial con el original ausente declarado | 2 |
| Original ausente sin declarar | 1 |
| ZIP roto, entrada duplicada (también sólo en mayúsculas), `../`, ruta absoluta, miembro inesperado, sin manifiesto, enlace simbólico, expansión excesiva | 1: estructura, sin leer más |
| CLI con `python -I` y PEM externos | 2 con «íntegro con salvedades»; 1 nombrando el miembro alterado |

Límites v1: una clave por papel, sin historial de rotaciones; de los perfiles viaja el digest, no
el documento; el binario del verificador se comprueba aparte con la raíz de distribución (H04).

## H03d · caducidad, copias bajo control y restauración

`it/retention.py` lleva el inventario de clases (cada tabla con responsable, plazo y acción) y el job de
caducidad, que el colector ejecuta cada hora (`retention.expire`; también `python3 it/retention.py expire`).
Cada borrado y cada revocación deja una lápida en el registro de borrados, encadenada y firmada con la clave
del colector (la gestión firma sus revocaciones con su propia clave, `--journal-key`; al restaurar se dan
ambas públicas). `tests/test_it_retention.py`:

| Ensayo | Resultado |
|---|---|
| Toda tabla del esquema figura en el inventario con clase, responsable y plazo | OK (original 7 d, descarga del paquete hasta su caducidad, backup 7 d) |
| Antes de 7 d no caduca nada | 7 originales siguen |
| T0+7 d: los 7 originales de DEMO-1 caducan | el caso conserva las 7 referencias como lápidas (ID, recepción, `raw_sha256`, recibo, motivo); el original autorizado responde «expired» y queda en la custodia; repetir el job no borra nada más |
| Registro de borrados alterado o sin su comienzo | rechazado |
| Exportación después de la caducidad (caso con un original posterior) | `partial`, `missing` con los 7 caducados; el verificador da 2 con salvedad de cobertura por cada referencia caducada |
| Descarga del paquete tras su caducidad | `archive` vaciado |
| Caducidad en cada copia (`retention.copies`) | almacén «al día», backup y descarga «borrada» (el fichero ya no existe), copia entregada «fuera del control del proveedor» con las obligaciones del receptor, también en el manifiesto |
| Restauración con la clave X25519 del cliente de un backup anterior a la caducidad y a una revocación | en una sola transacción: carga, reaplica los 7 borrados y la revocación, pasa el job; las referencias del caso quedan como lápidas |
| Revocación, reingreso con otro certificado, backup y restauración | el certificado revocado sigue revocado y el del reingreso sigue vigente |
| Dos anotaciones caducadas, restauración y nota nueva; segunda restauración con ese registro | la nota nueva sobrevive: no reutiliza el identificador de una borrada |
| Restauración con otra clave o con el registro alterado | rechazada; el destino queda vacío |
| Backup cifrado por tenant | sin texto de los originales ni sus IDs en claro; el fichero se crea después de su registro y se borra después del commit de su caducidad |
| Cola del sensor (`tests/test_it_agent.py`): lo apartado tras 7 d desde la observación | borrado; lo pendiente sigue en cola |

Límites v1: no hay bloqueo por caso (el diseño lo prevé para las capturas de evidencia, que el piloto IT
no recoge); restaurar en un destino con otros tenants puede chocar en los IDs secuenciales y entonces se
revierte entera; un backup puede retener un original hasta 7 d más allá de su plazo, y el registro lo
vuelve a borrar al restaurar. El registro de borrados vive en el almacén y no viaja en los backups: quien
restaura debe traerlo de la copia protegida (p. ej. la réplica de auditoría); con un prefijo antiguo pero
íntegro la restauración sólo comprueba que cubre el backup, no que sea el último. Las aristas del grafo se
derivan al leer, así que no persisten tras la caducidad: las referencias del caso resuelven como lápidas.
Los logs de servicio van a stdout/journald y su plazo (30 d) lo fija el host, no este job; no copian
originales ni credenciales.

Paso humano pendiente: navegación alerta → original, descarga del paquete y verificación por un tercero en
otra máquina, y una restauración con la clave real del cliente, en la revisión del PR.
