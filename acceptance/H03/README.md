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

Pendiente (H03c–d): verificador offline (0/2/1) ejecutado por un tercero con resultados negativos y
caducidad con registro de borrados. Paso humano: navegación alerta → original y descarga del paquete
en la revisión del PR.
