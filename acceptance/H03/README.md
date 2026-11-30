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
API de gestión: permisos por rol, aislamiento entre tenants, MFA reciente y audit trail.

Salida de `it/case.py` sobre el fixture tras registrar la decisión «investigar»:

```text
CASO DEMO-1 · sensor S1 · corte 2026-11-25T10:01:02Z
Línea temporal
  #1  S1 c81d1d40:1   network.connection.start obs=2026-11-25T10:00:01Z rec=2026-11-25T10:00:02Z sesión=A recibo=5985c8f1 {'src': '192.0.2.8:50101', 'dst': '192.0.2.20:8080', 'interface': 'decoy0', 'transport': 'tcp'}
  #2  S1 c81d1d40:2   auth.result              obs=2026-11-25T10:00:02Z rec=2026-11-25T10:00:03Z sesión=A recibo=c690301f {'method': 'basic', 'outcome': 'failed', 'status': 401}
  #3  S1 c81d1d40:3   network.connection.start obs=2026-11-25T10:00:05Z rec=2026-11-25T10:00:06Z sesión=B recibo=594fa627 {'src': '192.0.2.8:50102', 'dst': '192.0.2.20:8080', 'interface': 'decoy0', 'transport': 'tcp'}
  #4  S1 c81d1d40:4   sensor.heartbeat         obs=2026-11-25T10:00:05Z rec=2026-11-25T10:00:06Z sesión=— recibo=7cf41fd3 {'queued': 1, 'lost': 0, 'lost_unknown': False}
  #5  C1 bd351d9f:1   collector.visibility     obs=2026-11-25T10:00:36Z rec=2026-11-25T10:00:36Z sesión=— recibo=d7451462 {'event': 'heartbeat_overdue', 'sensor_id': 'S1'}
  #6  S1 a69a5329:1   sensor.lifecycle         obs=2026-11-25T10:06:00Z rec=2026-11-25T10:01:01Z corregida≈2026-11-25T10:01:00Z±2.0s sesión=— recibo=dd26112c {'event': 'start'}
  #7  C1 bd351d9f:2   collector.visibility     obs=2026-11-25T10:01:01Z rec=2026-11-25T10:01:01Z sesión=— recibo=12b0db69 {'event': 'reception_resumed', 'sensor_id': 'S1'}
Sesiones
  A: 192.0.2.8:50101 → 192.0.2.20:8080 (decoy0) [#1,#2] sin cierre observado al corte · ALERTA it.credential_presented [#1,#2]
  B: 192.0.2.8:50102 → 192.0.2.20:8080 (decoy0) [#3] sin continuación observada al corte
Huecos de visibilidad
  S1: en duda desde 2026-11-25T10:00:06Z · aviso 2026-11-25T10:00:36Z · reanudación 2026-11-25T10:01:01Z [#4,#5,#6,#7]
Aristas
  session:A → service:decoy0/192.0.2.20:8080  CONNECTED_TO (observed, sensor) [#1]
  action:ee584044-5957-4b1b-8853-c1c556e247e3 → session:A  PART_OF_SESSION (observed, sensor) [#2]
  session:B → service:decoy0/192.0.2.20:8080  CONNECTED_TO (observed, sensor) [#3]
  session:A → session:B  SHARES_SOURCE (derived, ip-eq/1) [#1,#3]
  session:B → cut:2026-11-25T10:01:02Z  NO_FURTHER_OBSERVATION (derived, snapshot/1) [#3,#4,#5,#7]
  sensor:S1 → gap:eac28c28-346b-4ab4-93d3-690da8e26219  VISIBILITY_GAP (derived, timeout/1) [#4,#5,#6,#7]
  gap:eac28c28-346b-4ab4-93d3-690da8e26219 → recovery:ce66c186-6d4b-49bc-b495-5a07a22b466d  VISIBILITY_GAP (derived, timeout/1) [#4,#5,#6,#7]
Artefactos: ninguno recogido
Decisión 2026-11-25T10:01:07Z analista@T1: investigar — Autenticación denegada en A; B sin continuación; silencio con causa pendiente [#1,#2,#5,#7]
```

Pendiente (H03b–d): abrir el original con permiso propio auditado (`raw.read`), exportación
evidence/1 con firma del custodio y watermark, verificador offline (0/2/1) ejecutado por un tercero
y caducidad con registro de borrados. Paso humano: navegación alerta → original en la revisión del PR.
