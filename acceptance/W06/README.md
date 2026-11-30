# W06 · TFM reproducible

Registro de la unidad W06 ([design.md §4](../../docs/design.md); trazabilidad UI-SESSION-001 y
GRAPH-GAP-001). La unidad se entrega en cortes; este registro crece con cada uno.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (W06a) | Release por digest, export con campos autorizados, paneles sensibles marcados por clase de procedencia, permisos efectivos y retención local en el runbook | PR #22 |
| 2 (W06b) | Latido y diagnóstico de visibilidad; aceptación en ejecución de `synthetic` y `full`: sockets reales, salida denegada, un evento nuevo por servicio, sesión de extremo a extremo, cese/hueco/reanudación, parada/reinicio/limpieza; guion y acta del segundo operador | PR #23, CI verde |
| Cierre | Acta firmada por un operador distinto, con versiones y recuentos | Pendiente: requiere a una persona |

## Corte 1

| Campo | Valor |
|---|---|
| Hito activo | W06 corte 1 |
| SHA | Base `c4f9188` (W05c); el commit de la PR se ve en su historial |
| Entregado | Digests en `modules/*/compose*.yml`, Dockerfiles y scripts de operación; `tools/export_events.py` proyecta `COLUMNS` (sin `auth.password` ni, desde el corte 2, `auth.username`, con `ingest.provenance`, `ingest.run_id`, `rule.id`, `ingest.raw_sha256`) y neutraliza fórmulas en CSV; `build_dashboards.py` separa contraseñas, comandos y payloads por clase de procedencia; `docs/RUN.md`: release, permisos, retención y export |
| Pruebas y resultados | Ver abajo |
| Bloqueos | Ninguno en este corte. Docker local sin permiso para `kali`: la ejecución real de las imágenes fijadas solo la hace CI (job `containers`) |
| Siguiente acción verificable | W06 corte 2: `tests/tfm_acceptance.sh` arranca `full` en CI y obtiene un evento nuevo de cada uno de los seis servicios en OpenSearch |

### Comprobaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Antes: `tests/test_release.py` | 17 referencias sin digest (5 en Compose, 3 en Dockerfiles, 9 en scripts) |
| Antes: `tests/test_report_export.py` | Rojo: el NDJSON sacaba el `_source` entero (contraseña y `raw` incluidos); paneles sin clase de procedencia |
| Digest de cada imagen | Resuelto en Docker Hub (índice multiarquitectura); el resolvedor reproduce el digest de Cowrie ya fijado |
| Después: `python -m unittest discover -s tests` | OK |
| `ruff check modules tests scripts`, `bash -n` de los scripts | Sin hallazgos |
| `build_dashboards.py` regenerado | Coincide con el fichero versionado |

### Límites conocidos

- *Inspect → Download CSV* en Dashboards no pasa por el filtro de campos autorizados; el runbook dice
  que no se use para el informe.
- `hp-web` y `ssh-honeypot/opencanary` se construyen localmente: su identidad es la de sus bases
  fijadas más el contexto de build de la revisión, no un digest publicado.
- Un comando que empiece por `-` (p. ej. `-rf`) también sale con apóstrofo en CSV; en NDJSON sale tal cual.

## Corte 2

| Campo | Valor |
|---|---|
| Hito activo | W06 corte 2 |
| SHA | Commit `3b37f21` (job `acceptance`, run 46414742915); la PR #23 muestra el historial |
| Entregado | Latido cada 10 s por señuelo (healthchecks) y reglas 1.3.0 (`*.sensor_health`); `tools/visibility.py` distingue nunca visto, silencio con causa, cero eventos, activo, huecos y reanudación; panel `hp-latido`; `tests/tfm_acceptance.sh` y job `acceptance`; acta del segundo operador en [acta-segundo-operador.md](acta-segundo-operador.md); capturas en los README |
| Bloqueos | Ninguno técnico. El cierre necesita a una persona distinta que ejecute el guion y firme el acta |
| Siguiente acción verificable | Un segundo operador ejecuta `docs/RUN.md` § «Aceptación por un segundo operador» en un host desechable y adjunta su registro |

### Ejecución en CI (operador `ci`, run 46414742915)

| Paso | Resultado |
|---|---|
| Arranque synthetic: cuadra con su manifiesto y todo lo indexado es sintético | OK |
| Arranque full con contención (init, egress-firewall, up.sh full) | OK |
| Sockets reales en 127.0.0.1, sin acceso de fuera y salida nueva cerrada | OK |
| Un evento nuevo por SSH, Telnet, FTP, MySQL, Redis y HTTP (marca única por ejecución) | OK, 1 por servicio |
| Sesión SSH seguida: línea fuente → normalización → regla → panel → export | OK |
| Latido: los tres señuelos activos | OK |
| Cese del pipeline: silencio con los señuelos sanos (causa: pipeline) | OK |
| Cese de un señuelo: silencio (causa: señuelo), hueco y reanudación | OK |
| Cero eventos frente a silencio | OK |
| Parada y rearranque: los datos se conservan sin duplicar | OK |
| Versiones (Docker 28.0.4, Compose 2.38.2; imágenes por digest) | OK |
| Limpieza: down.sh full --purge y retirada de la contención | OK |

### Fallos encontrados y corregidos en el corte

- Las dos primeras ejecuciones dieron **FALLO** en SSH y Telnet: 0 eventos marcados. Cowrie leía
  `userdb.txt` como ASCII y la «ñ» de un comentario lanzaba `UnicodeDecodeError` en cada intento de
  login, así que no quedaba ningún `cowrie.login.*`. Se corrigió con un test de regresión
  (`tests/test_cowrie_userdb.py`). Ningún test anterior comprobaba logins reales de Cowrie.
- El healthcheck de Cowrie cerraba una sesión (`session.closed`) que contaba como evento; ahora es
  salud del sensor.

### Límites conocidos

- El latido sale del healthcheck de cada contenedor; el temporizador del colector y el monitor de red
  como fuentes distintas (diseño, «Salud y control») pertenecen al camino IT (H01).
- La regla de salud trata como latido cualquier conexión, cierre, comando o petición desde loopback
  dentro del contenedor; solo el healthcheck llega por ahí (el tráfico de fuera entra por 172.30.0.128).
- Las interacciones ficticias de la aceptación son `live` (entran por los sockets reales); se
  distinguen por la marca de la ejecución y no aparecen en las capturas, que usan `synthetic`.
- Retención: 30 días en el índice del TFM; el diseño separa este valor del de 7 días del fixture IT.
