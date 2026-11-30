# W06 · TFM reproducible

Registro de la unidad W06 ([design.md §4](../../docs/design.md); trazabilidad UI-SESSION-001 y
GRAPH-GAP-001). La unidad se entrega en cortes; este registro crece con cada uno.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (W06a) | Release por digest, export con campos autorizados, paneles sensibles marcados por clase de procedencia, permisos efectivos y retención local en el runbook | En PR |
| 2 (W06b) | Aceptación en ejecución: sockets reales, salida denegada, un evento nuevo por servicio, sesión de extremo a extremo, cese/hueco/reanudación, parada/reinicio/limpieza; guion del segundo operador | Pendiente |
| Cierre | Acta firmada por un operador distinto, con versiones y recuentos | Pendiente: requiere a una persona |

## Corte 1

| Campo | Valor |
|---|---|
| Hito activo | W06 corte 1 |
| SHA | Base `c4f9188` (W05c); el commit de la PR se ve en su historial |
| Entregado | Digests en `modules/*/compose*.yml`, Dockerfiles y scripts de operación; `tools/export_events.py` proyecta `COLUMNS` (sin `auth.password`, con `ingest.provenance`, `ingest.run_id`, `rule.id`, `ingest.raw_sha256`) y neutraliza fórmulas en CSV; `build_dashboards.py` separa contraseñas, comandos y payloads por clase de procedencia; `docs/RUN.md`: release, permisos, retención y export |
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
