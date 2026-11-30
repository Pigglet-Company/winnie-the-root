# W05 · Contabilidad y reproducibilidad del pipeline

Registro de la unidad W05 ([design.md §4](../../docs/design.md)). La unidad se entrega en cortes; este
registro crece con cada uno.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (W05a) | Generador reproducible con `--as-of`, manifiesto v2 por fuente, `ingest.run_id`, métricas de Vector, contabilidad exacta, ejecuciones sintéticas aisladas | En PR |
| 2 (W05b) | Identidad por ocurrencia (dos líneas iguales en otra posición no colapsan) | Pendiente |
| 3 (W05c) | Módulo web: estado de cada subida, plazo absoluto de lectura, pérdida del registro asíncrono contada, lista de proxies | Pendiente |

## Corte 1

| Campo | Valor |
|---|---|
| Hito activo | W05 corte 1 |
| SHA | Base `7d11de5`; el commit de la PR se ve en su historial |
| Entregado | `tools/generate_sample_data.py --as-of`; `sample-logs/manifest.json` v2; `vector.yaml` con `keep_<fuente>`, `stamp_run`, `invalid_by_source` y el exportador `accounting` (9598, solo red interna); `tools/accounting.py`; `classify_samples.sh` y `e2e_check.sh` exactos por fuente; `up.sh synthetic` en `runs/synthetic/<run_id>/` con volúmenes `*-synthetic` |
| Pruebas y resultados | Ver abajo |
| Bloqueos | Sin daemon Docker en el puesto: el recuento contra OpenSearch real (`e2e_check.sh`) solo lo ejecuta CI, en el paso nuevo «Synthetic run end to end» |
| Siguiente acción verificable | W05 corte 2: dos líneas Cowrie idénticas en posiciones distintas producen dos `event_id` distintos y una reinyección de la misma posición no duplica |

### Comprobaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Antes: dos ejecuciones del generador con la misma semilla | Bytes distintos (`datetime.now()`) |
| Después: `generate_sample_data.py --as-of 2026-11-24T14:09:49Z` | Reproduce `sample-logs/` byte a byte y el mismo manifiesto (`tests/test_pipeline_accounting.py`) |
| `tests/classify_samples.sh` con Vector 0.43.1 sobre `sample-logs/` | `CUADRA`: cowrie 4947 leídas / 3 inválidas / 806 ignoradas / 4138 indexadas; opencanary 695/2/1/692; web 1173/2/0/1171. Baseline de clasificación idéntico salvo el sha256 de `manifest.json` |
| Igual sobre un lote nuevo `--as-of now` | `CUADRA` (cowrie 4850/3/778/4069, opencanary 674/2/1/671, web 1264/2/0/1262) |
| Configuración real con `prometheus_exporter` y `accounting.py check` contra `/metrics` | `CUADRA`; cada evento lleva `ingest.run_id` e `ingest.profile` |
| `accounting.py` ante una línea de menos, un indexado de menos o rechazos del sink | Diferencia exacta por fuente; con rechazos y sin recuento por fuente, pérdida «DESCONOCIDA» |
| `vector test` (sin GeoIP) | 44 casos pasan |
| `python -m unittest discover -s tests` | 45 OK |
| `ruff check modules tests scripts` | Sin hallazgos |

### Límites conocidos

- Vector cuenta los rechazos del sink de OpenSearch solo en global. Por eso la herramienta no reparte la pérdida entre fuentes; la comprobación por fuente usa la agregación de OpenSearch por `honeypot` filtrada por `ingest.run_id`.
- La cola de errores es acumulativa en su volumen. `e2e_check.sh` exige que tenga al menos las inválidas de la ejecución; el recuento exacto por fuente sale de las métricas.
- `ingest.run_id` vale `live` en el perfil `full`: el flujo en vivo no tiene manifiesto contra el que cuadrar.
