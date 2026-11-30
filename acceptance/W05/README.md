# W05 · Contabilidad y reproducibilidad del pipeline

Registro de la unidad W05 ([design.md §4](../../docs/design.md)). La unidad se entrega en cortes; este
registro crece con cada uno.

| Corte | Alcance | Estado |
|---|---|---|
| 1 (W05a) | Generador reproducible con `--as-of`, manifiesto v2 por fuente, `ingest.run_id`, métricas de Vector, contabilidad exacta, ejecuciones sintéticas aisladas | PR #19, CI verde |
| 2 (W05b) | Identidad por ocurrencia (dos líneas iguales en otra posición no colapsan), hash de contenido aparte, `unknown` sin servicio o zona | En PR |
| 3 (W05c) | Módulo web: estado de cada subida, plazo absoluto de lectura, pérdida del registro asíncrono contada, lista de proxies | Pendiente |

## Corte 1

| Campo | Valor |
|---|---|
| Hito activo | W05 corte 1 |
| SHA | Base `7d11de5`; el commit de la PR se ve en su historial |
| Entregado | `tools/generate_sample_data.py --as-of`; `sample-logs/manifest.json` v2; `vector.yaml` con `keep_<fuente>`, `stamp_run`, `invalid_by_source` y el exportador `accounting` (9598, solo red interna); `tools/accounting.py`; `classify_samples.sh` y `e2e_check.sh` exactos por fuente; `up.sh synthetic` en `runs/synthetic/<run_id>/` con volúmenes `*-synthetic` |
| Pruebas y resultados | Ver abajo |
| Bloqueos | Sin daemon Docker en el puesto: el recuento contra OpenSearch real (`e2e_check.sh`) solo lo ejecuta CI, en el paso «Synthetic run end to end». En la PR #19 pasó: `CUADRA`, 6000 indexados de `synthetic-20261130T103926Z-b26ac5b8`, `RESULTADO: TODO OK` |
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

## Corte 2

| Campo | Valor |
|---|---|
| Hito activo | W05 corte 2 |
| SHA | Sobre el corte 1 (`feat/w05a-run-accounting`); el commit de la PR se ve en su historial |
| Entregado | `offset_key` en las tres fuentes; transformación `stamp_ingest` (sustituye a `stamp_run`) con `event_id` `occurrence/1` = sha256(productor \| `ingest.run_id` \| `ingest.offset` \| `ingest.raw_sha256`); hash del contenido aparte; UUID del productor web conservado (`ingest.identity = producer/1`); `ingest.adapter = winnie-legacy/2`, `ingest.provenance` (`synthetic`/`live`) e `ingest.received_at`; índices de escritura `honeypot-events-<perfil>-legacy2-*` bajo el alias de lectura; `GLOSSARY.md` con los términos de la unidad; Cowrie sin connect visto con `service = unknown` (antes `ssh`); OpenCanary sin `utc_time` con `observed.local_time` y zona `unknown`, `@timestamp` de recepción e índice por fecha local; mapeo de los campos nuevos; `tests/occurrence_identity.sh` en CI |
| Pruebas y resultados | Ver abajo |
| Bloqueos | Los mismos que el corte 1 (sin Docker local: el replay contra OpenSearch real lo cubre el `_id`, no se ejecuta aquí) |
| Siguiente acción verificable | Corte 3: una subida que supera la cuota queda como `rejected` con su motivo y la pérdida del registro asíncrono aparece en la contabilidad |

### Comprobaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Antes: la misma línea Cowrie dos veces en el fichero | Un solo `event_id` (hash de la línea): la segunda ocurrencia sobrescribía la primera |
| Después: `vector test`, tres casos con la misma línea en `offset` 0, 4096 y otra vez 0 | `event_id` esperados calculados fuera de Vector; 0 y 4096 distintos, el replay de 0 idéntico |
| `tests/occurrence_identity.sh` (configuración real, Vector 0.43.1) | 3 líneas (2 idénticas) → 3 `event_id`; rotación `cowrie.json` → `cowrie.json.1` + fichero nuevo → solo 1 fila nueva; reinicio con los checkpoints borrados → 8 filas emitidas y 4 `event_id`: el replay no crea eventos |
| `tests/classify_samples.sh` sobre `sample-logs/` | `CUADRA` y baseline `winnie-legacy-1.2.0` idéntico (6001 eventos): la identidad no cambia la clasificación |
| Rojo antes de implementar: los tests nuevos sobre el código base (W05a) | 7 fallan: el mismo `event_id` en offset 0 y 4096, `ssh` donde se espera `unknown`, sin `producer/1` ni `received`. `occurrence_identity.sh` sobre la base: 3 fallos (2 `event_id` para 3 líneas) |
| `vector test` (sin GeoIP) | 50 casos pasan (6 nuevos; `comando_cowrie_sigue_siendo_post_exploitation` ahora espera `service = unknown`) |
| `python -m unittest discover -s tests` | OK |
| `ruff check .` | Sin hallazgos |

### Escenarios de aceptación de W05 y dónde se cubren

| Escenario | Cobertura |
|---|---|
| Línea idéntica en otra posición | Corte 2: dos eventos |
| Reinicio, ACK perdido | Corte 2: replay con los checkpoints borrados, mismos `event_id` |
| Rotación | Corte 2: sin relectura ni eventos nuevos de lo ya leído |
| Rechazo del bulk | Corte 1: `accounting.py` lo cuenta y declara desconocida la pérdida por fuente |
| Colisión | Ver límites |
| Cuota de subida, error de disco | Corte 3 |
| Lector N−1 y reversión por alias | Corte 2: índices por perfil y adaptador; `e2e_check.sh` paso 9 saca los índices nuevos del alias (0 eventos visibles) y los restaura |

### Límites conocidos

- Colisión residual: dos líneas del mismo productor y ejecución, byte a byte idénticas (marca de tiempo en microsegundos incluida) y en el mismo offset de dos ficheros distintos, comparten `event_id`. Vector ya trata como el mismo fichero dos ficheros con la misma primera línea; la cola atómica de identidad y registro que pide el diseño para el streaming nuevo no existe en este adaptador legado.
- Un replay sobrescribe el documento con los mismos datos salvo `ingest.received_at`, que pasa a ser el del replay.
- Lector N−1: la migración es aditiva (solo campos nuevos). Los `event_id` del adaptador anterior (hash de la línea) no coinciden con los nuevos: reprocesar los mismos ficheros con ambas versiones da documentos distintos, cada uno en los índices de su versión. Revertir saca del alias los de la versión nueva, así que no se mezclan en la lectura.
- La clase de procedencia «importado histórico» no existe aún en este adaptador: solo `synthetic` y `live`.
