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
| Después: `vector test`, la misma línea en `offset` 0 y 4096 | `event_id` esperados fijos, calculados fuera de Vector: distintos entre sí y estables entre ejecuciones |
| `tests/occurrence_identity.sh` (configuración real, Vector 0.43.1) | 3 líneas (2 idénticas) → 3 `event_id`; rotación `cowrie.json` → `cowrie.json.1` + fichero nuevo → solo 1 fila nueva; reinicio con los checkpoints borrados → 8 filas emitidas y 4 `event_id`: el replay no crea eventos; fichero reutilizado (truncado y reescrito) con otro contenido en el offset 0 → 5 `event_id`, sin colisión |
| `tests/classify_samples.sh` sobre `sample-logs/` | `CUADRA` y baseline `winnie-legacy-1.2.0` idéntico (6001 eventos): la identidad no cambia la clasificación |
| Rojo antes de implementar: los tests nuevos sobre el código base (W05a) | 7 fallan: el mismo `event_id` en offset 0 y 4096, `ssh` donde se espera `unknown`, sin `producer/1` ni `received`. `occurrence_identity.sh` sobre la base: 3 fallos (2 `event_id` para 3 líneas) |
| `vector test` (sin GeoIP) | 51 casos pasan (7 nuevos; `comando_cowrie_sigue_siendo_post_exploitation` ahora espera `service = unknown`) |
| `python -m unittest discover -s tests` | OK |
| `ruff check .` | Sin hallazgos |

### Escenarios de aceptación de W05 y dónde se cubren

| Escenario | Cobertura |
|---|---|
| Línea idéntica en otra posición | Corte 2: dos eventos |
| Reinicio, ACK perdido | Corte 2: reinicio con los checkpoints borrados, que es lo que deja un ACK que no llega (lo no confirmado se relee): mismos `event_id`. Contra un sink de fichero; en OpenSearch la deduplicación es el `_id` |
| Rotación | Corte 2: sin relectura ni eventos nuevos de lo ya leído |
| Rechazo del bulk | Corte 1: `accounting.py` lo cuenta y declara desconocida la pérdida por fuente |
| Colisión | Corte 2: un fichero reutilizado con otro contenido en el mismo offset no colisiona; el caso residual, en límites |
| Cuota de subida, error de disco | Corte 3 |
| Lector N−1 y reversión por alias | Corte 2: índices por perfil y adaptador; `e2e_check.sh` paso 9 saca los índices nuevos del alias (0 eventos visibles) y los restaura |

### Límites conocidos

- Revisión del corte con `code-review` (estándares y spec). Corregido: `lt` reutilizado en `normalize_opencanary.vrl` (un POST HTTP sin `utc_time` salía como GET), Cowrie sin sesión ni protocolo iba a la cola de errores en vez de `service = unknown`, UUID del productor en mayúsculas descartado, perfil sin sanear en el nombre de índice, limpieza del harness bajo `set -e`, alias no restaurado si `e2e_check.sh` se interrumpe en el paso 9. Cada corrección con su caso, rojo antes y verde después.
- Colisión residual: dos líneas del mismo productor y ejecución, byte a byte idénticas (marca de tiempo en microsegundos incluida) y en el mismo offset de dos ficheros distintos, comparten `event_id`. Vector ya trata como el mismo fichero dos ficheros con la misma primera línea; la cola atómica de identidad y registro que pide el diseño para el streaming nuevo no existe en este adaptador legado.
- Un replay sobrescribe el documento con los mismos datos salvo `ingest.received_at`, que pasa a ser el del replay.
- Lector N−1: la migración es aditiva (solo campos nuevos). Los `event_id` del adaptador anterior (hash de la línea) no coinciden con los nuevos: reprocesar los mismos ficheros con ambas versiones da documentos distintos, cada uno en los índices de su versión. Revertir saca del alias los de la versión nueva, así que no se mezclan en la lectura.
- La clase de procedencia «importado histórico» no existe aún en este adaptador: solo `synthetic` y `live`.
- «Conflicto nunca sobrescribe» (requisites P1): el sink sigue con `action: index`. Un replay sobrescribe la misma ocurrencia con los mismos datos; un UUID del productor web reutilizado con otro contenido sobrescribiría el documento anterior sin incidencia. La prueba de conflicto pertenece a H01 («Camino mínimo IT … duplicado, conflicto», design.md §4), con el colector y la autoridad PostgreSQL; aquí no se cambia a `create` porque Vector 0.43 contaría cada replay como rechazo y la contabilidad declararía desconocida la pérdida.
- La identidad incluye `ingest.run_id` y no un digest del fichero: el mismo lote importado en dos ejecuciones da dos conjuntos de eventos, cada uno contado contra su manifiesto (las ejecuciones no se mezclan por diseño). Vector no expone un digest del fichero; el hash de contenido en la clave es lo que separa contenidos distintos en un offset reutilizado.
- No se guarda versión de contrato: estos eventos son del adaptador legado (`ingest.adapter`), no del envelope `schema_version` 1.0 del diseño, que llega con H01.
