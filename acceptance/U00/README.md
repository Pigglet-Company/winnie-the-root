# U00 · Reconciliación del diseño con el checkout

Registro de la unidad U00 ([design.md §4](../../docs/design.md)). Solo diagnóstico: esta unidad no cambia el producto.

| Campo | Valor |
|---|---|
| Hito activo | U00 |
| SHA | `7d11de59dd6f116de490a0c8de8adcbab51b72d7` (`main`, árbol limpio) |
| Entregado | Matriz por módulo (abajo), matriz de los 22 requisitos en la issue [#18](https://github.com/Pigglet-Company/winnie-the-root/issues/18) y selección de la siguiente PR |
| Pruebas y resultados | Ver «Comprobaciones ejecutadas» |
| Bloqueos | Sin acceso al daemon Docker en el puesto de diagnóstico; lo que exige contenedores se toma de CI en `main` |
| Siguiente acción verificable | W05, corte 1: el generador de muestras con `--as-of` produce bytes idénticos en dos ejecuciones (hoy falla porque usa `now()`) |

## Comprobaciones ejecutadas sobre `7d11de5`

| Comprobación | Versión | Resultado |
|---|---|---|
| `python -m unittest discover -s tests -v` | Python 3.14.8 (stdlib) | 36 OK |
| `ruff check modules tests scripts` | ruff 0.11.13 | Sin hallazgos |
| `pytest -q` en `modules/web-honeypot` | FastAPI/pydantic más recientes con wheel para 3.14 (las fijadas, `pydantic-core` 2.27, no compilan en 3.14 sin Rust) | 69 passed, 1 xfailed (lista de proxies) |
| `vector test` de `vector.yaml`, `final_nogeo.yaml` y `tests.yaml` | Binario Vector 0.43.1 oficial, sin Docker, con las rutas `/etc/vector` reescritas a una copia | Todos los casos pasan |
| Regeneración de dashboards y `git diff --exit-code` | `tools/build_dashboards.py` | Idéntico |
| `./scripts/preflight.sh synthetic` | — | Detecta un único problema: falta `docker compose`. Correcto: es un límite del puesto, no un fallo |
| CI `quality` en `main` | GitHub Actions (Python 3.12, versiones fijadas, Docker) | `success` en `7d11de5` |

Lo que solo prueba CI con Docker: entrada pública `up.sh`/`down.sh`, aislamiento de volúmenes, salida denegada, capturas como evidencia, clasificación de las 6001 muestras y rama GeoIP.

## Matriz por módulo

Estado: **V** verificado por prueba ejecutada; **E** solo lectura estática en HEAD; **P** pendiente.

| Módulo | Promesa documentada | Código | Prueba | Estado | Brecha y unidad |
|---|---|---|---|---|---|
| Integración | Arranque público y preflight | `scripts/up.sh`, `preflight.sh`, `down.sh` | `tests/test_public_entry.py`, CI `containers` | V (W01) | — |
| Integración | Productores aislados y salida denegada | `scripts/init.sh`, `check_egress.sh`, `evidence.py` | CI isolation | V (W04) | Prueba de laboratorio; la del sensor real es H02 |
| A | SSH/FTP responden | `modules/ssh-honeypot/compose.yml` | CI isolation | V | Telnet, MySQL y Redis sin prueba propia (W06) |
| A | Instalador VPS | `deploy/setup.sh` | Ninguna | P | Ensayo en máquina desechable, P0 VPS |
| B | 18 rutas, peer ASGI, `/comment` escapado | `app/routes.py`, `tests/conftest.py` | pytest | V (W02) | — |
| B | Lista de proxies autorizados | `app/middleware.py` 39–55 | xfail | P | W05 corte 4 / decisión V2 |
| B | Plazo absoluto de lectura | `app/middleware.py` 152 | — | E | El tiempo se aplica por fragmento: W05 corte 4 |
| B | Subidas: observada/preservada/rechazada/expirada | `app/routes.py` 260, 306 | — | E | `_store` descarta su resultado: W05 corte 4 |
| B | Registro asíncrono sin pérdida oculta | `app/event_logger.py` 28–45 | — | E | Solo `dropped` en memoria y aviso; sin contador exportado: W05 corte 4 |
| C | Reglas compilan y clasifican | `vector/rules/classify.vrl` | `vector test` | V (W03) | Login exitoso aún `brute_force` (línea 83): semántica pendiente |
| C | Identidad por ocurrencia | `normalize_cowrie.vrl` 44–46, `normalize_opencanary.vrl` 84, `normalize_web.vrl` 23 | — | E | ID = hash de la línea: dos ocurrencias iguales colapsan. W05 corte 2 |
| C | Recuentos exactos por fuente | `tests/e2e_check.sh` 31 | — | E | Acepta ≥99 % global. W05 corte 3 |
| C | Muestras reproducibles | `tools/generate_sample_data.py` 94, 407 | — | E | `datetime.now()`: misma semilla, bytes distintos. W05 corte 1 |
| C | Export sin datos sensibles | `tools/export_events.py` 22 | — | E | Exporta `auth.password`. W06 |
| C | Credenciales y TLS del pipeline | `compose.yml`, `vector.yaml` | — | E | Admin y TLS sin verificar: P0 piloto, H02 |

## Selección

W01–W04 están integradas. La primera PR elegible es **W05**, con W02 y W03 aceptadas. Su primera prueba fallida es la reproducibilidad del generador, que cambia de bytes entre dos ejecuciones con la misma semilla.

Las unidades H01–H07 dependen de infraestructura, de un segundo operador o de decisiones del responsable. Cada una registrará aquí, en `acceptance/<id>/`, qué se demostró en el repositorio y qué queda pendiente fuera de él.
