# Módulo C — Pipeline (Vector + OpenSearch + Dashboards)

Lee los logs de los honeypots (volúmenes `honeylogs-cowrie`, `honeylogs-opencanary` y `honeylogs-web`, solo lectura), los **normaliza** al esquema común,
los **enriquece** (GeoIP opcional), los **clasifica** (`attack_type` + MITRE ATT&CK) y los indexa en
OpenSearch (`honeypot-events-YYYY.MM.DD`, alias `honeypot-events`, retención 30 días). Incluye dashboards.

```
Cowrie / OpenCanary / Web  ->  Vector (tail -> VRL -> clasificar -> geo) -> OpenSearch -> Dashboards :5601
                                   └─ errores -> /var/lib/vector/dead_letter/*.jsonl
```

## Requisitos
Docker + Compose v2, `python3` y `curl` en el host. Linux: `sudo sysctl -w vm.max_map_count=262144`.
Preparación: `cp .env.example .env` (ajusta si quieres).

## 1. Modo dev con datos sintéticos (sin módulos A y B)
```bash
cd modules/pipeline
cp .env.example .env
../../scripts/up.sh synthetic                  # lote nuevo en runs/synthetic/<run_id>/ y arranque
./tests/e2e_check.sh                           # contabilidad exacta por fuente de esa ejecución
```
A mano, con el lote congelado del repositorio (`sample-logs/`, 6815 líneas, mismo resultado siempre):
```bash
../../scripts/init.sh                          # volúmenes externos honeylogs-*
SAMPLE_LOGS_DIR=./sample-logs WINNIE_RUN_ID=synthetic-20261124T140949Z-01d0f3eb WINNIE_PROFILE=synthetic \
  docker compose -f compose.yml -f compose.dev.yml up -d
./scripts/import_dashboards.sh
SAMPLES=sample-logs ./tests/e2e_check.sh
```
El perfil sintético usa volúmenes propios (`*-synthetic`): nunca mezcla datos con el perfil `full`.

### Contabilidad por fuente
`tools/generate_sample_data.py --as-of <instante>` produce los mismos bytes para la misma semilla e
instante, y su `manifest.json` (versión 2) dice, por fuente, cuántas líneas hay y cuántas deben
acabar indexadas, ignoradas o inválidas. Cada evento indexado lleva `ingest.run_id` e
`ingest.profile`. Vector publica sus contadores dentro de la red del pipeline
(`http://pl-vector:9598/metrics`, sin puerto en el host) y `tools/accounting.py` los convierte en
una tabla por fuente o los compara con un manifiesto (`check`): cualquier diferencia, aunque sea de
una línea, es un fallo. Si OpenSearch rechaza eventos, Vector solo los cuenta en global y la
herramienta declara desconocida la pérdida de cada fuente. Lo que el productor no llegó a escribir
(señuelo web: cola llena, error de disco) no pasa por Vector: el señuelo lo declara en
`web.loss.jsonl` y `check --producer-losses <ruta>/web.loss.jsonl` lo cuenta como diferencia de esa
fuente; tras una parada no limpia del productor, o si el registro no está en esa ruta, la pérdida es
de magnitud desconocida.

### Identidad de cada ocurrencia
`event_id` (y el `_id` en OpenSearch) identifica la ocurrencia, no el texto: se deriva del productor,
la ejecución, la posición de la línea en su fichero y el hash del contenido, que se guarda aparte en
`ingest.raw_sha256`. Releer la misma posición (reinicio, checkpoints perdidos, rotación) sobrescribe
el mismo documento; dos líneas idénticas en posiciones distintas son dos eventos. Lo comprueba
`tests/occurrence_identity.sh`. `ingest.adapter` dice qué versión del adaptador escribió cada documento
e `ingest.provenance` su clase de procedencia (`synthetic` o `live`).

Cada perfil y versión del adaptador escribe en sus propios índices
(`honeypot-events-<perfil>-legacy2-AAAA.MM.DD`); los paneles leen el alias `honeypot-events`, que
también incluye los índices anteriores (`honeypot-events-AAAA.MM.DD`, lector N−1). Para volver a la
versión anterior se sacan del alias los índices de la nueva, sin borrar nada:
```bash
POST /_aliases {"actions":[{"remove":{"index":"honeypot-events-*-legacy2-*","alias":"honeypot-events"}}]}
```
y se despliega la configuración de Vector anterior. `add` con el mismo patrón la restaura. Los
índices que se creen después vuelven a entrar en el alias por la plantilla. `e2e_check.sh` (paso 9)
ensaya la reversión y la restauración.
Abre <http://localhost:5601/app/dashboards#/view/hp-dashboard> (rango de tiempo: últimos 30 días).

## 2. Modo con logs reales (A y B escribiendo en sus volúmenes)
```bash
./scripts/init.sh            # en la raíz del repo (crea honeynet y los volúmenes honeylogs-*)
cd modules/pipeline && docker compose up -d
./scripts/import_dashboards.sh
```
Si Compose se queja de que falta un volumen `honeylogs-*`, ejecuta `./scripts/init.sh`.

## 3. Seguridad: dev / prod
`SECURITY_MODE` en `.env`: `dev` (sin autenticación) o `prod` (autenticación + TLS interno). En prod,
define `OPENSEARCH_ADMIN_PASSWORD` y entra a Dashboards con `admin` (tenant **Global**). Tras cambiar de
modo: `docker compose down -v` (el volumen de datos cambia de esquema de seguridad). Detalles y límites en
`NOTAS_CONTRATO.md`. Dashboards solo escucha en `127.0.0.1:5601`; en un VPS accede con
`ssh -L 5601:127.0.0.1:5601 usuario@vps`. El heap se ajusta con `OPENSEARCH_HEAP` (por defecto `1g`).

## 4. GeoIP (opcional)
`./scripts/download_geoip.sh` descarga **DB-IP IP to City Lite** (CC BY 4.0, sin cuenta) a `geoip/city.mmdb`;
después, `docker compose restart pl-vector`. Si `.env` tiene `MAXMIND_LICENSE_KEY`, descarga en su lugar
MaxMind GeoLite2-City (EULA de MaxMind: borrar versiones antiguas a los 30 días). Sin base todo funciona salvo
mapa y países (paneles vacíos). GeoIP es un enriquecimiento opcional y no cambia la clasificación.

**Atribución obligatoria (CC BY 4.0):** quien muestre o publique datos con GeoIP de DB-IP debe citar
«IP Geolocation by [DB-IP](https://db-ip.com)». La base no se sube al repositorio (`geoip/*.mmdb` está ignorado).
DB-IP publica una edición al mes: vuelve a ejecutar el script para actualizarla.

## 5. Dashboards

![Dashboard con datos sintéticos](../../docs/img/dashboard.png)

_Dashboard con el perfil `synthetic` (datos inventados; las vistas sensibles los marcan como `synthetic`). Captura de la aceptación W06 en CI._

`dashboards/honeypot.ndjson` se genera con `python3 tools/build_dashboards.py`. Contiene: eventos totales,
serie por hora y por día, top `attack_type`, técnicas y tácticas MITRE, top IPs, mapa, países, usuarios,
contraseñas, comandos, paths y payloads web (los de contraseñas, comandos y payloads separan cada
valor por clase de procedencia, `synthetic` o `live`), tabla de sesiones y búsqueda guardada de detalle (drill-down:
clic en un valor → filtro). Filtros: selector de fechas, y controles de servicio, honeypot, tipo de ataque e IP.
Si algún panel pide campos, refresca el index pattern (Dashboards Management → Index patterns).

## 6. Ampliar las reglas de clasificación
Todo está en **`vector/rules/classify.vrl`** (comentado). Cada evento conserva el **hecho** observado
(`event_type`, `service`, `command`, `file.*`) y recibe aparte la **interpretación** ATT&CK (`attack_type`,
`mitre_*`) junto a la regla que la produjo:

| Campo | Significado |
|---|---|
| `rule.ruleset` / `rule.version` | Conjunto y versión de reglas (`winnie-legacy` / `RULES_VERSION`) |
| `rule.id` | Regla que decide `attack_type` (p. ej. `web.sqli`, `auth.login_attempt`); ausente si es `other` |
| `rule.matches` | Todas las reglas web que coinciden, en orden de precedencia (solapamientos) |

Precedencia web: `command_injection > lfi_rfi > sqli > xss > recon_scan`. Así `?host=1;cat /etc/passwd`
es `command_injection` y `rule.matches` conserva también `web.lfi_rfi`. Las conexiones (y su cierre), comandos y peticiones
desde loopback son el latido de los healthchecks (cada 10 s): `<event_type>.sensor_health` con `attack_type=other`.
Un login desde loopback sigue siendo un intento. `tools/visibility.py` usa el latido para separar silencio de cero eventos.

Los comandos Redis conservan la semántica de su servicio: `attack_type=redis_command`, `rule.id=redis.command`
y **sin técnica MITRE**. Es un comando del protocolo Redis, enviado sin login ni shell, y el señuelo solo lo
emula. No prueba ejecución en el host, así que T1059.004 (shell Unix) no se sostiene (diseño V2, «Adaptación de
eventos»). Los comandos de la shell emulada de Cowrie siguen siendo `post_exploitation_command`.

Para cambiar una regla: edítala, sube `RULES_VERSION`, añade casos positivos, negativos y de solape en
`vector/tests.yaml` y regenera el baseline:
```bash
./tests/run_vector_tests.sh             # vector test (positivos, negativos, solape, inocuos; Geo si hay base)
./tests/classify_samples.sh --write     # nuevo vector/baseline/winnie-legacy-<versión>.json; revisa el diff
./tests/classify_samples.sh             # compara las muestras de los paneles con el baseline (lo hace CI)
docker compose restart pl-vector
```
`classify_samples.sh` usa la imagen fijada de Vector con Docker, o `VECTOR_BIN=<binario>` sin Docker.

### Reglas: versiones y vuelta atrás

| Versión | Revisión | Notas |
|---|---|---|
| 1.3.0 | esta rama (W06) | Latido: conexión, cierre, comando o petición desde loopback es `<event_type>.sensor_health`, no `recon_scan`; las muestras no cambian |
| 1.2.0 | W03 | Redis: `redis_command` sin MITRE (177 eventos de muestra dejan de ser `post_exploitation_command`) |
| 1.1.0 | `e6e5f8c` | Compila con Vector 0.43.1; añade `rule.*`, precedencia contextual y salud por loopback |
| 1.0.0 | `c81fdf0` | Última revisión validada antes de W03; mismos `attack_type` que 1.1.0 sobre las muestras, sin `rule.*` |

Volver a una versión conocida (los datos ya indexados se conservan; sustituye la revisión de la tabla):
```bash
git checkout e6e5f8c -- modules/pipeline/vector/rules/classify.vrl
docker compose restart pl-vector
```
Cada versión tiene su baseline en `vector/baseline/winnie-legacy-<versión>.json`. Compararlos muestra qué
cambia al volver atrás. 1.1.0 → 1.0.0 no cambia ningún recuento por `attack_type`, 1.2.0 → 1.1.0 solo mueve
los 177 comandos Redis y 1.3.0 → 1.2.0 no cambia ningún recuento (las muestras no traen tráfico de loopback). Los tests de `vector/tests.yaml` escritos para la versión nueva fallarán con la antigua:
es lo esperado.
Los eventos ya indexados no se reclasifican (borra el índice y reinicia con `docker compose down -v` si necesitas
reprocesar; el `_id` por ocurrencia evita duplicados al releer).

## 7. Exportar datos para el informe
```bash
python3 tools/export_events.py --format csv --since 7d --out export-7d.csv
python3 tools/export_events.py --format ndjson --query 'attack_type:sqli' --out export-sqli.ndjson
```
Solo salen los campos autorizados, también en NDJSON: nunca el usuario ni la contraseña probados; cada fila dice
su clase de procedencia (`ingest.provenance`) y, en CSV, comandos y payloads salen como texto inerte
([runbook](../../docs/RUN.md#export-para-el-informe)). *Inspect → Download CSV* en Dashboards no
aplica ese filtro: no lo uses para el informe.

## Verificación rápida
```bash
docker compose ps                                   # pl-opensearch healthy; pl-setup/pl-perms exited 0
docker logs pl-vector | head                        # "GeoIP ACTIVADO/Sin ... " y sin errores
docker exec pl-opensearch curl -s localhost:9200/_cat/indices/honeypot-events-*?v   # (modo dev)
docker exec pl-vector sh -c 'wc -l /var/lib/vector/dead_letter/*.jsonl'   # líneas corruptas
```

## Estructura
`compose.yml`/`compose.dev.yml` · `env/` (variables por modo) · `opensearch/` (template, ISM, setup) ·
`vector/` (`vector.yaml`, `rules/*.vrl`, `tests.yaml`) · `dashboards/` · `scripts/` · `tools/` · `tests/` · `samples/`.
