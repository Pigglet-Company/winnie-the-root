# Módulo C — Pipeline (Vector + OpenSearch + Dashboards)

Los comandos que usan rutas relativas a este módulo se ejecutan desde `modules/pipeline/`, salvo donde se indique que el punto de partida es la raíz del repositorio. Consulta los [recursos compartidos](../../architecture.md#first-run).

Lee los logs de los honeypots (volúmenes `honeylogs-cowrie`, `honeylogs-opencanary` y `honeylogs-web`, solo lectura), los **normaliza** al esquema común,
los **enriquece** (GeoIP opcional), los **clasifica** (`attack_type` + MITRE ATT&CK) y los indexa en
OpenSearch (`honeypot-events-YYYY.MM.DD`, alias `honeypot-events`, retención 30 días). Incluye dashboards.

```
Cowrie / OpenCanary / Web  ->  Vector (tail -> VRL -> clasificar -> geo) -> OpenSearch -> Dashboards :5601
                                   └─ errores -> /var/lib/vector/dead_letter/*.jsonl
```

## Requisitos
Docker + Compose v2, `python3` y `curl` en el host. Linux: `sudo sysctl -w vm.max_map_count=262144`.
Los valores por defecto se declaran en Compose. Crea un `.env` local únicamente para sobrescribirlos.

## 1. Modo dev con datos sintéticos (sin módulos A y B)
```bash
cd modules/pipeline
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
# Prepara los recursos compartidos según la guía de arquitectura.
cd modules/pipeline && docker compose up -d
./scripts/import_dashboards.sh
```
Si Compose se queja de que falta un volumen `honeylogs-*`, ejecuta `./scripts/init.sh`.

## 3. Seguridad: dev / prod

El perfil `prod` conserva credenciales de administración y TLS de demostración. Consulta el [análisis](../../architecture-review.md) para evaluar su uso con datos reales.
`SECURITY_MODE` en `.env`: `dev` (sin autenticación) o `prod` (autenticación + TLS interno). En prod,
define `OPENSEARCH_ADMIN_PASSWORD` y entra a Dashboards con `admin` (tenant **Global**). Usa instalaciones desechables distintas para validar cada modo, pues el volumen de datos cambia de esquema de seguridad. Detalles y límites en
[notas de integración](integration-notes.md). Dashboards solo escucha en `127.0.0.1:5601`; en un VPS accede con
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
`dashboards/honeypot.ndjson` se genera con `python3 tools/build_dashboards.py`. Contiene: eventos totales,
serie por hora y por día, top `attack_type`, técnicas y tácticas MITRE, top IPs, mapa, países, usuarios,
contraseñas, comandos, paths y payloads web (los de contraseñas, comandos y payloads separan cada
valor por clase de procedencia, `synthetic` o `live`), tabla de sesiones y búsqueda guardada de detalle (drill-down:
clic en un valor → filtro). Filtros: selector de fechas, y controles de servicio, honeypot, tipo de ataque e IP.
Si algún panel pide campos, refresca el index pattern (Dashboards Management → Index patterns).

## 6. Ampliar las reglas de clasificación
Todo está en **`vector/rules/classify.vrl`** (comentado): añade una alternativa a la regex de la regla, o un
nuevo `else if match(...)` con su `attack_type`, y su par técnica/táctica en la tabla MITRE. Añade un caso en
`vector/tests.yaml` y ejecuta:
```bash
./tests/run_vector_tests.sh        # vector test (casos positivos y negativos)
docker compose restart pl-vector
```
Los eventos ya indexados no se reclasifican (borra el índice y reinicia con `docker compose down -v` si necesitas
reprocesar; el `_id` por ocurrencia evita duplicados al releer).

## 7. Exportar datos para el informe
```bash
python3 tools/export_events.py --format csv --since 7d --out export-7d.csv
python3 tools/export_events.py --format ndjson --query 'attack_type:sqli' --out export-sqli.ndjson
```
Solo salen los campos autorizados, también en NDJSON: nunca las contraseñas probadas; cada fila dice
su clase de procedencia (`ingest.provenance`) y, en CSV, comandos y payloads salen como texto inerte
([runbook](../../RUN.md#export-para-el-informe)). *Inspect → Download CSV* en Dashboards no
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
