# Cómo ejecutar Winnie (runbook)

Runbook canónico: los demás documentos remiten aquí para arrancar, comprobar y parar.
Visión general, estado actual y problemas conocidos: [overview.md](overview.md).

Winnie = señuelos (A: SSH/Telnet/FTP/MySQL/Redis con Cowrie + OpenCanary; B: intranet web FastAPI)
+ pipeline (C: Vector → OpenSearch → Dashboards). Todo corre en Docker.

## Requisitos

Los comprueba `./scripts/preflight.sh <perfil>` sin cambiar nada. `up.sh` lo ejecuta antes de
tocar el host. El contrato (perfiles, puertos, requisitos) vive en `scripts/lib/contract.sh`.

- Docker + Docker Compose v2 (`docker compose version`), `python3` y `curl`.
- **Linux**: `sudo sysctl -w vm.max_map_count=262144` (OpenSearch lo exige). Mac/Windows: Docker Desktop (WSL2 en Windows).
- Unos 4 GB de RAM libres para Docker.

## Perfiles

| Perfil | Qué arranca | Puertos en el host |
|---|---|---|
| `synthetic` | Solo el pipeline, con datos inventados. Nada expuesto | 5601 |
| `full` | Señuelos A y B + pipeline | 2222, 2223, 2121, 3307, 6380, 8080, 5601 |

Todos los puertos escuchan en **127.0.0.1** por defecto, tanto desde `scripts/up.sh` como al lanzar
un módulo a mano (`docker compose up` dentro de `modules/<módulo>`). Para abrir los señuelos a
otras interfaces, pon `HP_BIND_ADDR=0.0.0.0` en el `.env` del módulo. Dashboards queda siempre en
127.0.0.1:5601 y OpenSearch (9200) solo en la red interna de Docker.

## Configuración

Cada módulo lee un `.env` opcional. Las plantillas, sin secretos, son
`modules/ssh-honeypot/.env.example`, `modules/web-honeypot/.env.example` y
`modules/pipeline/.env.example`. Precedencia: variable del shell > `.env` del módulo > valor por
defecto. El preflight imprime la configuración efectiva.

## Primera ejecución: datos sintéticos

```bash
./scripts/preflight.sh synthetic       # opcional: up.sh también lo ejecuta
./scripts/up.sh synthetic
./modules/pipeline/tests/e2e_check.sh  # verificación extremo a extremo
```
Abre http://localhost:5601/app/dashboards#/view/hp-dashboard (rango: últimos 30 días).
Si el checkout perdió los permisos de ejecución (p. ej. descargado como ZIP), usa `bash scripts/up.sh …`.

## Sistema completo

```bash
./scripts/down.sh synthetic   # los dos perfiles comparten los contenedores pl-*
./scripts/up.sh full
```

| Qué | Dónde |
|---|---|
| SSH señuelo (Cowrie) | `ssh -p 2222 root@127.0.0.1` (contraseña `root`) |
| Telnet señuelo | `telnet 127.0.0.1 2223` (admin / admin) |
| FTP / MySQL / Redis (OpenCanary) | 2121 / 3307 / 6380 |
| Web señuelo | http://localhost:8080 |
| Dashboards | http://localhost:5601 |

Pruebas de humo: `modules/ssh-honeypot/tests/smoke_ssh.sh` (necesita `sshpass` y `jq`) y
`modules/web-honeypot/tests/smoke_web.sh`.

## Parar y limpiar

```bash
./scripts/down.sh                     # para el perfil full (todo); conserva datos
./scripts/down.sh synthetic           # para solo el pipeline
./scripts/down.sh synthetic --purge   # borra además los volúmenes del pipeline
./scripts/down.sh full --purge        # borra volúmenes de los tres módulos, red y logs compartidos
```
`down.sh` sale con error y muestra la causa si algo no se pudo parar. `--purge` solo borra la red
`honeynet` y los volúmenes `honeylogs-<fuente>` si llevan la etiqueta `io.winnie.project=winnie-the-root` (los
crea así `init.sh`); si se crearon con una versión anterior, te dice cómo borrarlos a mano. Nunca borra el volumen
anterior `honeylogs`: si vienes de esa versión, migra con `./scripts/migrate_honeylogs.sh`
([contención del laboratorio](lab-containment.md#migración-desde-honeylogs)).

## Release académica

La release del TFM es una revisión de git (`git rev-parse HEAD`) más las imágenes que arranca. Toda
imagen de terceros (Compose y scripts de operación) y toda imagen base de los Dockerfiles va fijada
por digest (`imagen:versión@sha256:…`): la misma revisión arranca los mismos bytes en otra máquina.
`hp-web` y `ssh-honeypot/opencanary` se construyen aquí desde esas bases fijadas.
`tests/test_release.py` falla si alguna referencia pierde su digest. Para actualizar una imagen,
cambia versión y digest juntos y anota el motivo en el commit.

## Aceptación por un segundo operador

Para que otra persona reproduzca el TFM en su máquina, sin ayuda del autor:

1. Usa una máquina o VM **desechable**: el guion cambia iptables con `sudo` y al final borra los datos
   de Winnie (`down.sh full --purge`). Necesita Docker con Compose, `ssh`, `curl`, `python3`, `ss`
   y `sudo`.
2. Clona la revisión de la release y apunta su SHA: `git rev-parse HEAD`.
3. Ejecuta, con tu nombre:
   ```bash
   WINNIE_DISPOSABLE_HOST=1 WINNIE_OPERATOR="Nombre Apellido" ./tests/tfm_acceptance.sh --record registro.md
   ```
   Tarda unos 12 minutos. Arranca primero `synthetic` (cuadra con su manifiesto y solo hay datos
   sintéticos) y lo borra. Luego arranca `full` con contención y, por cada servicio (SSH, Telnet, FTP, MySQL,
   Redis, HTTP), deja una interacción ficticia con una marca única de la ejecución. Sigue una sesión
   desde su fuente hasta el export. Para el pipeline y luego un señuelo para ver silencio,
   hueco y reanudación. Después para, rearranca y limpia. Con `--shots capturas/` guarda además
   capturas del dashboard sintético y de la web señuelo (necesita Chrome o Chromium).
4. Rellena [el acta](../acceptance/W06/acta-segundo-operador.md) con el registro adjunto y fírmala.
   Si algún paso sale `FALLO`, el acta lo dice tal cual: el cierre del TFM queda abierto.

## Permisos efectivos y retención local

| Qué | Quién lo lee / escribe | Retención local |
|---|---|---|
| Logs nativos de los señuelos (`honeylogs-<fuente>`) | Escribe solo su productor (UID propio, modo `2750`); Vector lee en solo lectura | Hasta `down.sh … --purge` |
| Capturas como evidencia (contraseñas, TTY, descargas, subidas) | Solo el productor; `scripts/evidence.py` las lee montadas en solo lectura | 90 días (`EVIDENCE_TTL_DAYS`); `evidence.py retention --apply` borra y registra cada borrado; un bloqueo por caso (`holds.txt`) lo impide |
| Eventos indexados (OpenSearch) | Red interna del pipeline; Dashboards solo en 127.0.0.1:5601 | 30 días por índice (`RETENTION_DAYS`, política ISM) |
| Export para el informe | Quien lo ejecuta, en el fichero que elija | Lo decide quien lo recibe; no contiene contraseñas |

Detalle de UIDs, montajes, cuotas y salida a red: [contención del laboratorio](lab-containment.md).
El diseño propone plazos más cortos para datos reales (7 días caso técnico, 30 operación, 90
custodia; diseño V2, «Custodia y privacidad»); sin aprobación del responsable se opera solo con
sintéticos.

## Export para el informe

```bash
python3 modules/pipeline/tools/export_events.py --format csv --since 7d --out export-7d.csv
```
Sale solo la lista de campos autorizados (`COLUMNS` en el script), también en NDJSON. Usuario y contraseña
probados no salen nunca (diseño: sólo en evidence/1). Cada fila lleva `ingest.provenance` (`synthetic` o `live`) y
`ingest.run_id`. En CSV, un comando o payload que empiece por `= + - @` lleva delante un apóstrofo
para que la hoja de cálculo lo trate como texto. En Dashboards, los paneles de contraseñas, comandos
y payloads separan cada valor por clase de procedencia: un dato sintético se ve marcado como `synthetic`.

## Latido y visibilidad

El healthcheck de cada señuelo deja un latido cada 10 s desde 127.0.0.1: una conexión en Cowrie, un
`PING` Redis en OpenCanary y un `GET /` en la web. Las reglas lo marcan `rule.id` `*.sensor_health`;
los recuentos y series de eventos del dashboard lo dejan fuera y el panel «Latido de los señuelos» lo
muestra por señuelo. Un tramo vacío en ese panel es un hueco de visibilidad, no «cero ataques».

```bash
python3 modules/pipeline/tools/visibility.py --since 2h
```
Dice, por señuelo, uno de estos estados:

| Estado | Qué significa |
|---|---|
| `activo` | Llegan latidos y eventos |
| `cero_eventos` | Llegan latidos, pero ningún evento: el señuelo escucha y nadie lo ha tocado |
| `silencio` | Tres o más periodos de 10 s seguidos sin latido hasta ahora. Indica la causa: señuelo parado, o señuelo en marcha y pipeline sin entregar |
| `nunca_visto` | La fuente no tiene ni un documento indexado |

Debajo lista cada hueco cerrado: último latido antes del corte y periodo en que se reanudó.

## Avisos importantes

- **No lo expongas a Internet tal cual.** El perfil `prod` usa certificados de demo y `admin` para
  Vector. `up.sh full` se detiene si la honeynet puede abrir conexiones nuevas hacia fuera: aplica
  antes `sudo modules/ssh-honeypot/scripts/egress-firewall.sh` ([contención](lab-containment.md)).
- `modules/ssh-honeypot/deploy/setup.sh` toca SSH y firewall del servidor: comprueba sus
  prerrequisitos antes de cambiar nada, pero ensáyalo en una máquina desechable y con autorización
  antes de usarlo en un VPS real.
- Si `hp-cowrie` falla al arrancar, mira `docker logs hp-cowrie` (§7 de la guía del módulo SSH).
- La web señuelo guarda contraseñas y cuerpos de petición recibidos: trátalos como datos sensibles.
