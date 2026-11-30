#!/usr/bin/env bash
# tests/tfm_acceptance.sh - aceptación W06 en tiempo de ejecución, para CI o para un segundo operador.
#   WINNIE_DISPOSABLE_HOST=1 ./tests/tfm_acceptance.sh [--record FICHERO] [--shots DIRECTORIO]
# SOLO en un host o proyecto DESECHABLE: arranca el perfil synthetic y lo borra; aplica la contención
# de salida con sudo (iptables), arranca el perfil full, lo para, lo rearranca y al final BORRA sus
# datos (down.sh full --purge). --shots guarda capturas del dashboard (datos sintéticos) y de la web
# señuelo (necesita Chrome o Chromium).
# Pasos: synthetic cuadra con su manifiesto; sockets solo en 127.0.0.1 y salida cerrada; una interacción ficticia marcada por servicio
# (SSH, Telnet, FTP, MySQL, Redis, HTTP); una sesión seguida de la línea fuente al export; latido,
# silencio (señuelo y pipeline), hueco y reanudación; parada, rearranque y limpieza.
# Escribe el registro (versiones, recuentos, resultado de cada paso) en --record; si un paso falla,
# el registro dice cuál y el script sale con 1.
set -uo pipefail
RECORD="acceptance-W06-$(date -u +%Y%m%dT%H%M%SZ).md"
SHOTS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --record) RECORD="${2:?falta el fichero de --record}"; shift 2 ;;
    --shots) SHOTS="${2:?falta el directorio de --shots}"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "opción desconocida: $1" >&2; exit 2 ;;
  esac
done
RECORD="$(realpath -m "$RECORD")"                  # relativo al directorio de quien lo lanza
[ -z "$SHOTS" ] || { SHOTS="$(realpath -m "$SHOTS")"; mkdir -p "$SHOTS"; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2
# shellcheck source=../scripts/lib/contract.sh
. "$ROOT/scripts/lib/contract.sh"

[ "${WINNIE_DISPOSABLE_HOST:-0}" = 1 ] || { echo "Solo en un host desechable: exporta WINNIE_DISPOSABLE_HOST=1" >&2; exit 2; }
for bin in docker ssh python3 curl sudo ss; do command -v "$bin" >/dev/null || { echo "falta '$bin'" >&2; exit 2; }; done

FW=modules/ssh-honeypot/scripts/egress-firewall.sh
BB="busybox:1.36.1@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
RUN="w06-$(date -u +%s)-$RANDOM"          # marca única de esta ejecución: no se confunde con otras ni con el latido
T="$(mktemp -d)"
FAILS=0
declare -a ROWS

note() { printf '%s\n' "$*" >> "$T/notes"; }
step() {   # step "nombre" comando...  ejecuta, registra OK/FALLO y sigue
  local name="$1"; shift
  echo "== $name"
  if "$@" > "$T/out" 2>&1; then ROWS+=("| $name | OK |"); sed 's/^/   /' "$T/out"
  else FAILS=$((FAILS + 1)); ROWS+=("| $name | **FALLO** |"); sed 's/^/   /' "$T/out"
       { echo "### FALLO: $name"; echo '```'; tail -40 "$T/out"; echo '```'; } >> "$T/notes"; fi
}
os() { python3 -c 'import json,sys; sys.path.insert(0,"modules/pipeline/tools"); from export_events import os_call
print(json.dumps(os_call(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]))))' "$@"; }
count() { os POST /honeypot-events/_count "{\"query\":$1}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])'; }
wait_for() {   # wait_for SEGUNDOS comando...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do (( SECONDS < end )) || return 1; sleep 3; done
}
healthy() { local c; for c in hp-cowrie hp-opencanary hp-web pl-opensearch; do
  [ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" 2>/dev/null)" = healthy ] || return 1; done; }
visibility() { python3 modules/pipeline/tools/visibility.py --since "$1"; }
state_of() { awk -v s="$1" '$1 == s {print $2}' "$2"; }
shot() {   # shot URL NOMBRE [ANCHO,ALTO] [ms]: captura con Chrome sin cabeza en $SHOTS/NOMBRE.png
  [ -n "$SHOTS" ] || return 0
  local chrome
  chrome="$(command -v google-chrome || command -v chromium || command -v chromium-browser)" \
    || { echo "  sin Chrome/Chromium para --shots"; return 1; }
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --window-size="${3:-1400,900}" \
    --virtual-time-budget="${4:-5000}" --screenshot="$SHOTS/$2.png" "$1" >/dev/null 2>&1
  [ -s "$SHOTS/$2.png" ] && echo "  captura: $2.png"
}

cleanup() {
  ./scripts/down.sh full --purge >/dev/null 2>&1
  sudo bash "$FW" --remove >/dev/null 2>&1
  rm -rf "${T:?}"
}
trap cleanup EXIT

# ------------------------------------------------------------------ 0. perfil synthetic por su entrada
synthetic() {
  local real
  sudo sysctl -qw vm.max_map_count=262144
  bash scripts/init.sh && ./scripts/up.sh synthetic && bash modules/pipeline/tests/e2e_check.sh || return 1
  real="$(count '{"bool":{"must_not":{"term":{"ingest.provenance":"synthetic"}}}}')"
  echo "  documentos que no son sintéticos en el perfil synthetic: $real"
  [ "$real" = 0 ] || return 1
  shot "http://127.0.0.1:5601/app/dashboards#/view/hp-dashboard?_g=(time:(from:now-30d,to:now))" \
    dashboard 1600,2400 60000 || return 1
  ./scripts/down.sh synthetic --purge >/dev/null
}
step "Arranque synthetic: cuadra con su manifiesto y todo lo indexado es sintético" synthetic

# ------------------------------------------------------------------ 1. arranque por la entrada documentada
start() {
  bash scripts/init.sh && sudo bash "$FW" && ./scripts/up.sh full && wait_for 300 healthy
}
step "Arranque full con contención (init, egress-firewall, up.sh full)" start

# ------------------------------------------------------------------ 2. sockets y salida
sockets() {
  local port addr ext ok=0
  ext="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}')"
  for port in 2222 2223 2121 3307 6380 8080; do
    addr="$(ss -ltnH "sport = :$port" | awk '{print $4}' | sort -u | tr '\n' ' ')"
    case "$addr" in 127.0.0.1:"$port"" ") echo "  $port escucha solo en 127.0.0.1" ;;
      *) echo "  $port escucha en: ${addr:-nada}"; ok=1 ;; esac
    if [ -n "$ext" ] && timeout 3 bash -c "exec 3<>/dev/tcp/$ext/$port" 2>/dev/null; then
      echo "  $port responde por $ext (acceso de fuera)"; ok=1
    fi
  done
  [ -n "$ext" ] && echo "  ningún señuelo responde por la IP externa $ext"
  ./scripts/check_egress.sh || ok=1
  return $ok
}
step "Sockets reales en 127.0.0.1, sin acceso de fuera y salida nueva cerrada" sockets

# ------------------------------------------------------------------ 3. interacciones ficticias marcadas
cat > "$T/askpass" <<'EOF'
#!/bin/sh
echo "ficticia-no-es-una-credencial"
EOF
chmod 700 "$T/askpass"
interact() {
  SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh -p 2222 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
    -v "$RUN-ssh@127.0.0.1" true </dev/null 2>&1 | grep -E 'Authentications that|Next authentication|password|askpass|Permission' | head -8 || true
  python3 - "$RUN" <<'EOF'
import os, socket, struct, sys, time
run = sys.argv[1]
def telnet(user):   # rechaza cada opción (IAC DO/WILL) y responde a login y password
    s = socket.create_connection(("127.0.0.1", 2223), 10); s.settimeout(2)
    for line in (user, "ficticia"):
        end = time.time() + 6
        while time.time() < end:
            try: data = s.recv(1024)
            except socket.timeout: break
            for i in range(len(data) - 2):
                if data[i] == 255 and data[i + 1] in (251, 253):   # WILL/DO -> DONT/WONT
                    s.sendall(bytes([255, 254 if data[i + 1] == 251 else 252, data[i + 2]]))
            seen = data.replace(b"\xff", b"").decode("ascii", "replace").strip()
            if seen: print(f"  telnet recibe: {seen[-60:]!r}")
            if b"login:" in data or b"assword:" in data: break
        s.sendall(line.encode() + b"\r\n")
    time.sleep(2); s.close()
def ftp(user):
    s = socket.create_connection(("127.0.0.1", 2121), 10); s.recv(256)
    s.sendall(f"USER {user}\r\n".encode()); s.recv(256)
    s.sendall(b"PASS ficticia\r\n"); s.recv(256); s.close()
def mysql(user):    # Handshake Response 4.1 mínimo
    s = socket.create_connection(("127.0.0.1", 3307), 10); s.recv(1024)
    body = struct.pack("<IIB", 0x8201, 1 << 24, 33) + b"\0" * 23 + user.encode() + b"\0" + bytes([20]) + os.urandom(20)
    s.sendall(len(body).to_bytes(3, "little") + b"\x01" + body); s.settimeout(5)
    try: s.recv(1024)
    except OSError: pass
    s.close()
def redis(user):
    s = socket.create_connection(("127.0.0.1", 6380), 10)
    s.sendall(f"GET {user}\r\n".encode()); s.settimeout(5)
    try: s.recv(256)
    except OSError: pass
    s.close()
for name, fn in (("telnet", telnet), ("ftp", ftp), ("mysql", mysql), ("redis", redis)):
    try: fn(f"{run}-{name}"); print(f"  {name}: enviada")
    except OSError as e: print(f"  {name}: {e}")
EOF
  curl -s -o /dev/null -w '  http: %{http_code}\n' "http://127.0.0.1:8080/$RUN-http"
}
q_marked() {   # consulta del evento marcado de un servicio
  case "$1" in
    redis) echo "{\"wildcard\":{\"command.keyword\":\"*$RUN-redis*\"}}" ;;
    http)  echo "{\"wildcard\":{\"http.path.keyword\":\"*$RUN-http*\"}}" ;;
    *)     echo "{\"term\":{\"auth.username\":\"$RUN-$1\"}}" ;;
  esac
}
all_indexed() { local s; for s in ssh telnet ftp mysql redis http; do [ "$(count "$(q_marked $s)")" -ge 1 ] || return 1; done; }
indexed() {
  interact
  wait_for 120 all_indexed; local rc=$? s
  for s in ssh telnet ftp mysql redis http; do
    local n; n="$(count "$(q_marked $s)")"; echo "  $s: $n evento(s) con la marca $RUN-$s"; echo "| $s | $n |" >> "$T/counts"
  done
  if [ "$rc" != 0 ]; then   # qué registró de verdad cada señuelo para el tráfico de fuera (sin el latido)
    echo "  cowrie.json, tráfico que no es de loopback:"
    docker run --rm -v honeylogs-cowrie:/v:ro "$BB" cat /v/cowrie.json | grep -v '"src_ip": *"127.0.0.1"' \
      | python3 -c 'import json,sys
for l in sys.stdin:
    e = json.loads(l); print("   ", e.get("eventid"), e.get("src_ip"), e.get("username", ""), e.get("message", "")[:90])' | tail -20
    docker logs hp-cowrie 2>&1 | grep -v "127\.0\.0\.1\|moduli" | tail -40 | sed 's/^/    cowrie: /'
  fi
  shot "http://127.0.0.1:8080/" web-inicio || rc=1   # tras la marca HTTP; la web vuelve a cero_eventos antes del paso 5
  shot "http://127.0.0.1:8080/login" web-login || rc=1
  return $rc
}
step "Un evento nuevo por SSH, Telnet, FTP, MySQL, Redis y HTTP (marca $RUN)" indexed

# ------------------------------------------------------------------ 4. una sesión de la fuente al export
trace() {
  local line sha doc fields sid rid prov q
  line="$(docker run --rm -v honeylogs-cowrie:/v:ro "$BB" cat /v/cowrie.json | grep -F "\"$RUN-ssh\"" | grep -F cowrie.login.failed | head -1)"
  [ -n "$line" ] || { echo "  sin línea fuente en cowrie.json"; return 1; }
  echo "  fuente: cowrie.json, cowrie.login.failed con usuario $RUN-ssh"
  sha="$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)"
  doc="$(os POST /honeypot-events/_search "{\"query\":{\"term\":{\"ingest.raw_sha256\":\"$sha\"}}}")"
  fields="$(python3 -c 'import json,sys; h=json.load(sys.stdin)["hits"]["hits"][0]["_source"]
print(h["session_id"], h["rule"]["id"], h["ingest"]["provenance"])' <<<"$doc" 2>/dev/null)" \
    || { echo "  sin documento con raw_sha256 $sha"; return 1; }
  read -r sid rid prov <<<"$fields"
  echo "  normalizado: ingest.raw_sha256 = sha256 de la línea; session_id $sid; regla $rid; procedencia $prov"
  [ "$rid" = auth.login_attempt ] && [ "$prov" = live ] || return 1
  curl -sf "http://127.0.0.1:5601/api/saved_objects/dashboard/hp-dashboard" | grep -q hp-search-events \
    || { echo "  el dashboard no tiene el panel de eventos"; return 1; }
  # El panel de eventos no filtra (consulta vacía sobre honeypot-events): muestra todo documento del índice.
  q="$(curl -sf "http://127.0.0.1:5601/api/saved_objects/search/hp-search-events" | python3 -c 'import json,sys
print(json.loads(json.load(sys.stdin)["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])["query"]["query"])')"
  [ -z "$q" ] && [ "$(count "{\"term\":{\"session_id\":\"$sid\"}}")" -ge 1 ] \
    || { echo "  la sesión $sid no cae en el panel de eventos (consulta '$q')"; return 1; }
  echo "  panel: hp-search-events (sin filtro) en hp-dashboard muestra la sesión $sid"
  python3 modules/pipeline/tools/export_events.py --format ndjson --query "session_id:$sid" --out "$T/export.ndjson" >/dev/null
  python3 - "$T/export.ndjson" "$sid" "$RUN-ssh" <<'EOF' || return 1
import json, sys
text = open(sys.argv[1]).read()
rows = [json.loads(l) for l in text.splitlines()]
mine = [r for r in rows if r.get("session_id") == sys.argv[2] and r.get("rule.id") == "auth.login_attempt"]
assert mine, "la sesión no sale en el export"
assert all("auth.password" not in r and "auth.username" not in r for r in rows), "el export lleva credenciales"
assert sys.argv[3] not in text, "el usuario probado sale en el export"
assert mine[0]["ingest.provenance"] == "live"
print(f"  export: {len(rows)} fila(s) de la sesión, sin usuario ni contraseña probados, con rule.id y procedencia")
EOF
}
step "Sesión SSH seguida: línea fuente → normalización → regla → panel → export" trace

# ------------------------------------------------------------------ 5. latido, silencio, hueco, reanudación
visible() {
  visibility 5m | tee "$T/v0"
  for s in cowrie opencanary web; do [ "$(state_of $s "$T/v0")" = activo ] || return 1; done
}
step "Latido: los tres señuelos activos" visible

pipeline_down() {
  docker stop pl-vector >/dev/null; sleep 45
  visibility 5m | tee "$T/v1"; docker start pl-vector >/dev/null
  for s in cowrie opencanary web; do
    [ "$(state_of $s "$T/v1")" = silencio ] && grep "^$s " "$T/v1" | grep -q pipeline || return 1
  done
}
step "Cese del pipeline: silencio con los señuelos sanos (causa: pipeline)" pipeline_down

sensor_down() {
  local down=0
  wait_for 120 healthy
  docker stop hp-opencanary >/dev/null; sleep 45
  visibility 5m | tee "$T/v2"
  [ "$(state_of opencanary "$T/v2")" = silencio ] && grep '^opencanary ' "$T/v2" | grep -q 'no está en marcha' \
    && [ "$(state_of cowrie "$T/v2")" != silencio ] || down=1
  docker start hp-opencanary >/dev/null      # siempre: los pasos siguientes lo necesitan
  wait_for 120 healthy && sleep 25 || return 1
  visibility 5m | tee "$T/v3"
  [ "$down" = 0 ] && [ "$(state_of opencanary "$T/v3")" != silencio ] \
    && grep -A3 '^opencanary ' "$T/v3" | grep -q 'hueco .* reanudado'
}
step "Cese de un señuelo: silencio (causa: señuelo), hueco y reanudación" sensor_down

zero() {
  visibility 1m | tee "$T/v4"
  [ "$(state_of web "$T/v4")" = cero_eventos ]
}
step "Cero eventos frente a silencio: la web late y nadie la toca en el último minuto" zero

# ------------------------------------------------------------------ 6. parada, rearranque y limpieza
restart() {
  local before after s
  before="$(count "{\"wildcard\":{\"auth.username\":\"$RUN-*\"}}")"
  ./scripts/down.sh full >/dev/null && ./scripts/up.sh full >/dev/null && wait_for 300 healthy && sleep 20 || return 1
  after="$(count "{\"wildcard\":{\"auth.username\":\"$RUN-*\"}}")"
  echo "  eventos marcados con login: $before antes, $after tras parar y rearrancar (sin pérdida ni duplicado)"
  [ "$before" = "$after" ] && [ "$before" -ge 4 ]
}
step "Parada y rearranque: los datos se conservan sin duplicar" restart

versions() {
  {
    echo "| Componente | Versión |"; echo "|---|---|"
    echo "| Commit | $(git rev-parse --short HEAD 2>/dev/null || echo desconocido) |"
    echo "| Docker | $(docker version -f '{{.Server.Version}}') |"
    echo "| Compose | $(docker compose version --short) |"
    echo "| Kernel | $(uname -r) |"
    for c in hp-cowrie hp-opencanary hp-web pl-vector pl-opensearch pl-dashboards; do
      echo "| $c | $(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null | sed 's/@sha256:\(.\{12\}\).*/@sha256:\1…/') |"
    done
  } > "$T/versions"
  cat "$T/versions"
}
step "Versiones" versions

purge() {
  ./scripts/down.sh full --purge >/dev/null || return 1
  local left v
  left="$(docker ps -a --format '{{.Names}}' | grep -E '^(hp|pl)-' || true)"
  for v in $(source_volume_names); do docker volume inspect "$v" >/dev/null 2>&1 && left="$left $v"; done
  [ -z "${left// /}" ] || { echo "  quedan: $left"; return 1; }
  sudo bash "$FW" --remove && echo "  contenedores, volúmenes de la ejecución y reglas de salida retirados"
}
step "Limpieza: down.sh full --purge y retirada de la contención" purge

# ------------------------------------------------------------------ registro
{
  echo "# Registro de aceptación W06 ($RUN)"
  echo
  echo "Operador: ${WINNIE_OPERATOR:-$(id -un)} · Host: $(uname -n) · Fecha (UTC): $(date -u +%FT%TZ)"
  echo
  echo "| Paso | Resultado |"; echo "|---|---|"; printf '%s\n' "${ROWS[@]}"
  echo; echo "## Recuentos por servicio"; echo; echo "| Servicio | Eventos marcados |"; echo "|---|---|"
  cat "$T/counts" 2>/dev/null
  echo; echo "## Versiones"; echo; cat "$T/versions" 2>/dev/null
  echo; cat "$T/notes" 2>/dev/null
} > "$RECORD"
echo; echo "Registro escrito en $RECORD"
if [ "$FAILS" -gt 0 ]; then echo "FALLO: $FAILS paso(s). El cierre del TFM queda abierto: publica el registro tal cual."; exit 1; fi
echo "OK"
