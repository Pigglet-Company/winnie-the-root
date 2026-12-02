#!/usr/bin/env bash
# tests/occurrence_identity.sh - identidad por ocurrencia (W05) con la configuración real de Vector.
#   tests/occurrence_identity.sh    Docker (imagen fijada) o VECTOR_BIN=<binario>
# Escenarios, cada uno con una comparación exacta sobre los event_id emitidos (_id en OpenSearch):
#   1) la misma línea en dos posiciones del fichero = dos eventos
#   2) rotación (cowrie.json -> cowrie.json.1 + fichero nuevo): solo se emite lo nuevo
#   3) reinicio con los checkpoints perdidos (lo que pasa cuando un ACK no llega: lo no confirmado
#      se relee): los event_id son los mismos, así que en OpenSearch el _id no duplica
#   4) reutilización del fichero (copytruncate): otro contenido en el offset 0 es otra ocurrencia
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="timberio/vector:0.43.1-debian@sha256:0e3603f594a85628536d50aa2fd91128d6518b4967e23f35fd9771817633a743"   # misma versión que compose.yml
TIMEOUT="${IDENTITY_TIMEOUT:-60}"

W="$(mktemp -d)"; chmod 755 "$W"
stop() {
  if [ -n "${cid:-}" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi; cid=""
  if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; pid=""
}
cleanup() { stop; rm -rf "${W:?}"; }
trap cleanup EXIT
mkdir -p "$W/data" "$W/out" "$W/logs/cowrie" "$W/logs/opencanary" "$W/logs/web"
cp -r vector "$W/vector"
sed -n '/^sinks:/q;p' vector/vector.yaml > "$W/vector/vector.yaml"
cat >> "$W/vector/vector.yaml" <<EOF
sinks:
  events:
    type: file
    inputs: [final]
    path: $W/out/events.jsonl
    encoding: { codec: json }
  rest:
    type: blackhole
    inputs: [vector_metrics, norm_cowrie.dropped, norm_opencanary.dropped, norm_web.dropped, invalid_by_source.cowrie,
             invalid_by_source.opencanary, invalid_by_source.web, invalid_by_source._unmatched]
EOF
grep -rl '/etc/vector\|/var/lib/vector\|"/logs/' "$W/vector" | xargs sed -i.bak \
  -e "s#/etc/vector#$W/vector#g" -e "s#/var/lib/vector#$W/data#g" -e "s#\"/logs/#\"$W/logs/#g"
find "$W/vector" -name '*.bak' -delete
chmod -R a+rwX "$W"

start() {
  local args=(--quiet --config "$W/vector/vector.yaml" --config "$W/vector/final_nogeo.yaml")
  if [ -n "${VECTOR_BIN:-}" ]; then "$VECTOR_BIN" "${args[@]}" & pid=$!
  else cid="$(docker run -d --user "$(id -u):$(id -g)" -v "$W:$W" --entrypoint vector "$IMAGE" "${args[@]}")"; fi
}
rows() { wc -l < "$W/out/events.jsonl" 2>/dev/null | tr -d ' ' || echo 0; }
wait_rows() {   # espera a que haya exactamente $1 filas emitidas
  for _ in $(seq "$TIMEOUT"); do [ "$(rows)" -ge "$1" ] && break; sleep 1; done
  sleep 2; [ "$(rows)" = "$1" ] || { echo "ERROR: $(rows) filas emitidas, se esperaban $1"; exit 1; }
}
ids() { python3 -c 'import json,sys; print(len({json.loads(l)["event_id"] for l in open(sys.argv[1])}))' "$W/out/events.jsonl"; }
FAILS=0
expect() { if [ "$2" = "$3" ]; then echo "  [OK]   $1: $2"; else echo "  [FAIL] $1: $2, esperado $3"; FAILS=$((FAILS + 1)); fi; }

line() {   # line SEGUNDO USUARIO -> evento de Cowrie (login fallido) con marca de tiempo fija
  printf '{"eventid":"cowrie.login.failed","username":"%s","password":"x","message":"login failed","sensor":"hp-cowrie","timestamp":"2026-11-23T12:00:%02d.000000Z","src_ip":"203.0.113.7","session":"0a0b0c0d0e0f"}\n' "$2" "$1"
}
C="$W/logs/cowrie"
{ line 1 root; line 2 admin; line 1 root; } > "$C/cowrie.json"   # la línea 1 se repite, byte a byte

echo "1) Línea idéntica en otra posición"
start; wait_rows 3
expect "event_id distintos de 3 líneas (2 idénticas)" "$(ids)" 3

echo "2) Rotación"
mv "$C/cowrie.json" "$C/cowrie.json.1"
line 3 guest > "$C/cowrie.json"
wait_rows 4
expect "filas emitidas tras rotar (solo la nueva)" "$(rows)" 4
expect "event_id distintos" "$(ids)" 4

echo "3) Reinicio con los checkpoints perdidos (replay)"
stop
rm -rf "${W:?}/data"; mkdir -p "$W/data"; chmod a+rwX "$W/data"
start; wait_rows 8
expect "filas emitidas (todo se relee)" "$(rows)" 8
expect "event_id distintos (el replay no crea eventos)" "$(ids)" 4

echo "4) Reutilización del fichero: mismo offset, otro contenido"
: > "$C/cowrie.json"; line 4 oracle > "$C/cowrie.json"
wait_rows 9
expect "event_id distintos (el offset 0 reutilizado no colisiona)" "$(ids)" 5

echo
if [ "$FAILS" -eq 0 ]; then echo "RESULTADO: TODO OK"; exit 0; else echo "RESULTADO: ${FAILS} fallos"; exit 1; fi
