#!/usr/bin/env bash
# Verificación extremo a extremo (tras arrancar con datos sintéticos):
#   1) cada fuente cuadra exactamente con el manifiesto de la ejecución (leídas, inválidas,
#      ignoradas e indexadas con su ingest.run_id)   2) attack_type siempre relleno
#   3) sin campos obligatorios vacíos        4) MITRE coherente con attack_type
#   5) event_id con formato UUID             6) variedad de ataques/honeypots
#   7) cola de errores con las líneas corruptas   8) alias e index template
#   9) índice por perfil y adaptador; reversión por alias de lectura
# Uso: tests/e2e_check.sh                 (última ejecución de ./scripts/up.sh synthetic)
#      SAMPLES=<dir> tests/e2e_check.sh   (otro lote con su manifest.json, p. ej. sample-logs)
set -uo pipefail
cd "$(dirname "$0")/.."

getenv() { [ -f .env ] && grep -E "^$1=" .env | tail -1 | cut -d= -f2- || true; }
MODE="$(getenv SECURITY_MODE)"; MODE="${MODE:-dev}"
PASS="$(getenv OPENSEARCH_ADMIN_PASSWORD)"
PROTO=http; AUTH=()
if [ "$MODE" = "prod" ]; then PROTO=https; AUTH=(-u "admin:${PASS}"); fi

# OpenSearch no está publicado en el host: se consulta dentro del contenedor.
os() { # os METODO RUTA 'json'
  printf '%s' "${3:-{\}}" | docker exec -i pl-opensearch curl -sk "${AUTH[@]+"${AUTH[@]}"}" \
    -H 'Content-Type: application/json' -X "$1" "${PROTO}://localhost:9200$2" --data-binary @-
}
num() { grep -o '"count":[0-9]*' | head -1 | cut -d: -f2; }

FAILS=0
ok()   { echo "  [OK]   $*"; }
fail() { echo "  [FAIL] $*"; FAILS=$((FAILS + 1)); }

SAMPLES="${SAMPLES:-runs/synthetic/latest}"
M="$SAMPLES/manifest.json"
[ -f "$M" ] || { echo "Falta $M: arranca con ./scripts/up.sh synthetic o indica SAMPLES=<dir>"; exit 2; }
jget() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); [v := v[k] for k in sys.argv[2:]]; print(v)' "$M" "$@"; }
RUN="$(jget run_id)"; EXPECTED="$(jget expected_indexed)"; CORRUPT="$(jget corrupt_lines)"
# Todas las consultas se limitan a los documentos de esta ejecución.
RUNQ="{\"term\":{\"ingest.run_id\":\"${RUN}\"}}"
q() { printf '{"query":{"bool":{"filter":[%s]%s}}}' "$RUNQ" "${1:+,$1}"; }

echo "== e2e honeypot pipeline (modo ${MODE}; ejecución ${RUN}; esperados ${EXPECTED} eventos) =="

echo "1) Contabilidad exacta por fuente (espera hasta 3 min)"
METRICS="$(mktemp)"; trap 'rm -f "$METRICS"' EXIT
indexed() {   # {"cowrie": n, ...} de esta ejecución
  os POST /honeypot-events/_search "{\"size\":0,\"query\":{\"bool\":{\"filter\":[${RUNQ}]}},\"aggs\":{\"h\":{\"terms\":{\"field\":\"honeypot\",\"size\":10}}}}" |
    python3 -c 'import json,sys; b=json.load(sys.stdin)["aggregations"]["h"]["buckets"]; print(json.dumps({x["key"]: x["doc_count"] for x in b}))'
}
TOTAL=0; IDX="{}"
for _ in $(seq 1 36); do
  os POST /honeypot-events/_refresh >/dev/null 2>&1
  IDX="$(indexed 2>/dev/null || echo '{}')"
  TOTAL="$(python3 -c 'import json,sys; print(sum(json.loads(sys.argv[1]).values()))' "$IDX")"
  [ "$TOTAL" -ge "$EXPECTED" ] && break
  sleep 5
done
sleep 6   # una lectura más de internal_metrics (cada 5 s) tras el último lote
docker exec pl-opensearch curl -s http://pl-vector:9598/metrics > "$METRICS"
if python3 tools/accounting.py check --manifest "$M" --metrics "$METRICS" --indexed "$IDX" | sed 's/^/         /'; then
  ok "cada fuente cuadra con ${M} (indexados=${TOTAL})"
else
  fail "la contabilidad por fuente no cuadra (arriba, las diferencias)"
fi

echo "2) attack_type relleno"
N=$(os POST /honeypot-events/_count "$(q '"must_not":[{"exists":{"field":"attack_type"}}]')" | num)
[ "${N:-x}" = "0" ] && ok "0 eventos sin attack_type" || fail "${N:-?} eventos sin attack_type"

echo "3) Campos obligatorios no vacíos"
for f in '@timestamp' event_id honeypot service event_type src_ip; do
  N=$(os POST /honeypot-events/_count "$(q "\"must_not\":[{\"exists\":{\"field\":\"$f\"}}]")" | num)
  [ "${N:-x}" = "0" ] && ok "$f presente en todos" || fail "$f ausente en ${N:-?} eventos"
done

echo "4) MITRE coherente"
N=$(os POST /honeypot-events/_count "$(q '"must_not":[{"terms":{"attack_type":["other","redis_command"]}},{"exists":{"field":"mitre_technique"}}]')" | num)
[ "${N:-x}" = "0" ] && ok "todo attack_type con técnica (salvo other y redis_command) tiene mitre_technique" || fail "${N:-?} eventos sin técnica MITRE"
N=$(os POST /honeypot-events/_count "$(q '"must":[{"term":{"attack_type":"redis_command"}},{"exists":{"field":"mitre_technique"}}]')" | num)
[ "${N:-x}" = "0" ] && ok "redis_command sin técnica MITRE" || fail "${N:-?} redis_command con técnica MITRE"

N=$(os POST /honeypot-events/_count "$(q '"must_not":[{"exists":{"field":"rule.version"}}]')" | num)
[ "${N:-x}" = "0" ] && ok "todos llevan rule.version" || fail "${N:-?} eventos sin rule.version"

echo "5) event_id con formato UUID"
N=$(os POST /honeypot-events/_count "$(q '"must":[{"regexp":{"event_id":"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"}}]')" | num)
[ "${N:-0}" = "$TOTAL" ] && ok "${N} event_id válidos" || fail "event_id válidos ${N:-0} de ${TOTAL}"

echo "6) Variedad de datos"
TYPES=$(os POST /honeypot-events/_search '{"size":0,"aggs":{"t":{"terms":{"field":"attack_type","size":30}}}}' | grep -o '"key":"[a-z_]*"' | wc -l)
HPS=$(os POST /honeypot-events/_search '{"size":0,"aggs":{"t":{"terms":{"field":"honeypot","size":10}}}}' | grep -o '"key":"[a-z]*"' | wc -l)
[ "$TYPES" -ge 6 ] && ok "${TYPES} attack_type distintos" || fail "solo ${TYPES} attack_type distintos"
[ "$HPS" -ge 3 ] && ok "${HPS} honeypots distintos" || fail "solo ${HPS} honeypots"
G=$(os POST /honeypot-events/_count '{"query":{"exists":{"field":"geo.location"}}}' | num)
if [ "${G:-0}" -gt 0 ]; then ok "GeoIP activo (${G} eventos con geo.location)"; else echo "  [INFO] sin GeoIP (esperado si no se ejecutó scripts/download_geoip.sh)"; fi

echo "7) Cola de errores (inválidas de esta ejecución: ${CORRUPT}; el recuento por fuente está en 1)"
DL=$(docker exec pl-vector sh -c 'cat /var/lib/vector/dead_letter/*.jsonl 2>/dev/null | wc -l' 2>/dev/null | tr -d ' ')
if [ "${DL:-0}" -ge "$CORRUPT" ]; then ok "cola de errores=${DL}"; else fail "cola de errores=${DL:-?}, se esperaban >= ${CORRUPT}"; fi

echo "8) Alias e index template"
os GET /_alias/honeypot-events | grep -q 'honeypot-events-' && ok "alias honeypot-events -> índices diarios" || fail "alias honeypot-events ausente"
os GET /_index_template/honeypot-events | grep -q '"geo_point"' && ok "index template con geo_point" || fail "index template ausente"

echo "9) Índices por perfil y adaptador; reversión por alias de lectura sin mezclar datos"
PROFILE="$(jget profile 2>/dev/null || echo synthetic)"
W="honeypot-events-${PROFILE}-legacy2-*"
N=$(os POST "/${W}/_count" "$(q '')" | num)
[ "${N:-x}" = "$TOTAL" ] && ok "los ${TOTAL} eventos de la ejecución están en ${W}" || fail "${N:-?} de ${TOTAL} en ${W}"
restore_alias() { os POST /_aliases "{\"actions\":[{\"add\":{\"index\":\"${W}\",\"alias\":\"honeypot-events\"}}]}" >/dev/null; }
trap 'restore_alias; rm -f "$METRICS"' EXIT
os POST /_aliases "{\"actions\":[{\"remove\":{\"index\":\"${W}\",\"alias\":\"honeypot-events\"}}]}" >/dev/null
# Sin lector N-1 (entorno nuevo) el alias queda sin índices: eso también es «no ve nada».
N=$(os POST "/honeypot-events/_count?ignore_unavailable=true&allow_no_indices=true" "$(q '')" | num)
[ "${N:-x}" = "0" ] && ok "sin esos índices, el alias no ve nada de la ejecución (vuelta al lector N-1)" || fail "el alias aún ve ${N:-?} eventos"
restore_alias; trap 'rm -f "$METRICS"' EXIT
N=$(os POST /honeypot-events/_count "$(q '')" | num)
[ "${N:-x}" = "$TOTAL" ] && ok "restaurado el alias: ${TOTAL} eventos" || fail "tras restaurar, ${N:-?} de ${TOTAL}"

echo
if [ "$FAILS" -eq 0 ]; then echo "RESULTADO: TODO OK"; exit 0; else echo "RESULTADO: ${FAILS} comprobaciones fallidas"; exit 1; fi
