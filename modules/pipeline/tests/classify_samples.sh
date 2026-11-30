#!/usr/bin/env bash
# tests/classify_samples.sh - baseline legacy de clasificación y contabilidad exacta por fuente.
#   tests/classify_samples.sh           clasifica sample-logs/ y compara con vector/baseline/
#   tests/classify_samples.sh --write   reescribe el baseline de la versión de regla actual
#   SAMPLES=<dir> tests/classify_samples.sh   otra ejecución con su manifest.json (sin baseline)
# Ejecuta la configuración real (vector.yaml + final_nogeo.yaml) con un sink de fichero en vez de
# OpenSearch. Primero comprueba que cada fuente cuadra exactamente con el manifiesto (leídas,
# inválidas, ignoradas e indexadas: tools/accounting.py). Después compara con el baseline: sha256
# de cada muestra, recuentos por attack_type, técnica MITRE de cada tipo y reglas que deciden.
# Docker (imagen fijada) o VECTOR_BIN=<binario>.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="timberio/vector:0.43.1-debian@sha256:0e3603f594a85628536d50aa2fd91128d6518b4967e23f35fd9771817633a743"   # misma versión que compose.yml
TIMEOUT="${CLASSIFY_TIMEOUT:-180}"

version="$(sed -n 's/^RULES_VERSION = "\(.*\)"$/\1/p' vector/rules/classify.vrl)"
version="${version:-1.0.0}"             # 1.0.0 = revisión previa, sin rule.version
baseline="vector/baseline/winnie-legacy-$version.json"
SAMPLES="${SAMPLES:-sample-logs}"
total="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["total_lines"])' "$SAMPLES/manifest.json")"

W="$(mktemp -d)"; chmod 755 "$W"
cleanup() { [ -n "${cid:-}" ] && docker rm -f "$cid" >/dev/null 2>&1; [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null; rm -rf "${W:?}"; }
trap cleanup EXIT
mkdir -p "$W/data" "$W/out"
cp -r vector "$W/vector"; cp -r "$SAMPLES" "$W/logs"
sed -n '/^sinks:/q;p' vector/vector.yaml > "$W/vector/vector.yaml"
cat >> "$W/vector/vector.yaml" <<EOF
sinks:
  events:
    type: file
    inputs: [final]
    path: $W/out/events.jsonl
    encoding: { codec: json }
  dropped:
    type: file
    inputs: [norm_cowrie.dropped, norm_opencanary.dropped, norm_web.dropped, invalid_by_source.cowrie,
             invalid_by_source.opencanary, invalid_by_source.web, invalid_by_source._unmatched]
    path: $W/out/dropped.jsonl
    encoding: { codec: json }
EOF
# Métricas internas a fichero (en producción las publica prometheus_exporter).
cat > "$W/vector/harness.yaml" <<EOF
transforms:
  metrics_log: { type: metric_to_log, inputs: [vector_metrics] }
sinks:
  metrics:
    type: file
    inputs: [metrics_log]
    path: $W/out/metrics.jsonl
    encoding: { codec: json }
EOF
grep -rl '/etc/vector\|/var/lib/vector\|"/logs/' "$W/vector" | xargs sed -i.bak \
  -e "s#/etc/vector#$W/vector#g" -e "s#/var/lib/vector#$W/data#g" -e "s#\"/logs/#\"$W/logs/#g"
find "$W/vector" -name '*.bak' -delete
chmod -R a+rwX "$W"

args=(--quiet --config "$W/vector/vector.yaml" --config "$W/vector/final_nogeo.yaml" --config "$W/vector/harness.yaml")
if [ -n "${VECTOR_BIN:-}" ]; then
  "$VECTOR_BIN" "${args[@]}" &
  pid=$!
else
  # Con el usuario del host: así los checkpoints que escribe Vector se pueden borrar al limpiar.
  cid="$(docker run -d --user "$(id -u):$(id -g)" -v "$W:$W" --entrypoint vector "$IMAGE" "${args[@]}")"
fi

# Espera a que cada línea tenga destino (indexada, inválida o ignorada) según las métricas y a que
# el sink haya escrito todo lo enviado; después la comparación es exacta, nunca un umbral.
lines() { wc -l < "$1" 2>/dev/null | tr -d ' ' || echo 0; }
settled() {   # imprime "líneas con destino" y "enviadas por el sink"
  python3 tools/accounting.py table --json --metrics "$W/out/metrics.jsonl" --sink events 2>/dev/null |
    python3 -c 'import json, sys
t = json.load(sys.stdin)
print(sum(r["invalid"] + r["ignored"] + r["to_sink"] for r in t["sources"].values()), t["sink"]["sent"])'
}
ready=""
for _ in $(seq "$TIMEOUT"); do
  sleep 1
  read -r accounted sent <<<"$(settled || echo '0 0')"
  if [ "$accounted" = "$total" ] && [ "$sent" = "$(lines "$W/out/events.jsonl")" ]; then ready=1; break; fi
done
[ -n "$ready" ] || { echo "ERROR: ${accounted:-0} de $total líneas con destino en ${TIMEOUT}s"; exit 1; }

echo "== Contabilidad por fuente ($SAMPLES/manifest.json)"
python3 tools/accounting.py check --manifest "$SAMPLES/manifest.json" --metrics "$W/out/metrics.jsonl" \
  --sink events --indexed-from "$W/out/events.jsonl"
[ "$SAMPLES" = sample-logs ] || exit 0   # el baseline solo describe el lote congelado

summary="$W/summary.json"
python3 - "$W/out" "$SAMPLES" "$version" > "$summary" <<'PY'
import collections, hashlib, json, pathlib, sys
out, samples, version = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
events = [json.loads(line) for line in (out / "events.jsonl").read_text().splitlines()]
dropped = out / "dropped.jsonl"
by_type, by_rule, mitre = collections.Counter(), collections.Counter(), collections.defaultdict(set)
by_honeypot = collections.defaultdict(collections.Counter)
overlaps = collections.Counter()
for e in events:
    at = e["attack_type"]
    by_type[at] += 1
    by_honeypot[e["honeypot"]][at] += 1
    mitre[at].add(f'{e.get("mitre_technique", "-")} {e.get("mitre_tactic", "-")}')
    rule = e.get("rule", {})
    by_rule[rule.get("id", "-")] += 1
    if len(rule.get("matches", [])) > 1:
        overlaps[" + ".join(rule["matches"])] += 1
print(json.dumps({
    "ruleset": "winnie-legacy",
    "rule_version": version,
    "fixtures": {str(p.relative_to(samples)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(samples.rglob("*")) if p.is_file()},
    "events": len(events),
    "dropped": len(dropped.read_text().splitlines()) if dropped.exists() else 0,
    "attack_type": dict(sorted(by_type.items())),
    "attack_type_by_honeypot": {h: dict(sorted(c.items())) for h, c in sorted(by_honeypot.items())},
    "mitre_by_attack_type": {k: sorted(v) for k, v in sorted(mitre.items())},
    "rule_id": dict(sorted(by_rule.items())),
    "overlaps": dict(sorted(overlaps.items())),
}, indent=2, ensure_ascii=False))
PY

if [ "${1:-}" = "--write" ]; then
  mkdir -p vector/baseline; cp "$summary" "$baseline"; echo "baseline escrito: $baseline"; exit 0
fi
[ -f "$baseline" ] || { echo "ERROR: falta $baseline (ejecuta con --write y revisa el diff)"; exit 1; }
if diff -u "$baseline" "$summary"; then
  echo "OK: clasificación de las muestras = $baseline ($(lines "$W/out/events.jsonl") eventos)"
else
  echo "ERROR: la clasificación difiere del baseline $baseline (arriba, el diff)"; exit 1
fi
