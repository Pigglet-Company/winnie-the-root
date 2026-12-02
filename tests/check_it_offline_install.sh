#!/usr/bin/env bash
# tests/check_it_offline_install.sh - instalación sin red del bundle IT (H04d; diseño §12, «Operación sin
# telemetría al proveedor»: importar actualizaciones en soporte verificado por canal separado).
#   1) con red, en la máquina de build: descarga un wheel por componente del cierre (it/requirements.txt)
#      y, con --oci, la imagen base que fija it/Containerfile, descargada por su digest y guardada
#   2) construye una candidata con --wheels (y --oci-base): todo eso va dentro del bundle firmado
#   3) en un espacio de red sin salida, con un contador nftables de lo que intenta salir (y de DNS):
#      instalación (venv nuevo, pip --no-index --require-hashes desde el bundle), error, investigación,
#      export y actualización (las suites de cada fase, sobre el código del bundle y lo instalado
#      desde él). Cada fase exige 0 paquetes.
#   4) con --oci: sin la base en el almacén local, la carga desde el bundle, construye la imagen con
#      --pull=false --network none, la arranca sin red y de sólo lectura e imprime su identificador (sha256).
# Necesita espacios de nombres de usuario sin privilegio (en Ubuntu: kernel.apparmor_restrict_unprivileged_userns=0).
# PYTHON debe tener instaladas las dependencias de it/requirements.txt (el build lee su cierre).
# El contador está en el propio host. Medir con la WAN bloqueada y contadores EXTERNOS, en una VM, sigue
# siendo un paso humano (diseño §12).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
OCI=0; [ "${1:-}" = --oci ] && OCI=1
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

echo "[offline] 1) wheels del cierre (con red, máquina de build)"
"$PY" -m pip download -q --only-binary=:all: -d "$WORK/wheels" -r "$ROOT/it/requirements.txt"
ls "$WORK/wheels" | sed 's/^/[offline]   /'
OCI_BASE=()
if [ "$OCI" = 1 ]; then
  ref="$(sed -n 's/^ARG BASE=//p' "$ROOT/it/Containerfile")"
  tag="${ref%@*}"
  docker pull -q "$ref" >/dev/null && docker tag "$ref" "$tag"
  docker save -o "$WORK/base.tar" "$tag"
  OCI_BASE=(--oci-base "$WORK/base.tar")
  echo "[offline]   imagen base $ref guardada"
fi

echo "[offline] 2) candidata firmada con los wheels"
"$PY" - "$WORK/key.pem" <<'EOF'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
open(sys.argv[1], "wb").write(Ed25519PrivateKey.generate().private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
EOF
"$PY" "$ROOT/it/release.py" build --src "$ROOT" --version 0.0.0-offline --key "$WORK/key.pem" \
  --out "$WORK/dist" --wheels "$WORK/wheels" "${OCI_BASE[@]}" >/dev/null
mkdir "$WORK/x"
tar -xzf "$WORK/dist/winnie-it-0.0.0-offline.tar.gz" -C "$WORK/x"
BUNDLE="$WORK/x/winnie-it-0.0.0-offline"
grep -c -- '--hash=sha256:' "$BUNDLE/requirements.lock" | sed 's/^/[offline]   componentes con huella: /'

echo "[offline] 3) instalación y uso sin red, con contador de salida por fase"
cp -r "$ROOT/tests" "$BUNDLE/tests"     # las suites, junto al código del bundle (no el del repositorio)
# El espacio de red sólo tiene loopback y una interfaz ficticia con las rutas por defecto (IPv4 e IPv6):
# todo lo que intente salir pasa por ella y lo cuenta nftables (con rechazo inmediato), igual que una
# consulta DNS, también al resolvedor local. No cuenta ICMPv6: el núcleo lo emite solo al levantar la
# interfaz (descubrimiento de vecinos), sin que lo pida el software. Las fases corren como usuario sin privilegio (PostgreSQL no arranca como root).
unshare -rn env PY="$PY" BUNDLE="$BUNDLE" VENV="$WORK/venv" bash -euo pipefail -c '
  ip link set lo up
  ip link add egress0 type dummy && ip link set egress0 up
  ip addr add 192.0.2.1/24 dev egress0 && ip route add default via 192.0.2.254
  ip -6 addr add 2001:db8::1/64 dev egress0 nodad && ip -6 route add default via 2001:db8::ff
  nft -f - <<NFT
table inet egress {
  counter salida {}
  chain out {
    type filter hook output priority 0;
    oifname != "lo" meta l4proto != ipv6-icmp counter name salida reject
    meta l4proto { tcp, udp } th dport 53 counter name salida reject
  }
}
NFT
  echo "[offline]   red: $(ip -o link | wc -l) interfaces (lo y la ficticia de recuento); sin ruta a ningún destino real"
  packets() { nft -j list counter inet egress salida | "$PY" -c "import json,sys; print([o for o in json.load(sys.stdin)[\"nftables\"] if \"counter\" in o][0][\"counter\"][\"packets\"])"; }
  phase() {                               # phase <nombre> <orden…>: ejecuta y exige 0 paquetes de salida
    local name="$1" before after; shift
    before="$(packets)"
    unshare -U --map-user=1000 --map-group=1000 "$@" >"$VENV.$name.log" 2>&1 || { tail -20 "$VENV.$name.log"; echo "[offline]   $name: FALLO"; exit 1; }
    after="$(packets)"
    echo "[offline]   $name: $((after - before)) paquetes de salida $(awk "/^Ran /{r=\$2} /^OK/{o=\$0} END{if (r) print \"(\" r \" pruebas, \" o \")\"}" "$VENV.$name.log")"
    [ "$after" = "$before" ]
  }
  probe="$(packets)"
  for dst in 203.0.113.7 2001:db8:1::7; do
    unshare -U --map-user=1000 --map-group=1000 "$PY" -c "import socket,sys; socket.socket(socket.AF_INET6 if \":\" in sys.argv[1] else socket.AF_INET).connect_ex((sys.argv[1], 443))" "$dst"
  done
  [ "$(packets)" -ge "$((probe + 2))" ] || { echo "[offline]   el contador no ve las conexiones de prueba"; exit 1; }
  echo "[offline]   contador comprobado: las conexiones de prueba a 203.0.113.7 y 2001:db8:1::7 se cuentan"
  cd "$BUNDLE/tests"
  phase instalación      bash -c "\"$PY\" -m venv \"$VENV\" && \"$VENV/bin/pip\" install -q --no-index --find-links \"$BUNDLE/wheels\" --require-hashes -r \"$BUNDLE/requirements.lock\""
  phase error            "$VENV/bin/python" -m unittest test_it_collector test_it_agent
  phase investigación    "$VENV/bin/python" -m unittest test_it_view test_it_case
  phase export           "$VENV/bin/python" -m unittest test_it_evidence test_it_verify test_it_retention
  phase actualización    "$VENV/bin/python" -m unittest test_it_update
'
if [ "$OCI" = 1 ]; then
  echo "[offline] 4) imagen OCI sin registro ni red"
  docker image rm -f "$tag" "$ref" >/dev/null 2>&1 || true
  ! docker image inspect "$ref" >/dev/null 2>&1 || { echo "[offline]   la base sigue en el almacén local"; exit 1; }
  docker load -q -i "$BUNDLE/oci/base.tar"
  docker build -q --pull=false --network none --build-arg BASE="$tag" \
    -f "$BUNDLE/it/Containerfile" -t winnie-it:offline-check "$BUNDLE" >/dev/null
  docker run --rm --network none --read-only winnie-it:offline-check \
    -c "import collector, store, retention; print('[offline]   imagen arrancada sin red; esquema de consola', store.CONSOLE_SCHEMA)"
  echo "[offline]   identificador de la imagen: $(docker image inspect --format '{{.Id}}' winnie-it:offline-check)"
  docker image rm -f winnie-it:offline-check >/dev/null
fi
echo "[offline] OK"
