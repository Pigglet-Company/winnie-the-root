#!/usr/bin/env bash
# tests/check_it_offline_install.sh - instalación sin red del bundle IT (H04d; diseño §12, «Operación sin
# telemetría al proveedor»: importar actualizaciones en soporte verificado por canal separado).
#   1) con red, en la máquina de build: descarga un wheel por componente del cierre (it/requirements.txt)
#   2) construye una candidata con --wheels: los wheels y requirements.lock (con su huella) van firmados
#   3) en un espacio de red vacío (sólo loopback, sin rutas): venv nuevo, pip --no-index --require-hashes
#      desde el bundle e importa colector, almacén y retención. Sin red, cualquier conexión fallaría: que
#      termine demuestra que la instalación no la necesita.
#   4) con --oci: imagen desde el bundle extraído con docker build --network none (base fijada por digest)
#      y arranque con --network none; imprime el digest con el que se despliega.
# PYTHON debe tener instaladas las dependencias de it/requirements.txt (el build lee su cierre).
# Medir conexiones en una VM con la WAN bloqueada y contadores externos sigue siendo un paso humano.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
OCI=0; [ "${1:-}" = --oci ] && OCI=1
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

echo "[offline] 1/3 wheels del cierre (con red, máquina de build)"
"$PY" -m pip download -q --only-binary=:all: -d "$WORK/wheels" -r "$ROOT/it/requirements.txt"
ls "$WORK/wheels" | sed 's/^/[offline]   /'

echo "[offline] 2/3 candidata firmada con los wheels"
"$PY" - "$WORK/key.pem" <<'EOF'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
open(sys.argv[1], "wb").write(Ed25519PrivateKey.generate().private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
EOF
"$PY" "$ROOT/it/release.py" build --src "$ROOT" --version 0.0.0-offline --key "$WORK/key.pem" \
  --out "$WORK/dist" --wheels "$WORK/wheels" >/dev/null
mkdir "$WORK/x"
tar -xzf "$WORK/dist/winnie-it-0.0.0-offline.tar.gz" -C "$WORK/x"
BUNDLE="$WORK/x/winnie-it-0.0.0-offline"
grep -c -- '--hash=sha256:' "$BUNDLE/requirements.lock" | sed 's/^/[offline]   componentes con huella: /'

echo "[offline] 3/3 instalación en un espacio de red vacío"
if unshare -rn true 2>/dev/null; then NETLESS=(unshare -rn)
else NETLESS=(sudo -n unshare -n)        # runners que restringen los espacios de nombres sin privilegio
fi
"${NETLESS[@]}" env PY="$PY" BUNDLE="$BUNDLE" VENV="$WORK/venv" bash -euo pipefail -c '
  links="$(ip -o link | awk "!/: lo:/" | wc -l)"
  routes="$(ip route | wc -l)"
  echo "[offline]   interfaces además de loopback: $links; rutas: $routes"
  [ "$links" = 0 ] && [ "$routes" = 0 ]
  "$PY" -m venv "$VENV"
  "$VENV/bin/pip" install -q --no-index --find-links "$BUNDLE/wheels" --require-hashes -r "$BUNDLE/requirements.lock"
  cd "$BUNDLE/it"
  "$VENV/bin/python" -c "import collector, store, retention; print(\"[offline]   instalada sin red; esquema de consola\", store.CONSOLE_SCHEMA)"
'
[ "${NETLESS[0]}" = sudo ] && sudo -n chown -R "$(id -u):$(id -g)" "$WORK"
if [ "$OCI" = 1 ]; then
  echo "[offline] 4/4 imagen OCI sin red"
  docker build -q --network none -f "$BUNDLE/it/Containerfile" -t winnie-it:offline-check "$BUNDLE" >/dev/null
  docker run --rm --network none --read-only winnie-it:offline-check \
    -c "import collector, store, retention; print('[offline]   imagen arrancada sin red; esquema de consola', store.CONSOLE_SCHEMA)"
  echo "[offline]   digest: $(docker image inspect --format '{{.Id}}' winnie-it:offline-check)"
  docker image rm -f winnie-it:offline-check >/dev/null
fi
echo "[offline] OK"
