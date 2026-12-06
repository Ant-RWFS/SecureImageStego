#!/bin/sh

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

PY=${PY:-"$ROOT/venv/bin/python"}
if [ ! -x "$PY" ]; then
    PY=${PYTHON:-python3}
fi

cd "$ROOT"

echo "[setup] root  : $ROOT"
echo "[setup] python: $PY"

"$PY" -m PyInstaller --noconfirm --clean \
    --workpath "$ROOT/.pyi/build" \
    --distpath "$ROOT/dist" \
    "$ROOT/tools/SecureImageStego.spec"

chmod +x "$ROOT/dist/SecureImageStego/SecureImageStego"

echo
echo "[setup] done: $ROOT/dist/SecureImageStego/SecureImageStego"
echo "[setup] self-check:"
echo "  \"$ROOT/dist/SecureImageStego/SecureImageStego\" --selftest"
