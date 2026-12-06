#!/bin/sh

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/src/Proccess/Crypto"
OUT="$ROOT/build/crypto"
CC=${CC:-gcc}

fail() { printf '[error] %s\n' "$*" >&2; exit 1; }

command -v "$CC" >/dev/null 2>&1 || fail "compiler not found: $CC"

TARGET=$("$CC" -dumpmachine)
case "$TARGET" in
    x86_64*) ;;
    *) fail "expected an x86_64 target, got: $TARGET" ;;
esac

CFLAGS="-O2 -fPIC -maes -mpclmul -msse4.1 -Wall"

LDFLAGS="-shared -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now"

mkdir -p "$OUT/aes/dll" "$OUT/sha3/dll"

echo "[1/5] libaes.so"
"$CC" $CFLAGS $LDFLAGS -Wl,-soname,libaes.so \
    -o "$OUT/aes/dll/libaes.so" "$SRC/AES/AES.c"

build_mode() {
    _dir=$1
    _file=$2
    _name=$3
    _step=$4
    echo "[$_step/5] lib$_name.so"
    "$CC" $CFLAGS $LDFLAGS \
        -Wl,-soname,"lib$_name.so" -Wl,-rpath,'$ORIGIN' \
        -o "$OUT/aes/dll/lib$_name.so" "$SRC/AES/$_dir/$_file" \
        -L"$OUT/aes/dll" -laes
}

build_mode CTR AES_CTR.c ctr 2
build_mode CBC AES_CBC.c cbc 3
build_mode GCM AES_GCM.c gcm 4

echo "[5/5] libsha3.so"
"$CC" $CFLAGS $LDFLAGS -Wl,-soname,libsha3.so \
    -o "$OUT/sha3/dll/libsha3.so" "$SRC/SHA3/SHA3.c"

echo
echo "Done.  CC=$CC  target=$TARGET"
ls -l "$OUT/aes/dll" "$OUT/sha3/dll"
echo
echo "Runtime dependency check (RUNPATH must contain \$ORIGIN):"
echo "  readelf -d \"$OUT/aes/dll/libgcm.so\" | grep -E 'NEEDED|RUNPATH'"
echo
echo "Verify with:"
echo "  python3 Test.py --dll-root build/crypto -v"