#!/usr/bin/env bash
# Build the clean 4.19 SukiSU-compatible kernelsu.ko from scratch.
#
# Inputs:
#   KH       device kheaders (default $ROOT/.tmp/ko-inspect/kheaders)
#   CLANG    aarch64-capable clang (default: clang on PATH)
#   LLD      ld.lld (default: ld.lld on PATH)
#   OBJCOPY  llvm-objcopy (default: llvm-objcopy on PATH)
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
KH=${KH:-$ROOT/.tmp/ko-inspect/kheaders}
CLANG=${CLANG:-clang}
LLD=${LLD:-ld.lld}
OBJCOPY=${OBJCOPY:-llvm-objcopy}

[ -e "$KH/include/generated/autoconf.h" ] || {
	echo "missing kheaders: $KH (extract lkm/kheaders.tar.xz first)" >&2
	exit 1
}
for t in "$CLANG" "$LLD" "$OBJCOPY"; do
	command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }
done

UTS=$(sed -n 's/.*UTS_RELEASE "\(.*\)"/\1/p' "$KH/include/generated/utsrelease.h")
echo "kheaders UTS_RELEASE: $UTS"
[ "$UTS" = "4.19.152-perf+" ] || { echo "unexpected kheaders release: $UTS" >&2; exit 1; }

RESINC=$("$CLANG" -print-resource-dir)/include
OUT=$HERE/out
rm -rf "$OUT"
mkdir -p "$OUT"

INCS=(
	"-I$HERE/include"
	"-I$HERE"
	"-I$KH/arch/arm64/include"
	"-I$KH/arch/arm64/include/generated"
	"-I$KH/include"
	"-I$KH/include/generated"
	"-I$KH/arch/arm64/include/uapi"
	"-I$KH/include/uapi"
	"-I$KH/arch/arm64/include/generated/uapi"
	"-I$KH/include/generated/uapi"
)

CFLAGS=(
	--target=aarch64-linux-gnu
	-nostdinc
	"-isystem$RESINC"
	-D__KERNEL__
	-DMODULE
	-DKBUILD_MODNAME='"kernelsu"'
	'-DMODULE_IMPORT_NS(x)='
	"-include$KH/include/linux/kconfig.h"
	"-include$KH/include/generated/autoconf.h"
	"${INCS[@]}"
	"-include$KH/include/uapi/asm-generic/errno.h"
	-O2
	-fno-strict-aliasing
	-fno-common
	-fno-builtin
	-fno-stack-protector
	-fno-pic
	-fno-PIE
	-fno-asynchronous-unwind-tables
	-fno-unwind-tables
	-fno-delete-null-pointer-checks
	-mgeneral-regs-only
	-mno-outline-atomics
	-DKSU_VERSION=30000
	-DKSU_VERSION_FULL='"v3.0.0-k419"'
	-DKSU_PACKAGE_NAME='"com.sukisu.nova"'
	-Wall -Wno-unused-parameter -Wno-unused-variable -Wno-unused-function
	-Wno-unknown-warning-option -Wno-strict-prototypes -Wno-int-conversion
	-Wno-gcc-compat -Wno-missing-prototypes -Wno-declaration-after-statement
	-Werror=implicit-function-declaration
	-Werror=incompatible-pointer-types
)

fail=0
for src in "$HERE"/src/*.c; do
	base=$(basename "$src" .c)
	if ! "$CLANG" "${CFLAGS[@]}" -c "$src" -o "$OUT/$base.o" 2>"$OUT/$base.log"; then
		echo "FAIL $src"
		head -30 "$OUT/$base.log"
		fail=$((fail + 1))
	fi
done
[ "$fail" -eq 0 ] || { echo "!! $fail file(s) failed" >&2; exit 1; }

"$LLD" -r -o "$OUT/kernelsu.debug.ko" "$OUT"/*.o
"$OBJCOPY" --strip-debug "$OUT/kernelsu.debug.ko" "$HERE/kernelsu-k419.ko"
python3 "$HERE/patch-init-reloc.py" "$HERE/kernelsu-k419.ko"
echo "built $HERE/kernelsu-k419.ko ($(wc -c < "$HERE/kernelsu-k419.ko") bytes)"
readelf -SW "$HERE/kernelsu-k419.ko" | grep -E "this_module|modinfo|versions|\.plt|\.text|symtab" || true
readelf -rW "$HERE/kernelsu-k419.ko" | sed -n '/\.rela\.gnu\.linkonce\.this_module/,/^$/p'

bash "$HERE/check-exports.sh" "$HERE/kernelsu-k419.ko"
