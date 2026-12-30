#!/usr/bin/env bash
# Local on-device build using Termux clang + the Android NDK sysroot.
# The NDK's prebuilt clang is x86_64 and cannot run on aarch64 Android, so
# use the native clang with the NDK's headers/libraries instead.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
NDK=${NDK:-$(ls -d "$HOME"/Android/Sdk/ndk/* 2>/dev/null | tail -1)}
[ -n "$NDK" ] || { echo "no NDK found under $HOME/Android/Sdk/ndk" >&2; exit 1; }
SYS=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot
LIB=$(dirname "$(find "$NDK/toolchains/llvm/prebuilt" -name libunwind.a -path '*/linux/aarch64/*' | head -1)")

[ -d "$SYS" ] || { echo "NDK sysroot not found: $SYS" >&2; exit 1; }

cd "$HERE"
clang --target=aarch64-linux-android35 --sysroot="$SYS" \
  -I"$SYS/usr/include" -I"$SYS/usr/include/aarch64-linux-android" -L"$LIB" \
  -O2 -Wall -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
  -Isrc/core -Isrc/devices -DTARGET_CONFIG_H='"target.h"' \
  -fPIE -pie -pthread \
  src/core/main.c src/core/util.c src/core/slide.c src/core/fops.c \
  src/core/pipe_physrw.c src/core/root.c src/core/miniadb.c src/core/umh_root.c \
  -o ghostlock
readelf -h ghostlock | grep -E 'Type:|Machine:'
ls -lh ghostlock

bash lkm/ksu419/build.sh
