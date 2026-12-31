#!/bin/sh
# Rebuilds the binary fixtures used by the converter tests.
# Requires clang, ld.lld and llvm-objcopy targeting AArch64 (LLVM 18+).
set -eu
cd "$(dirname "$0")"
clang --target=aarch64-linux-gnu -O2 -fPIC -ffreestanding -funwind-tables \
    -c probe.c -o /tmp/peakarium-probe.o
ld.lld -shared -soname libprobe.so -o libprobe.so /tmp/peakarium-probe.o
llvm-objcopy --strip-all libprobe.so libprobe_stripped.so
rm -f /tmp/peakarium-probe.o
