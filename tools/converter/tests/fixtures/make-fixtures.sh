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
clang --target=aarch64-linux-gnu -c x18.s -o /tmp/peakarium-x18.o
ld.lld -shared -z max-page-size=0x4000 -soname libprobe_x18.so -o libprobe_x18.so /tmp/peakarium-x18.o
rm -f /tmp/peakarium-x18.o
