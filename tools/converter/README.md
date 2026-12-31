# Peakarium converter (v0)

Build-time converter: turns an Android arm64-v8a ELF shared object into a
Mach-O dylib container that `dyld` can map on iOS. It runs on the build machine
(macOS or Linux), never on the iPhone.

Status: milestone 1, step 1. Converter v0 rewrites thread-pointer accesses and
syscalls, detects and refuses `x18` uses, and writes the container. The loader
that consumes the container does not exist yet, so the output cannot run on
the iPhone at this step.

## Build and test

Requires a C++20 compiler (`clang++` from the Xcode Command Line Tools on
macOS, `g++` or `clang++` on Linux) and `make`.

```sh
make -C tools/converter
make -C tools/converter test
```

The tests use three prebuilt AArch64 fixtures: `tests/fixtures/libprobe.so`
and `tests/fixtures/libprobe_stripped.so` (source `tests/fixtures/probe.c`),
plus `tests/fixtures/libprobe_x18.so` (source `tests/fixtures/x18.s`, refused
for its four x18 uses). Regeneration script `tests/fixtures/make-fixtures.sh`
needs clang/ld.lld/llvm-objcopy. The tests also build synthetic ELF files.

## Usage

```sh
tools/converter/build/peakarium-converter check path/to/libfoo.so
tools/converter/build/peakarium-converter convert path/to/libfoo.so -o out.dylib
tools/converter/build/peakarium-converter check path/to/libfoo.so --json
```

`check` prints the analysis report. `convert` also writes the container. Exit
code 0 means no refusal; 2 means refused or invalid input (the report lists
every reason at once); 64 means bad usage.

## What v0 rewrites

Function ranges come from `.eh_frame` FDEs, `.symtab` and `.dynsym` `STT_FUNC`
entries (merged). Inside them:

- `mrs xN, TPIDR_EL0` becomes an island that reads the guest thread pointer
  from the Darwin TSD array, slot 6 (offset 48 from `TPIDRRO_EL0` with the low
  three bits cleared). `mrs xzr, TPIDR_EL0` becomes a `nop`.
- `msr TPIDR_EL0, xN` becomes an island that stores the guest thread pointer
  in the same slot, preserving x16/x17.
- `svc #0` becomes an island that calls the syscall helper through the pointer
  in the `__PEAKARIUM_DATA` slot. It preserves x16, LR (x30) and the guest
  Linux syscall registers; the result or `-errno` comes back in x0.

Each site is replaced in place by a branch to an island; the island branches
back to the instruction after the site. Nothing else moves, so PC-relative
references in the function stay valid.

## What v0 refuses

- non-ELF, non-64-bit, big-endian, non-`ET_DYN`, non-AArch64 input;
- missing program or section headers, `PT_LOAD` outside the file, no
  file-backed executable segment;
- guest segments that overlap after 16 KiB page alignment;
- text relocations (`.rela*`/`.rel*` targeting executable memory, `DT_TEXTREL`,
  `DF_TEXTREL`);
- ELF segments that are both writable and executable (W^X);
- malformed `.eh_frame` or symbol tables, no function ranges, unaligned
  ranges;
- `svc` with a non-zero immediate;
- any use of `x18` as a general-purpose register in baseline A64 code, with
  the use count and the address of the first one (detection only; rewriting is
  not implemented yet);
- SVE/SME instruction words, with the count and the address of the first one
  (the iPhone 11 A13 does not implement SVE/SME);
- a site, island or syscall slot out of branch range (±128 MiB).

## Not in v0 yet

- `x18` rewriting. Baseline A64 uses of `x18` are detected and refused, so
  such code is never converted silently, but no island pass exists yet. SVE
  and SME encodings are not decoded; any SVE/SME instruction is refused
  instead (the iPhone 11 A13 does not implement them), which also stops
  SVE/SME code that uses `x18`. Instructions with fixed fields that hold 18
  are not uses; non-canonical encodings may still be refused.
- Exact instruction/data separation inside a function: ranges are scanned word
  by word, so literal pools or inline data inside a function range that happen
  to decode as a rewritten instruction would be rewritten, and a data word
  that decodes as an `x18` use or an SVE/SME instruction would be refused
  (false refusal, never a false conversion).
- Applying guest relocations; the loader owns them and touches data only.
- The loader and the syscall helper that fills the syscall slot at run time.
- Integration with the Python `peakarium` CLI (`peakarium build`).

Container layout: [`docs/container-format.md`](../../docs/container-format.md).
