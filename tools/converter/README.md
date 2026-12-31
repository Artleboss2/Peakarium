# Peakarium converter (v0)

Build-time converter: turns an Android arm64-v8a ELF shared object into a
Mach-O dylib container that `dyld` can map on iOS. It runs on the build machine
(macOS or Linux), never on the iPhone.

Status: milestone 1, step 1. Converter v0 rewrites thread-pointer accesses,
syscalls and baseline A64 `x18` uses, refuses the uses it cannot rewrite and
SVE/SME instructions, and writes the container. The portable loader v0 core
(`engine/loader`) parses the container metadata and links guest images on the
build machine; the iOS integration that maps containers with dyld and runs
them on the iPhone does not exist yet, so the output cannot run on the iPhone
at this step.

## Pipeline at a glance

<p align="center">
  <img src="../../docs/images/converter-pipeline.svg" alt="Converter pipeline: ELF input, analyze, rewrite, lay out, Mach-O output, with check and convert modes" width="100%">
</p>

`libfoo.so → analyze → rewrite → lay out → out.dylib`

`check` runs the analysis and the layout preflight; `convert` also writes the
container. Anything unsupported is refused with every reason listed at once.

## Build and test

Requires a C++20 compiler (`clang++` from the Xcode Command Line Tools on
macOS, `g++` or `clang++` on Linux) and `make`.

```sh
make -C tools/converter
make -C tools/converter test
```

The tests use three prebuilt AArch64 fixtures: `tests/fixtures/libprobe.so`
and `tests/fixtures/libprobe_stripped.so` (source `tests/fixtures/probe.c`),
plus `tests/fixtures/libprobe_x18.so` (source `tests/fixtures/x18.s`, four
`x18` uses rewritten to small and big islands). Regeneration script
`tests/fixtures/make-fixtures.sh` needs clang/ld.lld/llvm-objcopy. The tests
also build synthetic ELF files.

## Usage

```sh
tools/converter/build/peakarium-converter check path/to/libfoo.so
tools/converter/build/peakarium-converter convert path/to/libfoo.so -o out.dylib
tools/converter/build/peakarium-converter check path/to/libfoo.so --json
```

`check` prints the analysis report and runs the same container layout
preflight as `convert`. `convert` also writes the container. Exit code 0
means convertible; 2 means refused, invalid input or a layout error (the report
lists every reason and any build error; JSON includes an `error` field even
when conversion fails); 64 means bad usage.

## What v0 rewrites

Function ranges come from `.eh_frame` FDEs, `.symtab` and `.dynsym` `STT_FUNC`
entries (merged). Inside them:

- `mrs xN, TPIDR_EL0` reads the guest thread pointer from the per-thread block:
  Darwin TSD slot 6 (offset 48 from `TPIDRRO_EL0` with the low three bits
  cleared) holds the block pointer, and the guest TP is at offset 0 of the
  block. `mrs xzr, TPIDR_EL0` becomes a `nop`.
- `msr TPIDR_EL0, xN` stores the guest thread pointer in the same block,
  preserving x16/x17.
- `mrs x18, TPIDR_EL0` and `msr TPIDR_EL0, x18` use combined islands that move
  the value between the guest thread pointer (block offset 0) and the guest
  `x18` slot (block offset 8), preserving x16/x17.
- `svc #0` becomes an island that calls the syscall helper through the pointer
  in the `__PEAKARIUM_DATA` slot. It preserves x16, LR (x30) and the guest
  Linux syscall registers; the result or `-errno` comes back in x0.
- Baseline A64 instructions that name `x18` as a general-purpose register are
  rewritten:
  - small island (no GPR field equals 31): saves two scratch registers, loads
    the block pointer from TSD slot 6 and the guest `x18` from block offset 8,
    runs the instruction with every `x18` GPR field replaced by the value
    scratch register, stores it back to block offset 8, restores the scratch
    registers and branches back;
  - big island (some GPR field equals 31, covering SP and XZR): saves three
    scratch registers (16 bytes at SP - 512) and copies them to a 32-byte chunk
    of the block save area (block offset 16 is the save stack top), restores
    the guest SP, loads the guest `x18`, runs the rewritten instruction with
    the original SP and flags, stores the guest `x18`, releases the block chunk,
    restores the scratch registers and branches back;
  - conditional branch (`cbz`/`cbnz`/`tbz`/`tbnz`) with `x18`: loads the guest
    `x18`, runs the same conditional branch against the value scratch with a
    local taken stub, and each path restores the scratch registers before
    branching to the guest target or back after the site;
  - `adr`/`adrp` with `x18` destination: a 9-instruction island builds the
    same target with `adrp` plus `add` into the value scratch and stores it to
    the guest `x18` slot (the target is rebuilt, not limited by the original
    ±1 MiB immediate);
  - `ldr` literal with `x18` destination: a 14-instruction (56-byte) island
    loads the guest `x18`, builds the literal target with `adrp` plus `add`,
    performs the matching `ldr`/`ldr w`/`ldrsw` through the block scratch as
    base, and stores the loaded value to the guest `x18` slot.

Scratch registers are picked deterministically from `x16, x17, x15, ..., x0`,
skipping `x18` and every GPR field value of the instruction.

Each site is replaced in place by a branch to an island; the island branches
back to the instruction after the site (or to the guest target for a rewritten
conditional branch). Nothing else in the function moves, so other PC-relative
references stay valid; PC-relative `x18` sites rebuild their target inside the
island.

### x18 islands at a glance

<p align="center">
  <img src="../../docs/images/x18-islands.svg" alt="x18 site, signed island and per-thread block, with the five island variants and sizes" width="100%">
</p>

A guest `x18` site branches to its island in `__PEAKARIUM_TEXT`; the island
loads and stores the guest value in the per-thread block and returns to
`site + 4`. The block lives in TSD slot 6 and holds guest TP at `+0`, guest
`x18` at `+8`, the save stack top at `+16`, then the save area.

## Container layout

<p align="center">
  <img src="../../docs/images/container-layout.svg" alt="Mach-O dylib container layout with __TEXT, __GUEST, __PEAKARIUM_TEXT, __PEAKARIUM_DATA and __LINKEDIT" width="100%">
</p>

Container segments on 16 KiB pages: `__TEXT` holds the Mach-O header, guest
segments follow with `container = guest + 0x4000`, then the converter's RX
island segment and RW metadata, then `__LINKEDIT`. Exact offsets and fields:
[`docs/container-format.md`](../../docs/container-format.md).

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
- `x18` uses that are not rewritten yet, with count and first address per
  category: control-flow branch instructions (`br`/`blr`/`ret`/`braa`... and
  compare-and-branch register forms), instructions with implicit register
  pairs or lists (`casp`, `rcwcasp`, `st64b`/`ld64b`/`st64bv`/`st64bv0` whose
  eight-register block covers `x18`, `sysp`/`mrrs`/`msrr` pairs covering
  `x18`), and `TPIDRRO_EL0` accesses through `x18`;
- SVE/SME instruction words, with the count and the address of the first one
  (the iPhone 11 A13 does not implement SVE/SME);
- a site, island or syscall slot out of branch range (±128 MiB), or a
  PC-relative target that cannot be reached by `adrp` (the container is
  capped at 2 GiB, so this is only a safety check);
- a conditional `x18` branch target outside executable guest memory or out of
  branch range.

## Not in v0 yet

- `x18` uses in control-flow branch instructions, implicit pair/list/system
  pair instructions and `TPIDRRO_EL0` accesses are refused. SVE and SME
  encodings are not decoded; any SVE/SME instruction is refused instead (the
  iPhone 11 A13 does not implement them), which also stops SVE/SME code that
  uses `x18`. Instructions with fixed fields that hold 18 are not uses;
  non-canonical encodings may still be refused.
- Exact instruction/data separation inside a function: ranges are scanned word
  by word, so a literal pool or inline data inside a function range that
  happens to decode as a rewritten instruction (x18, TP or `svc`) is rewritten
  too, and a data word that decodes as a refused x18 or SVE/SME form causes a
  false refusal. Until data separation exists, only scan functions that do not
  contain embedded literal pools or data.
- Applying guest relocations; the loader owns them and touches data only.
- The iOS integration that maps each container with dyld, stores the
  per-thread block pointer in TSD slot 6, and installs the syscall helper
  that fills the syscall slot at run time. The portable loader core
  (`engine/loader`) parses the metadata and owns the block layout; the
  syscall layer core (`engine/syscall`) answers Linux syscalls.
- APS2 packed relocations are decoded by loader v0 from
  `DT_ANDROID_RELA`/`DT_ANDROID_RELASZ` (Android `REL` and Android `RELR`
  tags are refused).
- Running converted code on an iPhone 11 (`peakarium build` exists on the
  build machine; the runtime is not wired into the shell yet).

Container layout: [`docs/container-format.md`](../../docs/container-format.md).
