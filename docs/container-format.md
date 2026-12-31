# Container format (v0)

Status: implemented by `tools/converter` (milestone 1, step 1). The loader
that maps the container, sets up the per-thread block and fills the syscall
slot comes next; this file is the contract between the converter and the
loader.

<p align="center">
  <img src="images/container-layout.svg" alt="Mach-O container layout on 16 KiB pages: TEXT, guest segments, PEAKARIUM_TEXT islands, PEAKARIUM_DATA metadata, LINKEDIT, and the per-thread block" width="100%">
</p>

## Mach-O dylib

A converter v0 output is a 64-bit little-endian Mach-O dylib (`MH_DYLIB`) for
arm64, built from one Android AArch64 `ET_DYN` shared object.

Load commands, in order:

1. `LC_SEGMENT_64` for every segment in the table below (no sections);
2. `LC_ID_DYLIB`: `@rpath/Peakarium-<16 hex digits>.dylib`, version 1.0.0;
3. `LC_LOAD_DYLIB`: `/usr/lib/libSystem.B.dylib`, version 1.0.0;
4. `LC_UUID`: 16 bytes derived deterministically from the input ELF bytes;
5. `LC_BUILD_VERSION`: platform iOS, minos 26.0, sdk 27.0, no tools;
6. `LC_SYMTAB` with zero entries.

Header flags: `MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL`. The Mach-O header and
the load commands share a 16 KiB `__TEXT` page (0..0x4000) with zero padding,
so signing tools have room for `LC_CODE_SIGNATURE`.

## Segments

Every segment has `vmaddr == fileoff`. Pages are 16 KiB (`0x4000`).

| Segment | Address | Protection | Contents |
| --- | --- | --- | --- |
| `__TEXT` | 0..0x4000 | r-x | Mach-O header, load commands, zero padding |
| `__GUEST_0..n` | 0x4000 + page_down(guest vaddr) | from ELF `p_flags` | one per ELF `PT_LOAD`, ascending guest vaddr |
| `__PEAKARIUM_TEXT` | after the last guest segment | r-x | islands for rewritten sites (omitted when empty) |
| `__PEAKARIUM_DATA` | after `__PEAKARIUM_TEXT` | rw | metadata header, guest descriptors, syscall slot |
| `__LINKEDIT` | after `__PEAKARIUM_DATA` | r-- | 16 KiB of zeros reserved for the code signature |

Guest virtual address `V` maps to container address `V + 0x4000`; at run time
the guest bias is `image_base + 0x4000`. Guest segments copy the ELF `PT_LOAD`
file bytes at their original offsets; gaps and `.bss` stay zero. Segments that
would share a 16 KiB page are refused, and so are ELF segments that are both
writable and executable (W^X is a hard rule).

## Metadata in `__PEAKARIUM_DATA`

The header starts at the first byte of `__PEAKARIUM_DATA`. All fields are
little-endian.

<p align="center">
  <img src="images/container-metadata.svg" alt="PKRMACH1 header fields, N guest descriptors, padding and syscall slot, with the 32-byte descriptor layout" width="100%">
</p>

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `PKRMACH1` |
| 8 | 4 | version, `1` |
| 12 | 4 | guest descriptor count `N` |
| 16 | 8 | guest bias offset, `0x4000` |
| 24 | 8 | container address of the syscall slot |
| 32 | 32*N | guest descriptors |
| align8(32 + 32*N) | 8 | syscall slot (zero in the file) |

Guest descriptor, 32 bytes: `guest_vaddr` (u64, ELF `p_vaddr`), `guest_memsz`
(u64, ELF `p_memsz`), `elf_flags` (u32, ELF `p_flags`: 1=X, 2=W, 4=R),
reserved (u32, zero), `container_vmaddr` (u64, `0x4000 +
page_down(guest_vaddr)`).

Before any guest code runs, the loader writes the absolute address of its
syscall helper into the 8-byte syscall slot (`image_base + slot address`).

## Per-thread block and TSD slot 6

On Darwin arm64, `TPIDRRO_EL0` with its low three bits cleared points to the
TSD array. Slots 0..8 are reserved; slot 6 (offset 48) is left unused by
libSystem (reserved for Windows/WINE compatibility in Apple's headers).
Peakarium's runtime owns slot 6. Slot 6 holds a **pointer to a per-thread
block**, not the guest thread pointer itself.

The runtime allocates one block per thread that runs guest code, 16-byte
aligned and at least 1024 bytes, stores its address in TSD slot 6, and
initializes the block before running guest code:

| Block offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | guest thread pointer (Linux `TPIDR_EL0`), initially 0 |
| 8 | 8 | guest `x18`, initially 0 |
| 16 | 8 | save stack top, initially `block + 1024` |
| 24 | 1000 | save area (big `x18` islands grow down from offset 16) |

The guest `x18` is not kept in the Apple-reserved `x18` register: islands load
it from offset 8 before an instruction and store it back after. The save stack
top is updated by big `x18` islands (`sub`/`add` 32 per active island) so nested
uses on the same thread do not collide. The runtime carries these blocks across
thread creation; the loader sets TSD slot 6 for every guest thread.

## Site rewrites and islands

A rewritten site becomes `B island` in place. Unless noted, every island ends
with `B site+4`, so execution resumes at the instruction after the site.
Nothing else moves: PC-relative literals, ADRP pages and branches inside the
function stay valid (PC-relative `x18` instructions rebuild their own target
inside their island).

<p align="center">
  <img src="images/x18-islands.svg" alt="Site to island and back flow, per-thread block, and x18 island variants" width="100%">
</p>

| Original instruction | Island |
| --- | --- |
| `mrs xN, TPIDR_EL0` (N != 18, 31) | `mrs xN, TPIDRRO_EL0` ; `and xN, xN, #~7` ; `ldr xN, [xN, #48]` ; `ldr xN, [xN, #0]` ; `b site+4` |
| `mrs xzr, TPIDR_EL0` | site becomes `nop`, no island |
| `msr TPIDR_EL0, xN` (N != 18) | `stp x16, x17, [sp, #-16]!` ; `mov x16, xN` ; `mrs x17, TPIDRRO_EL0` ; `and x17, x17, #~7` ; `ldr x17, [x17, #48]` ; `str x16, [x17, #0]` ; `ldp x16, x17, [sp], #16` ; `b site+4` |
| `mrs x18, TPIDR_EL0` | `stp x16, x17, [sp, #-16]!` ; `mrs x16, TPIDRRO_EL0` ; `and x16, x16, #~7` ; `ldr x16, [x16, #48]` ; `ldr x17, [x16, #0]` ; `str x17, [x16, #8]` ; `ldp x16, x17, [sp], #16` ; `b site+4` |
| `msr TPIDR_EL0, x18` | `stp x16, x17, [sp, #-16]!` ; `mrs x16, TPIDRRO_EL0` ; `and x16, x16, #~7` ; `ldr x16, [x16, #48]` ; `ldr x17, [x16, #8]` ; `str x17, [x16, #0]` ; `ldp x16, x17, [sp], #16` ; `b site+4` |
| `svc #0` | `stp x16, x30, [sp, #-16]!` ; `adrp x16, slot page` ; `ldr x16, [x16, #slot offset]` ; `blr x16` ; `ldp x16, x30, [sp], #16` ; `b site+4` |
| `adr`/`adrp` with `x18` destination | PC-relative small island (9 instructions, 36 bytes; below) |
| any other baseline A64 `x18` use with no GPR field 31 | small `x18` island (9 instructions, 36 bytes; below) |
| `ldr` literal with `x18` destination | literal `x18` island (14 instructions, 56 bytes; below) |
| any other baseline A64 `x18` use with a GPR field 31 | big `x18` island (22 instructions, 88 bytes; below) |
| `cbz`/`cbnz`/`tbz`/`tbnz` testing `x18` | conditional `x18` island (10 instructions, 40 bytes; below) |

Islands are 20, 32, 24, 36, 56, 88 or 40 bytes long (5, 8, 6, 9, 14, 22 or 10
instructions). They are packed in site order in `__PEAKARIUM_TEXT`. The site
branch and each returned branch are `B` instructions with a ±128 MiB range;
the converter refuses a site when the range does not fit.

### Small and big `x18` islands

Scratch registers `B`/`V` (small and literal) and `A`/`B`/`V` (big) are chosen
from `x16, x17, x15, ..., x0`, skipping `x18`, `x31` and every GPR field value
of the rewritten instruction. In the instruction encoding, every GPR field
that holds `x18` is replaced by `V`; all other bits stay identical.

Small island (instruction has no GPR field equal to 31; it cannot touch SP):

`stp B, V, [sp, #-16]!` ; `mrs B, TPIDRRO_EL0` ; `and B, B, #~7` ;
`ldr B, [B, #48]` ; `ldr V, [B, #8]` ; *rewritten instruction* ;
`str V, [B, #8]` ; `ldp B, V, [sp], #16` ; `b site+4`

### PC-relative `x18` islands

`adr`/`adrp` with `x18` destination use a 9-instruction small-format island
(the destination overwrites `x18`, so the guest value is not loaded):

`stp B, V, [sp, #-16]!` ; `mrs B, TPIDRRO_EL0` ; `and B, B, #~7` ;
`ldr B, [B, #48]` ; `adrp V, target page` ; `add V, V, #target page offset` ;
`str V, [B, #8]` ; `ldp B, V, [sp], #16` ; `b site+4`

The target is the original guest target shifted by `0x4000` into the
container (`adrp` target page plus its 12-bit offset; the offset is 0 for
`adrp`).

`ldr` literal with `x18` destination uses a 14-instruction (56-byte) island:

`stp B, V, [sp, #-16]!` ; `mrs B, TPIDRRO_EL0` ; `and B, B, #~7` ;
`ldr B, [B, #48]` ; `ldr V, [B, #8]` ; `adrp B, target page` ;
`add B, B, #target page offset` ; `ldr/ldr w/ldrsw V, [B]` ;
`mrs B, TPIDRRO_EL0` ; `and B, B, #~7` ; `ldr B, [B, #48]` ;
`str V, [B, #8]` ; `ldp B, V, [sp], #16` ; `b site+4`

The indirect load matches the original literal opcode width (`ldr w` for a
32-bit destination, `ldr` for 64-bit, `ldrsw` for sign-extending 32-bit).
The block pointer is reloaded from TSD slot 6 after the load because `B` held
the literal address. This rebuilds the target with `adrp`+`add` instead of
relocating the ±1 MiB literal immediate, so large guest images convert too.

Big island (instruction has a GPR field equal to 31, which may mean SP or
XZR). It needs the guest SP unchanged while the instruction runs:

`stp A, B, [sp, #-512]!` ; `mrs A, TPIDRRO_EL0` ; `and A, A, #~7` ;
`ldr A, [A, #48]` ; `ldr B, [A, #16]` ; `sub B, B, #32` ; `str B, [A, #16]` ;
`str V, [B, #16]` ; `ldr V, [sp, #0]` ; `str V, [B, #0]` ;
`ldr V, [sp, #8]` ; `str V, [B, #8]` ; `add sp, sp, #512` ;
`ldr V, [A, #8]` ; *rewritten instruction* ; `str V, [A, #8]` ;
`add V, B, #32` ; `str V, [A, #16]` ; `ldr V, [B, #16]` ;
`ldr A, [B, #0]` ; `ldr B, [B, #8]` ; `b site+4`

The 32-byte block chunk holds the original `A`, `B`, `V` values; the block save
top is restored before the branch back. The setup temporarily writes 16 bytes
at `SP - 512`; the AArch64 ABI has no red zone, so normal code does not rely on
memory below SP. Note that `ldr`/`stp` with a 31 field uses big islands even
when the encoding means XZR (for example `mov x0, x18`), which is correct but
uses more bytes.

### Conditional `x18` branch island

For `cbz`, `cbnz`, `tbz` and `tbnz` testing `x18`, with scratch `B`/`V`:

`stp B, V, [sp, #-16]!` ; `mrs B, TPIDRRO_EL0` ; `and B, B, #~7` ;
`ldr B, [B, #48]` ; `ldr V, [B, #8]` ; *same branch testing V, local offset
+12* ; `ldp B, V, [sp], #16` ; `b site+4` ; `ldp B, V, [sp], #16` ;
`b target+0x4000`

The rewritten branch keeps its condition, width and bit number, replaces `Rt`
with `V`, and branches to the second restore stub 12 bytes later when taken.
Both paths restore `B` and `V` and the SP; the taken path then branches to the
guest target (the converter checks that the guest target is inside the
container and in `B` range of the island). No flags are modified by the
island.

Why offset 48: on Darwin arm64, `TPIDRRO_EL0` with its low three bits cleared
points to the TSD array. Slots 0..8 are reserved; slot 6 (offset 48) is left
unused by libSystem. Peakarium's runtime owns slot 6 for the per-thread block
pointer. The `and #~7` matches older XNU, which stored the CPU number in the
low bits; the array is 16-byte aligned on newer systems, so the mask is
harmless there.

Syscall helper contract: the island calls it with `blr x16`. It receives the
guest Linux syscall registers unchanged (`x8` number, `x0..x5` arguments) and
returns the result or `-errno` in `x0`. It must preserve every other register
(`x1..x29`, SIMD) and the condition flags, as the Linux syscall ABI does. The
island saves x16 and LR (x30) because `blr` overwrites x30, and it does not
touch the flags.

## Not covered yet

- `x18` uses in control-flow branch instructions (`br`/`blr`/`ret`/`braa`...,
  compare-and-branch register forms), instructions with implicit register pairs
  or lists (`casp`, `rcwcasp`, `st64b`/`ld64b`/`st64bv`/`st64bv0` whose
  eight-register block covers `x18`, `sysp`/`mrrs`/`msrr` pairs covering
  `x18`) and `TPIDRRO_EL0` accesses through `x18` are refused with count and
  first address; no container is written for them. SVE and SME encodings are
  not decoded; any instruction in those encoding spaces is refused because the
  iPhone 11 A13 does not implement SVE/SME, which also stops SVE/SME code that
  uses `x18`. The word-level scan can also patch a literal-pool word that
  happens to decode as a rewritten instruction, or refuse a data word that
  decodes as an `x18` use or an SVE/SME instruction; it does not separate data
  from instructions inside a function range.
- Guest relocations are not applied by the converter; the loader applies them
  to data pages only.
- The container is unsigned; the milestone 1 signing gate decides how it is
  signed (Sideloadly re-signing or another packaging form).
