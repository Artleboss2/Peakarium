# Container format (v0)

Status: implemented by `tools/converter` (milestone 1, step 1). The loader
that maps the container and fills the syscall slot comes next; this file is
the contract between the converter and the loader.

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

## Site rewrites and islands

A rewritten site becomes `B island` in place. Every island ends with
`B site+4`, so execution resumes at the instruction after the site. Nothing
else moves: PC-relative literals, ADRP pages and branches inside the function
stay valid.

| Original instruction | Island |
| --- | --- |
| `mrs xN, TPIDR_EL0` (N != 31) | `mrs xN, TPIDRRO_EL0` ; `and xN, xN, #~7` ; `ldr xN, [xN, #48]` ; `b site+4` |
| `mrs xzr, TPIDR_EL0` | site becomes `nop`, no island |
| `msr TPIDR_EL0, xN` | `stp x16, x17, [sp, #-16]!` ; `mov x16, xN` ; `mrs x17, TPIDRRO_EL0` ; `and x17, x17, #~7` ; `str x16, [x17, #48]` ; `ldp x16, x17, [sp], #16` ; `b site+4` |
| `svc #0` | `stp x16, x30, [sp, #-16]!` ; `adrp x16, slot page` ; `ldr x16, [x16, #slot offset]` ; `blr x16` ; `ldp x16, x30, [sp], #16` ; `b site+4` |

Islands are 16, 28 or 24 bytes long (4, 7 or 6 instructions). They are packed
in site order in `__PEAKARIUM_TEXT`. The site branch and the branch back are
`B` instructions with a ±128 MiB range; the converter refuses a site when the
range does not fit.

Why offset 48: on Darwin arm64, `TPIDRRO_EL0` with its low three bits cleared
points to the TSD array. Slots 0..8 are reserved; slot 6 (offset 48) is left
unused by libSystem (reserved for Windows/WINE compatibility in Apple's
headers). Peakarium's runtime owns slot 6 for the guest thread pointer. The
`and #~7` matches older XNU, which stored the CPU number in the low bits; the
array is 16-byte aligned on newer systems, so the mask is harmless there.

Syscall helper contract: the island calls it with `blr x16`. It receives the
guest Linux syscall registers unchanged (`x8` number, `x0..x5` arguments) and
returns the result or `-errno` in `x0`. It must preserve every other register
(`x1..x29`, SIMD) and the condition flags, as the Linux syscall ABI does. The
island saves x16 and LR (x30) because `blr` overwrites x30, and it does not
touch the flags.

The runtime also owns the guest thread pointer slot: it initializes TSD slot
6 for every thread that runs guest code and keeps the value across thread
creation.

## Not covered yet

- `x18` uses are detected and refused in v0, not rewritten yet: any baseline
  A64 instruction that names `x18` in a general-purpose register field makes
  the converter refuse the library (reason gives the count and the first
  address), and no container is written. SVE and SME encodings are not
  decoded; any instruction in those encoding spaces is refused because the
  iPhone 11 A13 does not implement SVE/SME, which also stops SVE/SME code
  that uses `x18`. The word-level scan can also refuse a literal-pool word
  that happens to decode as an `x18` use or an SVE/SME instruction.
- Guest relocations are not applied by the converter; the loader applies them
  to data pages only.
- The container is unsigned; the milestone 1 signing gate decides how it is
  signed (Sideloadly re-signing or another packaging form).
