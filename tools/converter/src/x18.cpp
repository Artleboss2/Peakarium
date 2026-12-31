// SPDX-License-Identifier: GPL-2.0-or-later
#include "a64.hpp"

// Decodes baseline A64 instructions enough to tell whether they name x18 in a
// general-purpose register field. Masks and values follow the A64 encoding
// tables (bits 28:25 select the instruction group).

namespace peakarium::a64 {
namespace {

constexpr unsigned kX18 = 18;

bool matches(uint32_t word, uint32_t mask, uint32_t value) {
    return (word & mask) == value;
}

bool reg_is_x18(uint32_t word, unsigned lsb) {
    return ((word >> lsb) & 0x1Fu) == kX18;
}

unsigned bits(uint32_t word, unsigned lsb, unsigned width) {
    return (word >> lsb) & ((1u << width) - 1u);
}

// Data Processing -- Immediate (bits 28:25 = 100x).
bool uses_x18_dp_imm(uint32_t word) {
    // PC-rel. addressing: ADR, ADRP (Rd).
    if (matches(word, 0x1F000000u, 0x10000000u)) return reg_is_x18(word, 0);
    // Add/subtract (immediate), with tags, min/max (immediate): Rn, Rd.
    if (matches(word, 0x1F000000u, 0x11000000u)) {
        return reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Logical (immediate): Rn, Rd.
    if (matches(word, 0x1F800000u, 0x12000000u)) {
        return reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Move wide (immediate): Rd.
    if (matches(word, 0x1F800000u, 0x12800000u)) return reg_is_x18(word, 0);
    // Bitfield: Rn, Rd.
    if (matches(word, 0x1F800000u, 0x13000000u)) {
        return reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Extract: Rm, Rn, Rd.
    if (matches(word, 0x1F800000u, 0x13800000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Data-processing (1 source immediate): Rd.
    if (matches(word, 0x7F800000u, 0x73800000u)) return reg_is_x18(word, 0);
    return false;
}

// Branches, Exception Generating and System instructions (bits 28:25 = 101x).
bool uses_x18_branch_or_system(uint32_t word) {
    // Unconditional branch (register): Rn is the target. For the PAuth
    // register-modifier forms bits 4:0 are the modifier register; other
    // forms fix bits 4:0 to 00000 or 11111.
    if (matches(word, 0xFE000000u, 0xD6000000u)) {
        return reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Compare and branch (immediate), test and branch (immediate): Rt.
    if (matches(word, 0x7E000000u, 0x34000000u) ||
        matches(word, 0x7E000000u, 0x36000000u)) {
        return reg_is_x18(word, 0);
    }
    // Compare bytes/halfwords in registers and branch, compare registers and
    // branch: Rm, Rt.
    if (matches(word, 0x7F000000u, 0x74000000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 0);
    }
    // Compare register with immediate and branch: Rt.
    if (matches(word, 0x7F000000u, 0x75000000u)) return reg_is_x18(word, 0);
    // System instructions, hints, barriers, PSTATE and system register moves:
    // bits 31:23 are fixed; bits 4:0 are Rt (11111 where no register is used).
    if (matches(word, 0xFF800000u, 0xD5000000u)) return reg_is_x18(word, 0);
    return false;
}

// Data Processing -- Register (bits 28:25 = x101).
bool uses_x18_dp_reg(uint32_t word) {
    // Logical (shifted register), add/subtract (shifted and extended): Rm, Rn, Rd.
    if (matches(word, 0x1F000000u, 0x0A000000u) ||
        matches(word, 0x1F000000u, 0x0B000000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Data-processing (2 source): Rm, Rn, Rd.
    if (matches(word, 0x5FE00000u, 0x1AC00000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Data-processing (1 source): Rn, Rd; bits 20:16 are an opcode.
    if (matches(word, 0x5FE00000u, 0x5AC00000u)) {
        return reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Add/subtract (with carry), add/subtract (checked pointer): Rm, Rn, Rd.
    if (matches(word, 0x1FE0FC00u, 0x1A000000u) ||
        matches(word, 0x1FE0E000u, 0x1A002000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Rotate right into flags, evaluate into flags: Rn only.
    if (matches(word, 0x1FE07C00u, 0x1A000400u) ||
        matches(word, 0x1FE03C00u, 0x1A000800u)) {
        return reg_is_x18(word, 5);
    }
    // Conditional compare: the register form has Rm, the immediate form has
    // imm5 in bits 20:16; both have Rn.
    if (matches(word, 0x1FE00800u, 0x1A400000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5);
    }
    if (matches(word, 0x1FE00800u, 0x1A400800u)) return reg_is_x18(word, 5);
    // Conditional select: Rm, Rn, Rd.
    if (matches(word, 0x1FE00000u, 0x1A800000u)) {
        return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
    }
    // Data-processing (3 source): Rm, Ra, Rn, Rd. SMULH and UMULH (op31 =
    // 010 and 110) do not use Ra; those bits are fixed to 11111.
    if (matches(word, 0x1F000000u, 0x1B000000u)) {
        const unsigned op31 = bits(word, 21, 3);
        if (op31 == 2u || op31 == 6u) {
            return reg_is_x18(word, 16) || reg_is_x18(word, 5) || reg_is_x18(word, 0);
        }
        return reg_is_x18(word, 16) || reg_is_x18(word, 10) || reg_is_x18(word, 5) ||
               reg_is_x18(word, 0);
    }
    return false;
}

// Data Processing -- Scalar Floating-Point and Advanced SIMD (bits 28:25 = x111).
bool uses_x18_fp_simd(uint32_t word) {
    // Conversion between floating-point and integer. SCVTF, UCVTF and FMOV
    // (GPR to FP) read Rn; the other forms write Rd. The FP operand is not a
    // GPR even when its register number is 18.
    if (matches(word, 0x5F20FC00u, 0x1E200000u)) {
        const unsigned opcode = bits(word, 16, 3);
        if (opcode == 2u || opcode == 3u || opcode == 7u) return reg_is_x18(word, 5);
        return reg_is_x18(word, 0);
    }
    // Conversion between floating-point and fixed-point: same operand rule.
    if (matches(word, 0x5F200000u, 0x1E000000u)) {
        const unsigned opcode = bits(word, 16, 3);
        if (opcode == 2u || opcode == 3u) return reg_is_x18(word, 5);
        return reg_is_x18(word, 0);
    }
    // Advanced SIMD copy: DUP/INS (general) read Rn; SMOV/UMOV write Rd.
    // Element forms operate on SIMD registers only.
    if (matches(word, 0x9FE08400u, 0x0E000400u)) {
        const unsigned op = bits(word, 29, 1);
        const unsigned imm4 = bits(word, 11, 4);
        if (op == 0u) {
            if (imm4 == 1u || imm4 == 3u) return reg_is_x18(word, 5);
            if (imm4 == 5u || imm4 == 7u) return reg_is_x18(word, 0);
        }
        return false;
    }
    // Every other FP/SIMD instruction in this group names SIMD&FP registers.
    return false;
}

// Loads and Stores (bits 28:25 = x1x0).
bool uses_x18_load_store(uint32_t word) {
    const bool rn = reg_is_x18(word, 5);
    const unsigned vr = bits(word, 26, 1);
    const unsigned opc = bits(word, 22, 2);
    const unsigned size = bits(word, 30, 2);

    // Compare and swap pair, with and without privilege: Rs, Rn, Rt. Rt2 is
    // fixed and the second registers of both pairs are implicit (Rs+1, Rt+1).
    if (matches(word, 0xBFA00000u, 0x08200000u) ||
        matches(word, 0xBFA00000u, 0x09800000u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // Advanced SIMD load/store multiple structures (immediate and post-indexed).
    if (matches(word, 0xBFBF0000u, 0x0C000000u)) return rn;
    if (matches(word, 0xBFA00000u, 0x0C800000u)) return rn || reg_is_x18(word, 16);
    // Advanced SIMD load/store single structure (immediate and post-indexed).
    if (matches(word, 0xBF9E0000u, 0x0D000000u)) return rn;
    if (matches(word, 0xBF800000u, 0x0D800000u)) return rn || reg_is_x18(word, 16);
    // RCW compare and swap (single and pair): Rs, Rn, Rt.
    if (matches(word, 0xBF20FC00u, 0x19200800u) ||
        matches(word, 0xBF20FC00u, 0x19200C00u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // 128-bit atomic memory operations: Rt2, Rn, Rt.
    if (matches(word, 0xBF200C00u, 0x19200000u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // Atomic memory operations (unprivileged): Rs, Rn, Rt.
    if (matches(word, 0xBF200C00u, 0x19200400u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // GCS load/store: Rn, Rt.
    if (matches(word, 0xFFFF8C00u, 0xD91F0C00u)) return rn || reg_is_x18(word, 0);
    // Load/store memory tags: Rn, Rt.
    if (matches(word, 0xFF200000u, 0xD9200000u)) return rn || reg_is_x18(word, 0);
    // Load/store exclusive pair: Rt2, Rn, Rt. Rs is the status register for
    // stores and a fixed field for loads.
    if (matches(word, 0xBFA00000u, 0x88200000u)) {
        return reg_is_x18(word, 10) || rn || reg_is_x18(word, 0) ||
               (bits(word, 22, 1) == 0u && reg_is_x18(word, 16));
    }
    // Compare and swap (with and without privilege): Rs, Rn, Rt. Rt2 is
    // fixed (11111) for the single-register forms.
    if (matches(word, 0x3FA00000u, 0x08A00000u) ||
        matches(word, 0xBFA00000u, 0x89800000u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // Load/store exclusive register (with and without privilege): Rn, Rt.
    // Rs is the status register for stores and a fixed field for loads; Rt2 is
    // fixed (11111).
    if (matches(word, 0x3FA00000u, 0x08000000u) ||
        matches(word, 0xBFA00000u, 0x89000000u)) {
        return rn || reg_is_x18(word, 0) ||
               (bits(word, 22, 1) == 0u && reg_is_x18(word, 16));
    }
    // Load/store ordered: Rn, Rt. Rs/o0/Rt2 are fixed fields (all ones).
    if (matches(word, 0x3FA00000u, 0x08800000u)) return rn || reg_is_x18(word, 0);
    // Load/store ordered register pair: Rt2, Rn, Rt.
    if (matches(word, 0x3FA00C00u, 0x19000800u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // Load/store ordered (writeback): Rn, Rt.
    if (matches(word, 0x3FBFFC00u, 0x19800800u)) return rn || reg_is_x18(word, 0);
    // Load/store ordered (unscaled immediate): Rn, Rt.
    if (matches(word, 0x3F200C00u, 0x19000000u)) return rn || reg_is_x18(word, 0);
    // Load/store ordered (SIMD&FP): Rn is a GPR, Rt is an FP register.
    if (matches(word, 0x3F200C00u, 0x1D000800u)) return rn;
    // Load register (literal). PRFM (literal) puts a prefetch op in Rt.
    if (matches(word, 0x3B000000u, 0x18000000u)) {
        if (vr != 0u) return false;
        if (bits(word, 30, 2) == 3u) return false;  // PRFM (literal)
        return reg_is_x18(word, 0);
    }
    // Memory Copy and Memory Set: Rs, Rn, Rd.
    if (matches(word, 0x3B200C00u, 0x19000400u)) {
        return reg_is_x18(word, 16) || rn || reg_is_x18(word, 0);
    }
    // Load/store register pair (no-allocate, post-indexed, offset, pre-indexed).
    if (matches(word, 0x3B800000u, 0x28000000u) ||
        matches(word, 0x3B800000u, 0x28800000u) ||
        matches(word, 0x3B800000u, 0x29000000u) ||
        matches(word, 0x3B800000u, 0x29800000u)) {
        if (rn) return true;
        if (vr != 0u) return false;  // FP/SIMD Rt and Rt2
        return reg_is_x18(word, 10) || reg_is_x18(word, 0);
    }
    // Load/store register (unscaled, post-indexed, unprivileged, pre-indexed).
    const uint32_t low = word & 0x3B200C00u;
    if (low == 0x38000000u || low == 0x38000400u || low == 0x38000800u ||
        low == 0x38000C00u) {
        if (rn) return true;
        if (vr != 0u) return false;
        // PRFUM puts a prefetch operation in Rt.
        if (low == 0x38000000u && size == 3u && opc == 2u) return false;
        return reg_is_x18(word, 0);
    }
    // Atomic memory operations: Rs, Rn, Rt (only GPR for VR=0).
    if (low == 0x38200000u) {
        if (rn) return true;
        if (vr != 0u) return false;
        return reg_is_x18(word, 16) || reg_is_x18(word, 0);
    }
    // Load/store register (register offset): Rm, Rn and Rt. PRFM/RPRFM put a
    // prefetch operation in Rt.
    if (low == 0x38200800u) {
        if (rn || reg_is_x18(word, 16)) return true;
        if (vr != 0u) return false;
        if (size == 3u && opc == 2u) return false;
        return reg_is_x18(word, 0);
    }
    // Load/store register (pac): Rn and, for GPR variants, Rt.
    if (matches(word, 0x3B200400u, 0x38200400u)) {
        if (rn) return true;
        if (vr != 0u) return false;
        return reg_is_x18(word, 0);
    }
    // Load/store register (unsigned immediate): Rn, and Rt unless PRFM.
    if (matches(word, 0x3B000000u, 0x39000000u)) {
        if (rn) return true;
        if (vr != 0u) return false;
        if (size == 3u && opc == 2u) return false;  // PRFM (immediate)
        return reg_is_x18(word, 0);
    }
    return false;
}

}  // namespace

bool uses_x18(uint32_t word) {
    switch ((word >> 25) & 0xFu) {
        case 0x8u:
        case 0x9u:
            return uses_x18_dp_imm(word);
        case 0xAu:
        case 0xBu:
            return uses_x18_branch_or_system(word);
        case 0x5u:
        case 0xDu:
            return uses_x18_dp_reg(word);
        case 0x7u:
        case 0xFu:
            return uses_x18_fp_simd(word);
        case 0x4u:
        case 0x6u:
        case 0xCu:
        case 0xEu:
            return uses_x18_load_store(word);
        default:
            // Reserved, SVE (0010) and SME (0000 with bit 31 set) are not
            // decoded. SVE/SME words are refused separately (is_sve_or_sme).
            return false;
    }
}

}  // namespace peakarium::a64
