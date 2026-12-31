// SPDX-License-Identifier: GPL-2.0-or-later
#include "a64.hpp"

// Decodes baseline A64 instructions enough to find x18 in general-purpose
// register fields, classify how each use must be rewritten, and substitute a
// scratch register for x18. Masks and values follow the A64 encoding tables
// (bits 28:25 select the instruction group).

namespace peakarium::a64 {
namespace {

constexpr unsigned kX18 = 18;

bool matches(uint32_t word, uint32_t mask, uint32_t value) {
    return (word & mask) == value;
}

unsigned bits(uint32_t word, unsigned lsb, unsigned width) {
    return (word >> lsb) & ((1u << width) - 1u);
}

void add_field(uint32_t word, unsigned shift, X18Info& info) {
    const uint32_t mask = 0x1Fu << shift;
    info.field_bits |= mask;
    if (((word >> shift) & 0x1Fu) == kX18) {
        info.x18_bits |= mask;
        info.uses = true;
    }
}

// Data Processing -- Immediate (bits 28:25 = 100x).
X18Info analyze_dp_imm(uint32_t word) {
    X18Info info;
    // PC-rel. addressing: ADR, ADRP (Rd).
    if (matches(word, 0x1F000000u, 0x10000000u)) {
        add_field(word, 0, info);
        if (info.uses) {
            info.pc_relative = (word & 0x80000000U) != 0u ? X18PcRelative::Adrp
                                                            : X18PcRelative::Adr;
        }
        return info;
    }
    // Add/subtract (immediate), with tags, min/max (immediate): Rn, Rd.
    if (matches(word, 0x1F000000u, 0x11000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Logical (immediate): Rn, Rd.
    if (matches(word, 0x1F800000u, 0x12000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Move wide (immediate): Rd.
    if (matches(word, 0x1F800000u, 0x12800000u)) {
        add_field(word, 0, info);
        return info;
    }
    // Bitfield: Rn, Rd.
    if (matches(word, 0x1F800000u, 0x13000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Extract: Rm, Rn, Rd.
    if (matches(word, 0x1F800000u, 0x13800000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Data-processing (1 source immediate): Rd.
    if (matches(word, 0x7F800000u, 0x73800000u)) add_field(word, 0, info);
    return info;
}

// Branches, Exception Generating and System instructions (bits 28:25 = 101x).
X18Info analyze_branch_or_system(uint32_t word) {
    X18Info info;
    // Unconditional branch (register): Rn is the target. For the PAuth
    // register-modifier forms bits 4:0 are the modifier register; other
    // forms fix bits 4:0 to 00000 or 11111.
    if (matches(word, 0xFE000000u, 0xD6000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        if (info.uses) info.branch = true;
        return info;
    }
    // Compare and branch (immediate), test and branch (immediate): Rt.
    if (matches(word, 0x7E000000u, 0x34000000u) ||
        matches(word, 0x7E000000u, 0x36000000u)) {
        add_field(word, 0, info);
        if (info.uses) info.cond_branch = true;
        return info;
    }
    // Compare bytes/halfwords in registers and branch, compare registers and
    // branch: Rm, Rt.
    if (matches(word, 0x7F000000u, 0x74000000u)) {
        add_field(word, 16, info);
        add_field(word, 0, info);
        if (info.uses) info.branch = true;
        return info;
    }
    // Compare register with immediate and branch: Rt.
    if (matches(word, 0x7F000000u, 0x75000000u)) {
        add_field(word, 0, info);
        if (info.uses) info.branch = true;
        return info;
    }
    // System instructions, hints, barriers, PSTATE and system register moves:
    // bits 31:23 are fixed; bits 4:0 are Rt (11111 where no register is used).
    if (matches(word, 0xFF800000u, 0xD5000000u)) {
        add_field(word, 0, info);
        if (info.uses && (is_mrs_tpidrro_el0(word) || is_msr_tpidrro_el0(word))) {
            info.unsupported_tp = true;
        }
        // SYSP, MRRS and MSRR access the implicit register pair (Rt, Rt+1).
        // A pair starting at x17 or x18 covers x18.
        const bool system_pair = matches(word, 0xFFD80000u, 0xD5480000u) ||
                                 matches(word, 0xFFD00000u, 0xD5500000u);
        if (system_pair) {
            const unsigned rt = bits(word, 0, 5);
            if (rt == 17u || rt == 18u) {
                info.uses = true;
                info.multi_register = true;
            }
        }
    }
    return info;
}

// Data Processing -- Register (bits 28:25 = x101).
X18Info analyze_dp_reg(uint32_t word) {
    X18Info info;
    // Logical (shifted register), add/subtract (shifted and extended): Rm, Rn, Rd.
    if (matches(word, 0x1F000000u, 0x0A000000u) ||
        matches(word, 0x1F000000u, 0x0B000000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Data-processing (2 source): Rm, Rn, Rd.
    if (matches(word, 0x5FE00000u, 0x1AC00000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Data-processing (1 source): Rn, Rd; bits 20:16 are an opcode.
    if (matches(word, 0x5FE00000u, 0x5AC00000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Add/subtract (with carry), add/subtract (checked pointer): Rm, Rn, Rd.
    if (matches(word, 0x1FE0FC00u, 0x1A000000u) ||
        matches(word, 0x1FE0E000u, 0x1A002000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Rotate right into flags, evaluate into flags: Rn only.
    if (matches(word, 0x1FE07C00u, 0x1A000400u) ||
        matches(word, 0x1FE03C00u, 0x1A000800u)) {
        add_field(word, 5, info);
        return info;
    }
    // Conditional compare: the register form has Rm, the immediate form has
    // imm5 in bits 20:16; both have Rn.
    if (matches(word, 0x1FE00800u, 0x1A400000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        return info;
    }
    if (matches(word, 0x1FE00800u, 0x1A400800u)) {
        add_field(word, 5, info);
        return info;
    }
    // Conditional select: Rm, Rn, Rd.
    if (matches(word, 0x1FE00000u, 0x1A800000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Data-processing (3 source): Rm, Ra, Rn, Rd. SMULH and UMULH (op31 =
    // 010 and 110) do not use Ra; those bits are fixed to 11111.
    if (matches(word, 0x1F000000u, 0x1B000000u)) {
        const unsigned op31 = bits(word, 21, 3);
        add_field(word, 16, info);
        if (op31 != 2u && op31 != 6u) add_field(word, 10, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    return info;
}

// Data Processing -- Scalar Floating-Point and Advanced SIMD (bits 28:25 = x111).
X18Info analyze_fp_simd(uint32_t word) {
    X18Info info;
    // Conversion between floating-point and integer, and FMOV between a GPR
    // and an FP/SIMD register. This encoding group also contains the
    // FEAT_FPRCVT rows (both operands are FP/SIMD registers). Only the rows
    // below have a GPR operand; the FP operand's register number is not a GPR
    // use even when it is 18.
    if (matches(word, 0x5F20FC00u, 0x1E200000u)) {
        const unsigned rmode = bits(word, 19, 2);
        const unsigned opcode = bits(word, 16, 3);
        // GPR destination Rd: FP-to-integer conversions, FMOV FP->GPR
        // (rmode 0, or 1 for the high-lane form) and FJCVTZS (rmode 3);
        // rmode 2 opcode 6 is the FEAT_FPRCVT FCVTZS scalar-FP form.
        const bool gpr_dest = opcode <= 1u ||
                              (rmode == 0u && (opcode == 4u || opcode == 5u)) ||
                              (opcode == 6u && rmode != 2u);
        // GPR source Rn: integer-to-FP conversions and FMOV GPR->FP.
        const bool gpr_source = (rmode == 0u && (opcode == 2u || opcode == 3u)) ||
                                ((rmode == 0u || rmode == 1u) && opcode == 7u);
        if (gpr_dest) {
            add_field(word, 0, info);
        } else if (gpr_source) {
            add_field(word, 5, info);
        }
        return info;
    }
    // Conversion between floating-point and fixed-point: same operand rule.
    if (matches(word, 0x5F200000u, 0x1E000000u)) {
        const unsigned opcode = bits(word, 16, 3);
        if (opcode == 2u || opcode == 3u) {
            add_field(word, 5, info);
        } else {
            add_field(word, 0, info);
        }
        return info;
    }
    // Advanced SIMD copy: DUP/INS (general) read Rn; SMOV/UMOV write Rd.
    // Element forms operate on SIMD registers only.
    if (matches(word, 0x9FE08400u, 0x0E000400u)) {
        const unsigned op = bits(word, 29, 1);
        const unsigned imm4 = bits(word, 11, 4);
        if (op == 0u) {
            if (imm4 == 1u || imm4 == 3u) add_field(word, 5, info);
            if (imm4 == 5u || imm4 == 7u) add_field(word, 0, info);
        }
        return info;
    }
    // Every other FP/SIMD instruction in this group names SIMD&FP registers.
    return info;
}

bool is_ls64(uint32_t word) {
    // ST64B, LD64B, ST64BV, ST64BV0 transfer a block of eight registers
    // starting at Rt; rewrite is refused when x18 appears in the instruction.
    return matches(word, 0xFFFFFC00u, 0xF83F9000u) ||
           matches(word, 0xFFFFFC00u, 0xF83FD000u) ||
           matches(word, 0xFFE0FC00u, 0xF820B000u) ||
           matches(word, 0xFFE0FC00u, 0xF820A000u);
}

// Loads and Stores (bits 28:25 = x1x0).
X18Info analyze_load_store(uint32_t word) {
    X18Info info;
    const unsigned vr = bits(word, 26, 1);
    const unsigned opc = bits(word, 22, 2);
    const unsigned size = bits(word, 30, 2);

    // Compare and swap pair, with and without privilege: Rs, Rn, Rt. Rt2 is
    // fixed and the second registers of both pairs are implicit (Rs+1, Rt+1).
    if (matches(word, 0xBFA00000u, 0x08200000u) ||
        matches(word, 0xBFA00000u, 0x09800000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        if (info.uses) info.multi_register = true;
        return info;
    }
    // Advanced SIMD load/store multiple structures (immediate and post-indexed).
    if (matches(word, 0xBFBF0000u, 0x0C000000u)) {
        add_field(word, 5, info);
        return info;
    }
    if (matches(word, 0xBFA00000u, 0x0C800000u)) {
        add_field(word, 5, info);
        add_field(word, 16, info);
        return info;
    }
    // Advanced SIMD load/store single structure (immediate and post-indexed).
    if (matches(word, 0xBF9E0000u, 0x0D000000u)) {
        add_field(word, 5, info);
        return info;
    }
    if (matches(word, 0xBF800000u, 0x0D800000u)) {
        add_field(word, 5, info);
        add_field(word, 16, info);
        return info;
    }
    // RCW compare and swap: Rs, Rn, Rt. The single form is explicit; the pair
    // form (RCWCASP) reads and writes implicit Rs+1/Rt+1 registers.
    if (matches(word, 0xBF20FC00u, 0x19200800u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    if (matches(word, 0xBF20FC00u, 0x19200C00u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        if (info.uses) info.multi_register = true;
        return info;
    }
    // 128-bit atomic memory operations: Rt2, Rn, Rt (explicit fields; includes
    // LDCLRP, SWPP and RCWCLRP).
    if (matches(word, 0xBF200C00u, 0x19200000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Atomic memory operations (unprivileged): Rs, Rn, Rt.
    if (matches(word, 0xBF200C00u, 0x19200400u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // GCS load/store: Rn, Rt.
    if (matches(word, 0xFFFF8C00u, 0xD91F0C00u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store memory tags: Rn, Rt.
    if (matches(word, 0xFF200000u, 0xD9200000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store exclusive pair: Rt2, Rn, Rt. Rs is the status register for
    // stores and a fixed field for loads.
    if (matches(word, 0xBFA00000u, 0x88200000u)) {
        add_field(word, 10, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        if (bits(word, 22, 1) == 0u) add_field(word, 16, info);
        return info;
    }
    // Compare and swap (with and without privilege): Rs, Rn, Rt. Rt2 is
    // fixed (11111) for the single-register forms.
    if (matches(word, 0x3FA00000u, 0x08A00000u) ||
        matches(word, 0xBFA00000u, 0x89800000u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store exclusive register (with and without privilege): Rn, Rt.
    // Rs is the status register for stores and a fixed field for loads; Rt2 is
    // fixed (11111).
    if (matches(word, 0x3FA00000u, 0x08000000u) ||
        matches(word, 0xBFA00000u, 0x89000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        if (bits(word, 22, 1) == 0u) add_field(word, 16, info);
        return info;
    }
    // Load/store ordered: Rn, Rt. Rs/o0/Rt2 are fixed fields (all ones).
    if (matches(word, 0x3FA00000u, 0x08800000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store ordered register pair: Rt2, Rn, Rt.
    if (matches(word, 0x3FA00C00u, 0x19000800u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store ordered (writeback): Rn, Rt.
    if (matches(word, 0x3FBFFC00u, 0x19800800u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store ordered (unscaled immediate): Rn, Rt.
    if (matches(word, 0x3F200C00u, 0x19000000u)) {
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store ordered (SIMD&FP): Rn is a GPR, Rt is an FP register.
    if (matches(word, 0x3F200C00u, 0x1D000800u)) {
        add_field(word, 5, info);
        return info;
    }
    // Load register (literal). PRFM (literal) puts a prefetch op in Rt.
    if (matches(word, 0x3B000000u, 0x18000000u)) {
        if (vr != 0u) return info;
        if (bits(word, 30, 2) == 3u) return info;  // PRFM (literal)
        add_field(word, 0, info);
        if (info.uses) info.pc_relative = X18PcRelative::Literal;
        return info;
    }
    // Memory Copy and Memory Set: Rs, Rn, Rd.
    if (matches(word, 0x3B200C00u, 0x19000400u)) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        add_field(word, 0, info);
        return info;
    }
    // Load/store register pair (no-allocate, post-indexed, offset, pre-indexed).
    if (matches(word, 0x3B800000u, 0x28000000u) ||
        matches(word, 0x3B800000u, 0x28800000u) ||
        matches(word, 0x3B800000u, 0x29000000u) ||
        matches(word, 0x3B800000u, 0x29800000u)) {
        add_field(word, 5, info);
        if (vr == 0u) {
            add_field(word, 10, info);
            add_field(word, 0, info);
        }
        return info;
    }
    // Load/store register (unscaled, post-indexed, unprivileged, pre-indexed).
    const uint32_t low = word & 0x3B200C00u;
    if (low == 0x38000000u || low == 0x38000400u || low == 0x38000800u ||
        low == 0x38000C00u) {
        add_field(word, 5, info);
        if (vr == 0u) {
            // PRFUM puts a prefetch operation in Rt.
            if (low == 0x38000000u && size == 3u && opc == 2u) return info;
            add_field(word, 0, info);
        }
        return info;
    }
    // Atomic memory operations: Rs, Rn, Rt (only GPR for VR=0).
    if (low == 0x38200000u) {
        add_field(word, 5, info);
        if (vr != 0u) return info;
        add_field(word, 16, info);
        add_field(word, 0, info);
        if (is_ls64(word)) {
            // LS64 transfers eight consecutive registers starting at Rt;
            // x18 may be in that block without being named directly (for
            // example st64b x16, [x1] covers x16..x23).
            const unsigned rt = bits(word, 0, 5);
            if (rt <= 18u && rt + 7u >= 18u) info.uses = true;
            if (info.uses) info.multi_register = true;
        }
        return info;
    }
    // Load/store register (register offset): Rm, Rn and Rt. PRFM/RPRFM put a
    // prefetch operation in Rt.
    if (low == 0x38200800u) {
        add_field(word, 16, info);
        add_field(word, 5, info);
        if (vr == 0u && !(size == 3u && opc == 2u)) add_field(word, 0, info);
        return info;
    }
    // Load/store register (pac): Rn and, for GPR variants, Rt.
    if (matches(word, 0x3B200400u, 0x38200400u)) {
        add_field(word, 5, info);
        if (vr == 0u) add_field(word, 0, info);
        return info;
    }
    // Load/store register (unsigned immediate): Rn, and Rt unless PRFM.
    if (matches(word, 0x3B000000u, 0x39000000u)) {
        add_field(word, 5, info);
        if (vr == 0u && !(size == 3u && opc == 2u)) add_field(word, 0, info);
        return info;
    }
    return info;
}

}  // namespace

X18Info analyze_x18(uint32_t word) {
    switch ((word >> 25) & 0xFu) {
        case 0x8u:
        case 0x9u:
            return analyze_dp_imm(word);
        case 0xAu:
        case 0xBu:
            return analyze_branch_or_system(word);
        case 0x5u:
        case 0xDu:
            return analyze_dp_reg(word);
        case 0x7u:
        case 0xFu:
            return analyze_fp_simd(word);
        case 0x4u:
        case 0x6u:
        case 0xCu:
        case 0xEu:
            return analyze_load_store(word);
        default:
            // Reserved, SVE (0010) and SME (0000 with bit 31 set) are not
            // decoded. SVE/SME words are refused separately (is_sve_or_sme).
            return X18Info{};
    }
}

uint32_t substitute_x18_fields(uint32_t word, const X18Info& info, unsigned reg) {
    static constexpr unsigned kShifts[] = {0, 5, 10, 16};
    const uint32_t replacement = reg & 31U;
    for (unsigned shift : kShifts) {
        const uint32_t mask = 0x1Fu << shift;
        if ((info.x18_bits & mask) != 0) {
            word = (word & ~mask) | (replacement << shift);
        }
    }
    return word;
}

bool x18_pc_relative_target(uint32_t word, X18PcRelative which, uint64_t old_pc,
                            uint64_t& target) {
    if (which == X18PcRelative::None) return false;
    if (which == X18PcRelative::Adr || which == X18PcRelative::Adrp) {
        const uint32_t immlo = (word >> 29) & 3U;
        const uint32_t immhi = (word >> 5) & 0x7FFFFU;
        int64_t imm = static_cast<int64_t>((immhi << 2) | immlo);
        if ((imm & (int64_t(1) << 20)) != 0) imm -= (int64_t(1) << 21);
        if (which == X18PcRelative::Adr) {
            const int64_t value = static_cast<int64_t>(old_pc) + imm;
            if (value < 0) return false;
            target = static_cast<uint64_t>(value);
            return true;
        }
        const int64_t old_page = static_cast<int64_t>(old_pc & ~uint64_t(0xFFF));
        const int64_t page = old_page + imm * 4096;
        if (page < 0) return false;
        target = static_cast<uint64_t>(page);
        return true;
    }
    // LDR literal: imm19 holds a signed word offset from the instruction.
    int64_t imm19 = static_cast<int64_t>((word >> 5) & 0x7FFFFU);
    if ((imm19 & (int64_t(1) << 18)) != 0) imm19 -= (int64_t(1) << 19);
    const int64_t value = static_cast<int64_t>(old_pc) + imm19 * 4;
    if (value < 0) return false;
    target = static_cast<uint64_t>(value);
    return true;
}

bool rewrite_x18_instruction(uint32_t word, const X18Info& info, unsigned reg,
                             uint64_t old_pc, uint64_t new_pc, uint32_t& out) {
    if (info.pc_relative == X18PcRelative::None) {
        out = substitute_x18_fields(word, info, reg);
        return true;
    }
    uint64_t target = 0;
    if (!x18_pc_relative_target(word, info.pc_relative, old_pc, target)) return false;
    if (info.pc_relative == X18PcRelative::Adr) {
        return encode_adr(new_pc, target, reg, out);
    }
    if (info.pc_relative == X18PcRelative::Adrp) {
        return encode_adrp(new_pc, target, reg, out);
    }
    const int64_t delta = static_cast<int64_t>(target) - static_cast<int64_t>(new_pc);
    if (delta % 4 != 0 || delta / 4 < -(int64_t(1) << 18) ||
        delta / 4 > (int64_t(1) << 18) - 1) {
        return false;
    }
    uint32_t rewritten = substitute_x18_fields(word, info, reg);
    rewritten = (rewritten & ~(0x7FFFFU << 5)) |
                ((static_cast<uint32_t>(delta / 4) & 0x7FFFFU) << 5);
    out = rewritten;
    return true;
}

bool choose_x18_scratch(uint32_t word, const X18Info& info, bool need_extra,
                        X18Scratch& out) {
    bool used[32] = {};
    used[kX18] = true;
    used[31] = true;
    static constexpr unsigned kShifts[] = {0, 5, 10, 16};
    for (unsigned shift : kShifts) {
        const uint32_t mask = 0x1Fu << shift;
        if ((info.field_bits & mask) != 0) used[(word >> shift) & 0x1Fu] = true;
    }
    static constexpr unsigned kOrder[] = {16, 17, 15, 14, 13, 12, 11, 10, 9, 8,
                                          7,  6,  5,  4,  3,  2,  1,  0};
    const unsigned needed = need_extra ? 3u : 2u;
    unsigned chosen[3] = {0, 0, 0};
    unsigned count = 0;
    for (unsigned reg : kOrder) {
        if (used[reg]) continue;
        used[reg] = true;
        chosen[count++] = reg;
        if (count == needed) break;
    }
    if (count != needed) return false;
    if (need_extra) {
        out.extra = chosen[0];
        out.block = chosen[1];
        out.value = chosen[2];
    } else {
        out.extra = 0;
        out.block = chosen[0];
        out.value = chosen[1];
    }
    return true;
}

}  // namespace peakarium::a64
