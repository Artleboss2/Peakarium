// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdint>

// AArch64 encodings and island writers for the Peakarium converter.
// Encodings are little-endian instruction words, verified with the GNU
// assembler and objdump (aarch64-linux-gnu) and the ARM A64 encoding tables.
namespace peakarium::a64 {

constexpr uint32_t kNop = 0xD503201FU;

// Darwin keeps its own thread pointer in TPIDRRO_EL0 (low three bits are the
// CPU number on older systems and are cleared before use). Darwin TSD slot 6,
// at offset 6 * 8 = 48, points to Peakarium's per-thread block. The block is at
// least kThreadBlockSize bytes, 16-byte aligned, and holds:
//   offset 0:  guest thread pointer (Linux TPIDR_EL0)
//   offset 8:  guest x18
//   offset 16: save stack top (runtime starts it at block + kThreadBlockSize)
constexpr unsigned kTsdSlot6Offset = 48;
constexpr unsigned kThreadBlockTpOffset = 0;
constexpr unsigned kThreadBlockX18Offset = 8;
constexpr unsigned kThreadBlockSaveTopOffset = 16;
constexpr unsigned kThreadBlockSaveChunk = 32;
constexpr unsigned kThreadBlockSize = 1024;
// Big x18 islands park their scratch registers below the guest SP, outside
// the range of single-register negative SP offsets.
constexpr unsigned kX18BigScratchOffset = 512;

inline bool is_mrs_tpidr_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD53BD040U;
}
inline bool is_msr_tpidr_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD51BD040U;
}
// TPIDRRO_EL0 holds Darwin's own thread pointer; guest accesses to it are not
// modeled and x18 uses there are refused.
inline bool is_mrs_tpidrro_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD53BD060U;
}
inline bool is_msr_tpidrro_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD51BD060U;
}
inline bool is_svc(uint32_t word) {
    return (word & 0xFFE0001FU) == 0xD4000001U;
}
inline unsigned svc_immediate(uint32_t word) { return (word >> 5) & 0xFFFFU; }

enum class X18PcRelative { None, Adr, Adrp, Literal };

// Where an instruction names x18 as a general-purpose register.
struct X18Info {
    bool uses = false;
    bool cond_branch = false;     // CBZ, CBNZ, TBZ, TBNZ (immediate)
    bool branch = false;          // BR/BLR/RET/BRAA... or compare-and-branch
    bool multi_register = false;  // implicit pair/list (CASP, RCWCASP, LS64)
    bool unsupported_tp = false;  // TPIDRRO_EL0 access with x18
    X18PcRelative pc_relative = X18PcRelative::None;  // ADR/ADRP/LDR literal
    uint32_t field_bits = 0;      // OR of (0x1f << shift) for every GPR field
    uint32_t x18_bits = 0;        // OR of (0x1f << shift) for x18 GPR fields
};

// Decodes baseline A64 instructions enough to classify x18 uses. Fixed fields
// that happen to hold 18 are not uses; SVE and SME are not decoded (see
// is_sve_or_sme). Encodings that are unallocated may still report a use.
X18Info analyze_x18(uint32_t word);

// True when the instruction reads or writes x18 as a general-purpose register.
inline bool uses_x18(uint32_t word) { return analyze_x18(word).uses; }

// Replaces every x18 GPR field with reg, leaving all other bits unchanged.
uint32_t substitute_x18_fields(uint32_t word, const X18Info& info, unsigned reg);

// Rewrites an x18 instruction to run at new_pc instead of old_pc (same address
// space). For ADR, ADRP and LDR literal, the PC-relative immediate is adjusted
// so the instruction reaches the same target. Returns false if the target no
// longer fits the immediate field.
bool rewrite_x18_instruction(uint32_t word, const X18Info& info, unsigned reg,
                             uint64_t old_pc, uint64_t new_pc, uint32_t& out);
// Guest-to-runtime target of an ADR/ADRP/LDR-literal instruction at old_pc; for
// ADRP the result is the 4 KiB page base. Returns false if the address is
// outside the 64-bit range.
bool x18_pc_relative_target(uint32_t word, X18PcRelative which, uint64_t old_pc,
                            uint64_t& target);

// True when any GPR field selected in field_bits holds value (for example 31
// for SP/XZR).
inline bool gpr_field_has_value(uint32_t word, uint32_t field_bits, unsigned value) {
    static constexpr unsigned kShifts[] = {0, 5, 10, 16};
    for (unsigned shift : kShifts) {
        const uint32_t mask = 0x1Fu << shift;
        if ((field_bits & mask) != 0 && ((word >> shift) & 0x1Fu) == value) {
            return true;
        }
    }
    return false;
}

struct X18Scratch {
    unsigned extra = 0;  // big island only: block pointer / TSD scratch
    unsigned block = 0;  // block pointer scratch
    unsigned value = 0;  // guest x18 placeholder scratch
};

// Picks 2 (or 3 with need_extra) GPR numbers that collide with neither x18 nor
// any GPR field of the instruction. Returns false if no such registers exist.
bool choose_x18_scratch(uint32_t word, const X18Info& info, bool need_extra,
                        X18Scratch& out);

// True for an instruction word in the SVE (bits 28:25 = 0010) or SME (group
// 0000 with bit 31 set) encoding space. The A13 does not implement SVE or SME;
// the converter refuses such words instead of decoding their operands.
inline bool is_sve_or_sme(uint32_t word) {
    const unsigned group = (word >> 25) & 0xFu;
    return group == 0x2u || (group == 0x0u && (word >> 31) != 0u);
}
inline unsigned mrs_register(uint32_t word) { return word & 31U; }
inline unsigned msr_register(uint32_t word) { return word & 31U; }

inline uint32_t mrs_tpidr_el0(unsigned rt) { return 0xD53BD040U | (rt & 31U); }
inline uint32_t msr_tpidr_el0(unsigned rt) { return 0xD51BD040U | (rt & 31U); }
inline uint32_t svc(unsigned immediate) {
    return 0xD4000001U | ((immediate & 0xFFFFU) << 5);
}
constexpr uint32_t kRet = 0xD65F03C0U;

inline uint32_t mrs_tpidrro_el0(unsigned rt) { return 0xD53BD060U | (rt & 31U); }
// AND Xd, Xd, #~7 (no flag update); the bitmask immediate for #~7 is fixed.
inline uint32_t and_clear_low_three_bits(unsigned rd) {
    return 0x927DF000U | ((rd & 31U) << 5) | (rd & 31U);
}
// LDR Xt, [Xn, #imm] / STR Xt, [Xn, #imm], unsigned offset scaled by 8.
inline uint32_t ldr_x(unsigned rt, unsigned rn, unsigned offset_bytes) {
    return 0xF9400000U | ((offset_bytes / 8U) << 10) | ((rn & 31U) << 5) | (rt & 31U);
}
inline uint32_t str_x(unsigned rt, unsigned rn, unsigned offset_bytes) {
    return 0xF9000000U | ((offset_bytes / 8U) << 10) | ((rn & 31U) << 5) | (rt & 31U);
}

// STP Xt, Xt2, [Xn, #imm]! / LDP Xt, Xt2, [Xn], #imm, 64-bit registers.
inline uint32_t stp_pre_index(unsigned rt, unsigned rt2, unsigned rn, int64_t imm_bytes) {
    const uint32_t imm7 = static_cast<uint32_t>(imm_bytes / 8) & 0x7FU;
    return 0xA9800000U | (imm7 << 15) | ((rt2 & 31U) << 10) | ((rn & 31U) << 5) |
           (rt & 31U);
}
inline uint32_t ldp_post_index(unsigned rt, unsigned rt2, unsigned rn, int64_t imm_bytes) {
    const uint32_t imm7 = static_cast<uint32_t>(imm_bytes / 8) & 0x7FU;
    return 0xA8C00000U | (imm7 << 15) | ((rt2 & 31U) << 10) | ((rn & 31U) << 5) |
           (rt & 31U);
}

// ADD/SUB (immediate), 64-bit, no flag update, simple 12-bit unsigned offset.
inline uint32_t add_imm(unsigned rd, unsigned rn, unsigned imm12) {
    return 0x91000000U | ((imm12 & 0xFFFU) << 10) | ((rn & 31U) << 5) | (rd & 31U);
}
inline uint32_t sub_imm(unsigned rd, unsigned rn, unsigned imm12) {
    return 0xD1000000U | ((imm12 & 0xFFFU) << 10) | ((rn & 31U) << 5) | (rd & 31U);
}

// STP X16, X17, [SP, #-16]! / LDP X16, X17, [SP], #16
constexpr uint32_t kStpX16X17PreIndex = 0xA9BF47F0U;
constexpr uint32_t kLdpX16X17PostIndex = 0xA8C147F0U;
// STP X16, X30, [SP, #-16]! / LDP X16, X30, [SP], #16 (X30 = LR)
constexpr uint32_t kStpX16X30PreIndex = 0xA9BF7BF0U;
constexpr uint32_t kLdpX16X30PostIndex = 0xA8C17BF0U;

// ORR Xd, XZR, Xm: moves Xm into Xd.
inline uint32_t mov_x(unsigned rd, unsigned rm) {
    return 0xAA0003E0U | ((rm & 31U) << 16) | (rd & 31U);
}

constexpr uint32_t kBlrX16 = 0xD63F0200U;

inline bool branch_delta_fits(int64_t delta) {
    if (delta % 4 != 0) return false;
    constexpr int64_t kLimit = int64_t(1) << 27;
    return delta >= -kLimit && delta <= kLimit - 4;
}

// delta is target - pc (pc = address of the branch instruction).
inline uint32_t encode_b(int64_t delta) {
    return 0x14000000U | (static_cast<uint32_t>(delta >> 2) & 0x03FFFFFFU);
}

// CBZ/CBNZ (is64 selects x vs w) and TBZ/TBNZ with a byte delta from the
// instruction itself.
inline uint32_t encode_cbz(bool is64, bool non_zero, unsigned rt, int64_t delta_bytes) {
    const uint32_t imm19 = static_cast<uint32_t>(delta_bytes / 4) & 0x7FFFFU;
    return (is64 ? 0x80000000U : 0U) | 0x34000000U |
           (non_zero ? 0x01000000U : 0U) | (imm19 << 5) | (rt & 31U);
}
inline uint32_t encode_tbz(bool non_zero, unsigned rt, unsigned bit, int64_t delta_bytes) {
    const uint32_t imm14 = static_cast<uint32_t>(delta_bytes / 4) & 0x3FFFU;
    return 0x36000000U | (non_zero ? 0x01000000U : 0U) |
           (((bit >> 5) & 1U) << 31) | ((bit & 0x1FU) << 19) | (imm14 << 5) | (rt & 31U);
}

// Decodes the guest target of a CBZ/CBNZ/TBZ/TBNZ instruction.
inline bool cond_branch_target(uint64_t site_vaddr, uint32_t word, uint64_t& target) {
    const uint32_t group = word & 0x7E000000U;
    int64_t delta = 0;
    if (group == 0x34000000U) {
        int64_t imm = static_cast<int64_t>((word >> 5) & 0x7FFFFU);
        if ((imm & 0x40000) != 0) imm -= 0x80000;
        delta = imm * 4;
    } else if (group == 0x36000000U) {
        int64_t imm = static_cast<int64_t>((word >> 5) & 0x3FFFU);
        if ((imm & 0x2000) != 0) imm -= 0x4000;
        delta = imm * 4;
    } else {
        return false;
    }
    if (delta >= 0) {
        const uint64_t positive = static_cast<uint64_t>(delta);
        if (site_vaddr > UINT64_MAX - positive) return false;
        target = site_vaddr + positive;
    } else {
        const uint64_t magnitude = static_cast<uint64_t>(-delta);
        if (site_vaddr < magnitude) return false;
        target = site_vaddr - magnitude;
    }
    return true;
}

// LDR literal rewritten as a register-indirect load [Xn]. opc is bits 31:30 of
// the original literal word: 0 = LDR Wt, 1 = LDR Xt, 2 = LDRSW Xt.
inline bool ldr_literal_load(unsigned opc, unsigned rt, unsigned rn, uint32_t& out) {
    const uint32_t base = opc == 0u ? 0xB9400000U : opc == 1u ? 0xF9400000U :
                          opc == 2u ? 0xB9800000U : 0U;
    if (base == 0u) return false;
    out = base | ((rn & 31U) << 5) | (rt & 31U);
    return true;
}

// Rewrites a CBZ/CBNZ/TBZ/TBNZ word to test reg and branch to a local stub at
// delta_bytes from the instruction.
inline bool rewrite_cond_branch_local(uint32_t word, unsigned reg, int64_t delta_bytes,
                                      uint32_t& out) {
    if (delta_bytes % 4 != 0) return false;
    const int64_t scaled = delta_bytes / 4;
    const uint32_t group = word & 0x7E000000U;
    if (group == 0x34000000U) {
        if (scaled < -(int64_t(1) << 18) || scaled > (int64_t(1) << 18) - 1) return false;
        out = (word & ~(0x7FFFFU << 5) & ~0x1FU) |
              ((static_cast<uint32_t>(scaled) & 0x7FFFFU) << 5) | (reg & 31U);
        return true;
    }
    if (group == 0x36000000U) {
        if (scaled < -(int64_t(1) << 13) || scaled > (int64_t(1) << 13) - 1) return false;
        out = (word & ~(0x3FFFU << 5) & ~0x1FU) |
              ((static_cast<uint32_t>(scaled) & 0x3FFFU) << 5) | (reg & 31U);
        return true;
    }
    return false;
}

// ADR Xd: target and pc are image-relative virtual addresses.
inline bool encode_adr(uint64_t pc, uint64_t target, unsigned rd, uint32_t& out) {
    const int64_t delta = static_cast<int64_t>(target) - static_cast<int64_t>(pc);
    constexpr int64_t kLimit = int64_t(1) << 20;
    if (delta < -kLimit || delta > kLimit - 1) return false;
    const uint32_t imm21 = static_cast<uint32_t>(delta) & 0x1FFFFFU;
    const uint32_t immlo = imm21 & 3U;
    const uint32_t immhi = (imm21 >> 2) & 0x7FFFFU;
    out = 0x10000000U | (immlo << 29) | (immhi << 5) | (rd & 31U);
    return true;
}

// ADRP Xd: target and pc are image-relative virtual addresses.
inline bool encode_adrp(uint64_t pc, uint64_t target, unsigned rd, uint32_t& out) {
    const int64_t pc_page = static_cast<int64_t>(pc & ~uint64_t(0xFFF));
    const int64_t target_page = static_cast<int64_t>(target & ~uint64_t(0xFFF));
    const int64_t pages = (target_page - pc_page) >> 12;
    constexpr int64_t kLimit = int64_t(1) << 20;
    if (pages < -kLimit || pages > kLimit - 1) return false;
    const uint32_t imm21 = static_cast<uint32_t>(pages) & 0x1FFFFFU;
    const uint32_t immlo = imm21 & 3U;
    const uint32_t immhi = (imm21 >> 2) & 0x7FFFFU;
    out = 0x90000000U | (immlo << 29) | (immhi << 5) | rd;
    return true;
}

}  // namespace peakarium::a64
