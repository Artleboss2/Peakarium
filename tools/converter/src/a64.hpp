// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdint>

// AArch64 encodings and island writers for the Peakarium converter.
// Encodings are little-endian instruction words, verified with the LLVM
// integrated assembler (llvm-objdump --triple=aarch64).
namespace peakarium::a64 {

constexpr uint32_t kNop = 0xD503201FU;

// Darwin keeps its own thread pointer in TPIDRRO_EL0 (low three bits are the
// CPU number on older systems and are cleared before use). The guest thread
// pointer (Linux TPIDR_EL0) lives in Darwin TSD slot 6, at offset 6 * 8 = 48.
constexpr unsigned kTsdSlot6Offset = 48;

inline bool is_mrs_tpidr_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD53BD040U;
}
inline bool is_msr_tpidr_el0(uint32_t word) {
    return (word & 0xFFFFFFE0U) == 0xD51BD040U;
}
inline bool is_svc(uint32_t word) {
    return (word & 0xFFE0001FU) == 0xD4000001U;
}
inline unsigned svc_immediate(uint32_t word) { return (word >> 5) & 0xFFFFU; }

// True when the instruction reads or writes x18 as a general-purpose register.
// Apple reserves x18 on iOS; baseline A64 encodings are decoded, SVE and SME
// are not (see is_sve_or_sme). Encodings that are unallocated may still report
// true.
bool uses_x18(uint32_t word);

// True for an instruction word in the SVE (bits 28:25 = 0010) or SME (group
// 0000 with bit 31 set) encoding space. The A13 does not implement SVE or SME;
// the converter refuses such words instead of decoding their operands.
inline bool is_sve_or_sme(uint32_t word) {
    const unsigned group = (word >> 25) & 0xFu;
    return group == 0x2u || (group == 0x0u && (word >> 31) != 0u);
}
inline unsigned mrs_register(uint32_t word) { return word & 31U; }
inline unsigned msr_register(uint32_t word) { return word & 31U; }

inline uint32_t mrs_tpidr_el0(unsigned rt) { return 0xD53BD040U | rt; }
inline uint32_t msr_tpidr_el0(unsigned rt) { return 0xD51BD040U | rt; }
inline uint32_t svc(unsigned immediate) {
    return 0xD4000001U | ((immediate & 0xFFFFU) << 5);
}
constexpr uint32_t kRet = 0xD65F03C0U;

inline uint32_t mrs_tpidrro_el0(unsigned rt) { return 0xD53BD060U | rt; }
// AND Xd, Xd, #~7 (no flag update); the bitmask immediate for #~7 is fixed.
inline uint32_t and_clear_low_three_bits(unsigned rd) {
    return 0x927DF000U | (rd << 5) | rd;
}
// LDR Xt, [Xn, #imm] / STR Xt, [Xn, #imm], unsigned offset scaled by 8.
inline uint32_t ldr_x(unsigned rt, unsigned rn, unsigned offset_bytes) {
    return 0xF9400000U | ((offset_bytes / 8U) << 10) | (rn << 5) | rt;
}
inline uint32_t str_x(unsigned rt, unsigned rn, unsigned offset_bytes) {
    return 0xF9000000U | ((offset_bytes / 8U) << 10) | (rn << 5) | rt;
}

// STP X16, X17, [SP, #-16]! / LDP X16, X17, [SP], #16
constexpr uint32_t kStpX16X17PreIndex = 0xA9BF47F0U;
constexpr uint32_t kLdpX16X17PostIndex = 0xA8C147F0U;
// STP X16, X30, [SP, #-16]! / LDP X16, X30, [SP], #16 (X30 = LR)
constexpr uint32_t kStpX16X30PreIndex = 0xA9BF7BF0U;
constexpr uint32_t kLdpX16X30PostIndex = 0xA8C17BF0U;

// ORR Xd, XZR, Xm: moves Xm into Xd.
inline uint32_t mov_x(unsigned rd, unsigned rm) {
    return 0xAA0003E0U | (rm << 16) | rd;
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
