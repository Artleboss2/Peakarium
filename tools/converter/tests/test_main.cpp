// SPDX-License-Identifier: GPL-2.0-or-later
#include "a64.hpp"
#include "converter.hpp"
#include "elf_writer.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace peakarium;

namespace {

int g_failures = 0;

void expect(bool condition, const std::string& what) {
    if (!condition) {
        ++g_failures;
        std::cout << "FAIL " << what << "\n";
    }
}

uint32_t rd32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}
uint64_t rd64(const std::vector<uint8_t>& b, size_t off) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= static_cast<uint64_t>(b[off + i]) << (8 * i);
    return value;
}

std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    in.seekg(0, std::ios::end);
    const std::streamoff length = in.tellg();
    if (length < 0) return {};
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> out(static_cast<size_t>(length));
    if (length > 0) in.read(reinterpret_cast<char*>(out.data()), length);
    if (!in) return {};
    return out;
}

struct Segment {
    std::string name;
    uint64_t vmaddr = 0;
    uint64_t vmsize = 0;
    uint64_t fileoff = 0;
    uint64_t filesize = 0;
    uint32_t maxprot = 0;
    uint32_t initprot = 0;
};

std::vector<Segment> parse_segments(const std::vector<uint8_t>& container) {
    std::vector<Segment> out;
    if (container.size() < 32) return out;
    const uint32_t ncmds = rd32(container, 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= container.size(); ++i) {
        const uint32_t cmd = rd32(container, off);
        const uint32_t size = rd32(container, off + 4);
        if (size < 8 || off + size > container.size()) break;
        if (cmd == 0x19 && size >= 72) {
            Segment seg;
            const char* raw = reinterpret_cast<const char*>(container.data() + off + 8);
            size_t len = 0;
            while (len < 16 && raw[len] != 0) ++len;
            seg.name.assign(raw, len);
            seg.vmaddr = rd64(container, off + 24);
            seg.vmsize = rd64(container, off + 32);
            seg.fileoff = rd64(container, off + 40);
            seg.filesize = rd64(container, off + 48);
            seg.maxprot = rd32(container, off + 56);
            seg.initprot = rd32(container, off + 60);
            out.push_back(seg);
        }
        off += size;
    }
    return out;
}

const Segment* find_segment(const std::vector<Segment>& segments, const std::string& name) {
    for (const Segment& segment : segments) {
        if (segment.name == name) return &segment;
    }
    return nullptr;
}

bool decode_b(uint32_t word, int64_t& delta) {
    if ((word & 0xFC000000U) != 0x14000000U) return false;
    int32_t imm = static_cast<int32_t>(word & 0x03FFFFFFU);
    if ((imm & 0x02000000) != 0) imm -= 0x04000000;
    delta = static_cast<int64_t>(imm) * 4;
    return true;
}

size_t site_island_bytes(const Site& site) {
    switch (site.kind) {
        case SiteKind::TpRead: return 20;
        case SiteKind::TpWrite: return 32;
        case SiteKind::TpReadX18: return 32;
        case SiteKind::TpWriteX18: return 32;
        case SiteKind::Svc: return 24;
        case SiteKind::NopRead: return 0;
        case SiteKind::X18Small: return 36;
        case SiteKind::X18Literal: return 56;
        case SiteKind::X18Big: return 88;
        case SiteKind::X18CondBranch: return 40;
    }
    return 0;
}

bool has_refusal(const Analysis& analysis, const std::string& needle) {
    for (const std::string& reason : analysis.elf.reasons) {
        if (reason.find(needle) != std::string::npos) return true;
    }
    return false;
}

void dump_refusals(const Analysis& analysis) {
    for (const std::string& reason : analysis.elf.reasons) {
        std::cout << "  refusal: " << reason << "\n";
    }
}

// Verifies the Mach-O container, the call-site branches, every island and the
// branch back to the instruction after each site.
void verify_container(const Analysis& analysis, const std::vector<uint8_t>& container,
                      const std::string& tag) {
    expect(!container.empty(), tag + ": container is not empty");
    if (container.empty()) return;
    expect(rd32(container, 0) == 0xFEEDFACFU, tag + ": Mach-O 64 magic");
    expect(rd32(container, 4) == 0x0100000CU, tag + ": CPU type is arm64");
    expect(rd32(container, 12) == 6U, tag + ": file type is MH_DYLIB");
    expect(container.size() % kContainerPage == 0, tag + ": file size is 16 KiB aligned");

    const std::vector<Segment> segments = parse_segments(container);
    const Segment* text = find_segment(segments, "__TEXT");
    const Segment* islands = find_segment(segments, "__PEAKARIUM_TEXT");
    const Segment* data = find_segment(segments, "__PEAKARIUM_DATA");
    expect(text != nullptr && text->vmaddr == 0 && text->fileoff == 0 && text->initprot == 5 &&
               text->maxprot == 5,
           tag + ": __TEXT is r-x at address 0");
    expect(data != nullptr && data->initprot == 3 && data->maxprot == 3 &&
               data->fileoff == data->vmaddr,
           tag + ": __PEAKARIUM_DATA is rw");
    expect(find_segment(segments, "__LINKEDIT") != nullptr, tag + ": __LINKEDIT exists");

    bool any_guest = false;
    for (const Segment& segment : segments) {
        if (segment.name.rfind("__GUEST_", 0) != 0) continue;
        any_guest = true;
        expect(segment.fileoff == segment.vmaddr, tag + ": guest segment fileoff equals vmaddr");
        expect(segment.filesize <= segment.vmsize, tag + ": guest segment filesize <= vmsize");
        expect(segment.vmaddr >= kContainerHeaderShift,
               tag + ": guest segment sits above the Mach-O header");
    }
    expect(any_guest, tag + ": a __GUEST_n segment exists");

    if (data == nullptr) return;
    expect(std::memcmp(container.data() + data->fileoff, kContainerMagic, 8) == 0,
           tag + ": container header magic");
    expect(rd32(container, static_cast<size_t>(data->fileoff + 8)) == kContainerVersion,
           tag + ": container header version");
    expect(rd64(container, static_cast<size_t>(data->fileoff + 16)) == kContainerHeaderShift,
           tag + ": container header guest bias offset");
    const uint64_t slot = rd64(container, static_cast<size_t>(data->fileoff + 24));
    expect(slot >= data->vmaddr && slot + 8 <= data->vmaddr + data->vmsize,
           tag + ": syscall slot lies inside __PEAKARIUM_DATA");

    bool saw_island = false;
    for (const Site& site : analysis.sites) {
        const uint64_t site_off = kContainerHeaderShift + site.vaddr;
        if (site_off + 4 > container.size()) {
            expect(false, tag + ": rewrite site lies inside the container");
            continue;
        }
        const uint32_t word = rd32(container, static_cast<size_t>(site_off));
        if (site.kind == SiteKind::NopRead) {
            expect(word == a64::kNop, tag + ": discarded TPIDR read becomes NOP");
            continue;
        }
        int64_t delta = 0;
        if (!decode_b(word, delta)) {
            expect(false, tag + ": call site is rewritten to a branch");
            continue;
        }
        const int64_t island_signed = static_cast<int64_t>(site_off) + delta;
        const uint64_t island_bytes = site_island_bytes(site);
        if (island_signed < 0 ||
            static_cast<uint64_t>(island_signed) + island_bytes > container.size()) {
            expect(false, tag + ": island address lies inside the container");
            continue;
        }
        const uint64_t island = static_cast<uint64_t>(island_signed);
        saw_island = true;
        expect(islands != nullptr && island >= islands->vmaddr &&
                   island + island_bytes <= islands->vmaddr + islands->vmsize,
               tag + ": site branch targets __PEAKARIUM_TEXT");
        if (islands == nullptr) continue;

        auto w = [&](size_t index) {
            return rd32(container, static_cast<size_t>(island + index * 4));
        };
        auto check_branch = [&](size_t index, uint64_t target, const std::string& what) {
            int64_t d = 0;
            expect(decode_b(w(index), d), tag + ": " + what + " is a branch");
            const uint64_t pc = island + index * 4;
            const uint64_t got =
                static_cast<uint64_t>(static_cast<int64_t>(pc) + d);
            expect(got == target, tag + ": " + what + " targets the expected address");
        };

        if (site.kind == SiteKind::TpRead) {
            const unsigned r = site.reg;
            expect(w(0) == a64::mrs_tpidrro_el0(r), tag + ": TP read starts with mrs tpidrro_el0");
            expect(w(1) == a64::and_clear_low_three_bits(r),
                   tag + ": TP read clears the low three bits");
            expect(w(2) == a64::ldr_x(r, r, a64::kTsdSlot6Offset),
                   tag + ": TP read loads the thread block pointer from TSD slot 6");
            expect(w(3) == a64::ldr_x(r, r, a64::kThreadBlockTpOffset),
                   tag + ": TP read loads the guest TP from the block");
            check_branch(4, site_off + 4, "TP read branch back");
            continue;
        }
        if (site.kind == SiteKind::TpWrite) {
            expect(w(0) == a64::kStpX16X17PreIndex, tag + ": TP write saves x16/x17");
            expect(w(1) == a64::mov_x(16, site.reg),
                   tag + ": TP write moves the value into x16");
            expect(w(2) == a64::mrs_tpidrro_el0(17),
                   tag + ": TP write reads tpidrro_el0");
            expect(w(3) == a64::and_clear_low_three_bits(17),
                   tag + ": TP write clears the low three bits");
            expect(w(4) == a64::ldr_x(17, 17, a64::kTsdSlot6Offset),
                   tag + ": TP write loads the thread block pointer from TSD slot 6");
            expect(w(5) == a64::str_x(16, 17, a64::kThreadBlockTpOffset),
                   tag + ": TP write stores the guest TP in the block");
            expect(w(6) == a64::kLdpX16X17PostIndex, tag + ": TP write restores x16/x17");
            check_branch(7, site_off + 4, "TP write branch back");
            continue;
        }
        if (site.kind == SiteKind::TpReadX18) {
            expect(w(0) == a64::kStpX16X17PreIndex, tag + ": TP/x18 read saves x16/x17");
            expect(w(1) == a64::mrs_tpidrro_el0(16), tag + ": TP/x18 read reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(16),
                   tag + ": TP/x18 read clears the low three bits");
            expect(w(3) == a64::ldr_x(16, 16, a64::kTsdSlot6Offset),
                   tag + ": TP/x18 read loads the thread block pointer");
            expect(w(4) == a64::ldr_x(17, 16, a64::kThreadBlockTpOffset),
                   tag + ": TP/x18 read loads the guest TP");
            expect(w(5) == a64::str_x(17, 16, a64::kThreadBlockX18Offset),
                   tag + ": TP/x18 read stores the guest x18");
            expect(w(6) == a64::kLdpX16X17PostIndex, tag + ": TP/x18 read restores x16/x17");
            check_branch(7, site_off + 4, "TP/x18 read branch back");
            continue;
        }
        if (site.kind == SiteKind::TpWriteX18) {
            expect(w(0) == a64::kStpX16X17PreIndex, tag + ": TP/x18 write saves x16/x17");
            expect(w(1) == a64::mrs_tpidrro_el0(16), tag + ": TP/x18 write reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(16),
                   tag + ": TP/x18 write clears the low three bits");
            expect(w(3) == a64::ldr_x(16, 16, a64::kTsdSlot6Offset),
                   tag + ": TP/x18 write loads the thread block pointer");
            expect(w(4) == a64::ldr_x(17, 16, a64::kThreadBlockX18Offset),
                   tag + ": TP/x18 write loads the guest x18");
            expect(w(5) == a64::str_x(17, 16, a64::kThreadBlockTpOffset),
                   tag + ": TP/x18 write stores the guest TP");
            expect(w(6) == a64::kLdpX16X17PostIndex, tag + ": TP/x18 write restores x16/x17");
            check_branch(7, site_off + 4, "TP/x18 write branch back");
            continue;
        }
        if (site.kind == SiteKind::Svc) {
            expect(w(0) == a64::kStpX16X30PreIndex,
                   tag + ": SVC island saves x16 and LR (x30)");
            const uint32_t adrp = w(1);
            expect((adrp & 0x9F00001FU) == 0x90000010U, tag + ": SVC island adrp x16");
            const int64_t immlo = static_cast<int64_t>((adrp >> 29) & 3U);
            const int64_t immhi = static_cast<int64_t>((adrp >> 5) & 0x7FFFFU);
            int64_t pages = (immhi << 2) | immlo;
            if ((pages & (int64_t(1) << 20)) != 0) pages -= (int64_t(1) << 21);
            const uint64_t page =
                ((island + 4) & ~uint64_t(0xFFF)) + static_cast<uint64_t>(pages << 12);
            const uint32_t ldr = w(2);
            expect((ldr & 0xFFC003FFU) == 0xF9400210U,
                   tag + ": SVC island loads the helper from the slot");
            const uint64_t offset = static_cast<uint64_t>((ldr >> 10) & 0xFFFU) * 8U;
            expect(page + offset == slot, tag + ": SVC island targets the syscall slot");
            expect(w(3) == a64::kBlrX16, tag + ": SVC island calls the helper with blr x16");
            expect(w(4) == a64::kLdpX16X30PostIndex,
                   tag + ": SVC island restores x16 and LR (x30)");
            check_branch(5, site_off + 4, "SVC branch back");
            continue;
        }
        if (site.kind == SiteKind::X18Small) {
            const a64::X18Info info = a64::analyze_x18(site.word);
            a64::X18Scratch scratch;
            expect(info.uses, tag + ": small x18 site instruction uses x18");
            expect(a64::choose_x18_scratch(site.word, info, false, scratch),
                   tag + ": small x18 site has scratch registers");
            const unsigned b = scratch.block;
            const unsigned v = scratch.value;
            expect(w(0) == a64::stp_pre_index(b, v, 31, -16),
                   tag + ": x18 small saves scratch registers");
            expect(w(1) == a64::mrs_tpidrro_el0(b), tag + ": x18 small reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(b),
                   tag + ": x18 small clears the low three bits");
            expect(w(3) == a64::ldr_x(b, b, a64::kTsdSlot6Offset),
                   tag + ": x18 small loads the thread block pointer");
            if (info.pc_relative == a64::X18PcRelative::Adr ||
                info.pc_relative == a64::X18PcRelative::Adrp) {
                uint64_t target_runtime = 0;
                expect(a64::x18_pc_relative_target(site.word, info.pc_relative, site_off,
                                                   target_runtime),
                       tag + ": x18 PC-relative target is computable");
                uint32_t expected_adrp = 0;
                expect(a64::encode_adrp(island + 4 * 4,
                                        target_runtime & ~uint64_t(0xFFF), v,
                                        expected_adrp) &&
                           w(4) == expected_adrp,
                       tag + ": x18 PC-relative island builds the target page");
                expect(w(5) == a64::add_imm(v, v,
                                            static_cast<unsigned>(target_runtime & 0xFFFU)),
                       tag + ": x18 PC-relative island adds the page offset");
                if (info.pc_relative == a64::X18PcRelative::Adrp) {
                    expect((target_runtime & 0xFFFU) == 0,
                           tag + ": adrp target is page aligned");
                }
                expect(w(6) == a64::str_x(v, b, a64::kThreadBlockX18Offset),
                       tag + ": x18 PC-relative stores the guest x18");
                expect(w(7) == a64::ldp_post_index(b, v, 31, 16),
                       tag + ": x18 PC-relative restores scratch registers");
                check_branch(8, site_off + 4, "x18 PC-relative branch back");
                continue;
            }
            expect(w(4) == a64::ldr_x(v, b, a64::kThreadBlockX18Offset),
                   tag + ": x18 small loads the guest x18");
            uint32_t rewritten = 0;
            expect(a64::rewrite_x18_instruction(site.word, info, v, site_off,
                                                island + 5 * 4, rewritten) &&
                       w(5) == rewritten,
                   tag + ": x18 small executes the rewritten instruction");
            if (info.pc_relative == a64::X18PcRelative::None) {
                const uint32_t changed = (w(5) ^ site.word) & ~info.x18_bits;
                expect(changed == 0, tag + ": x18 small changes only x18 fields");
            }
            expect(!a64::uses_x18(w(5)), tag + ": x18 small rewritten instruction has no x18");
            expect(w(6) == a64::str_x(v, b, a64::kThreadBlockX18Offset),
                   tag + ": x18 small stores the guest x18");
            expect(w(7) == a64::ldp_post_index(b, v, 31, 16),
                   tag + ": x18 small restores scratch registers");
            check_branch(8, site_off + 4, "x18 small branch back");
            continue;
        }
        if (site.kind == SiteKind::X18Literal) {
            const a64::X18Info info = a64::analyze_x18(site.word);
            a64::X18Scratch scratch;
            expect(info.uses && info.pc_relative == a64::X18PcRelative::Literal,
                   tag + ": literal x18 site is a PC-relative literal load");
            expect(a64::choose_x18_scratch(site.word, info, false, scratch),
                   tag + ": literal x18 site has scratch registers");
            const unsigned b = scratch.block;
            const unsigned v = scratch.value;
            expect(w(0) == a64::stp_pre_index(b, v, 31, -16),
                   tag + ": x18 literal saves scratch registers");
            expect(w(1) == a64::mrs_tpidrro_el0(b),
                   tag + ": x18 literal reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(b),
                   tag + ": x18 literal clears the low three bits");
            expect(w(3) == a64::ldr_x(b, b, a64::kTsdSlot6Offset),
                   tag + ": x18 literal loads the thread block pointer");
            expect(w(4) == a64::ldr_x(v, b, a64::kThreadBlockX18Offset),
                   tag + ": x18 literal loads the guest x18");
            uint64_t target_runtime = 0;
            expect(a64::x18_pc_relative_target(site.word, info.pc_relative, site_off,
                                               target_runtime),
                   tag + ": x18 literal target is computable");
            uint32_t expected_adrp = 0;
            expect(a64::encode_adrp(island + 5 * 4,
                                    target_runtime & ~uint64_t(0xFFF), b,
                                    expected_adrp) &&
                       w(5) == expected_adrp,
                   tag + ": x18 literal builds the target page");
            expect(w(6) == a64::add_imm(b, b,
                                        static_cast<unsigned>(target_runtime & 0xFFFU)),
                   tag + ": x18 literal adds the page offset");
            uint32_t expected_load = 0;
            expect(a64::ldr_literal_load((site.word >> 30) & 3U, v, b, expected_load) &&
                       w(7) == expected_load,
                   tag + ": x18 literal performs the matching indirect load");
            expect(w(8) == a64::mrs_tpidrro_el0(b),
                   tag + ": x18 literal reloads tpidrro_el0");
            expect(w(9) == a64::and_clear_low_three_bits(b),
                   tag + ": x18 literal clears the low three bits again");
            expect(w(10) == a64::ldr_x(b, b, a64::kTsdSlot6Offset),
                   tag + ": x18 literal reloads the thread block pointer");
            expect(w(11) == a64::str_x(v, b, a64::kThreadBlockX18Offset),
                   tag + ": x18 literal stores the loaded value as guest x18");
            expect(w(12) == a64::ldp_post_index(b, v, 31, 16),
                   tag + ": x18 literal restores scratch registers");
            check_branch(13, site_off + 4, "x18 literal branch back");
            continue;
        }
        if (site.kind == SiteKind::X18Big) {
            const a64::X18Info info = a64::analyze_x18(site.word);
            a64::X18Scratch scratch;
            expect(info.uses, tag + ": big x18 site instruction uses x18");
            expect(a64::gpr_field_has_value(site.word, info.field_bits, 31),
                   tag + ": big x18 site names an SP/XZR field");
            expect(a64::choose_x18_scratch(site.word, info, true, scratch),
                   tag + ": big x18 site has scratch registers");
            const unsigned a = scratch.extra;
            const unsigned b = scratch.block;
            const unsigned v = scratch.value;
            expect(w(0) == a64::stp_pre_index(a, b, 31,
                                               -static_cast<int64_t>(
                                                   a64::kX18BigScratchOffset)),
                   tag + ": x18 big saves scratch registers on the stack");
            expect(w(1) == a64::mrs_tpidrro_el0(a), tag + ": x18 big reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(a),
                   tag + ": x18 big clears the low three bits");
            expect(w(3) == a64::ldr_x(a, a, a64::kTsdSlot6Offset),
                   tag + ": x18 big loads the thread block pointer");
            expect(w(4) == a64::ldr_x(b, a, a64::kThreadBlockSaveTopOffset),
                   tag + ": x18 big loads the block save top");
            expect(w(5) == a64::sub_imm(b, b, a64::kThreadBlockSaveChunk),
                   tag + ": x18 big reserves a block save chunk");
            expect(w(6) == a64::str_x(b, a, a64::kThreadBlockSaveTopOffset),
                   tag + ": x18 big publishes the block save top");
            expect(w(7) == a64::str_x(v, b, 16),
                   tag + ": x18 big spills scratch V into the block save area");
            expect(w(8) == a64::ldr_x(v, 31, 0),
                   tag + ": x18 big reads scratch A from the guest stack");
            expect(w(9) == a64::str_x(v, b, 0),
                   tag + ": x18 big copies scratch A into the block save area");
            expect(w(10) == a64::ldr_x(v, 31, 8),
                   tag + ": x18 big reads scratch B from the guest stack");
            expect(w(11) == a64::str_x(v, b, 8),
                   tag + ": x18 big copies scratch B into the block save area");
            expect(w(12) == a64::add_imm(31, 31, a64::kX18BigScratchOffset),
                   tag + ": x18 big restores the guest SP");
            expect(w(13) == a64::ldr_x(v, a, a64::kThreadBlockX18Offset),
                   tag + ": x18 big loads the guest x18");
            uint32_t rewritten = 0;
            expect(a64::rewrite_x18_instruction(site.word, info, v, site_off,
                                                island + 14 * 4, rewritten) &&
                       w(14) == rewritten,
                   tag + ": x18 big executes the rewritten instruction");
            if (info.pc_relative == a64::X18PcRelative::None) {
                const uint32_t changed = (w(14) ^ site.word) & ~info.x18_bits;
                expect(changed == 0, tag + ": x18 big changes only x18 fields");
            }
            expect(!a64::uses_x18(w(14)), tag + ": x18 big rewritten instruction has no x18");
            expect(a64::gpr_field_has_value(w(14), info.field_bits, 31),
                   tag + ": x18 big keeps the SP/XZR field value");
            expect(w(15) == a64::str_x(v, a, a64::kThreadBlockX18Offset),
                   tag + ": x18 big stores the guest x18");
            expect(w(16) == a64::add_imm(v, b, a64::kThreadBlockSaveChunk),
                   tag + ": x18 big computes the old block save top");
            expect(w(17) == a64::str_x(v, a, a64::kThreadBlockSaveTopOffset),
                   tag + ": x18 big restores the block save top");
            expect(w(18) == a64::ldr_x(v, b, 16),
                   tag + ": x18 big restores scratch V from the block save area");
            expect(w(19) == a64::ldr_x(a, b, 0),
                   tag + ": x18 big restores scratch A from the block save area");
            expect(w(20) == a64::ldr_x(b, b, 8),
                   tag + ": x18 big restores scratch B from the block save area");
            check_branch(21, site_off + 4, "x18 big branch back");
            continue;
        }
        if (site.kind == SiteKind::X18CondBranch) {
            const a64::X18Info info = a64::analyze_x18(site.word);
            a64::X18Scratch scratch;
            expect(info.uses && info.cond_branch,
                   tag + ": conditional x18 site is a compare/test branch");
            uint64_t original_target = 0;
            expect(a64::cond_branch_target(site.vaddr, site.word, original_target) &&
                       original_target == site.target,
                   tag + ": conditional x18 site stores its guest target");
            expect(a64::choose_x18_scratch(site.word, info, false, scratch),
                   tag + ": conditional x18 site has scratch registers");
            const unsigned b = scratch.block;
            const unsigned v = scratch.value;
            expect(w(0) == a64::stp_pre_index(b, v, 31, -16),
                   tag + ": x18 cond saves scratch registers");
            expect(w(1) == a64::mrs_tpidrro_el0(b), tag + ": x18 cond reads tpidrro_el0");
            expect(w(2) == a64::and_clear_low_three_bits(b),
                   tag + ": x18 cond clears the low three bits");
            expect(w(3) == a64::ldr_x(b, b, a64::kTsdSlot6Offset),
                   tag + ": x18 cond loads the thread block pointer");
            expect(w(4) == a64::ldr_x(v, b, a64::kThreadBlockX18Offset),
                   tag + ": x18 cond loads the guest x18");
            uint32_t local = 0;
            expect(a64::rewrite_cond_branch_local(site.word, v, 12, local) &&
                       w(5) == local,
                   tag + ": x18 cond tests the placeholder and branches to its local stub");
            expect(w(6) == a64::ldp_post_index(b, v, 31, 16),
                   tag + ": x18 cond not-taken path restores scratch registers");
            check_branch(7, site_off + 4, "x18 cond not-taken branch back");
            expect(w(8) == a64::ldp_post_index(b, v, 31, 16),
                   tag + ": x18 cond taken path restores scratch registers");
            check_branch(9, kContainerHeaderShift + site.target,
                         "x18 cond taken branch to guest target");
            continue;
        }
        expect(false, tag + ": unknown site kind");
    }
    if (islands != nullptr) {
        expect(saw_island, tag + ": __PEAKARIUM_TEXT holds at least one island");
    }
}

void test_fixture_conversion(const std::string& dir) {
    const std::vector<uint8_t> bytes = read_file(dir + "/libprobe.so");
    expect(!bytes.empty(), "fixture libprobe.so is readable");
    Analysis analysis = analyze_elf(bytes);
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "libprobe.so analysis has no refusals");
    expect(analysis.tp_reads == 1, "libprobe.so has one TPIDR_EL0 read");
    expect(analysis.tp_writes == 1, "libprobe.so has one TPIDR_EL0 write");
    expect(analysis.svcs == 1, "libprobe.so has one svc #0");
    expect(!analysis.function_ranges.empty() &&
               analysis.function_ranges[0].end - analysis.function_ranges[0].start >= 0x50,
           "libprobe.so ranges cover every probe function");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "libprobe.so conversion reports no error: " + error);
    verify_container(analysis, container, "libprobe.so");
}

void test_stripped_fixture(const std::string& dir) {
    const std::vector<uint8_t> bytes = read_file(dir + "/libprobe_stripped.so");
    expect(!bytes.empty(), "fixture libprobe_stripped.so is readable");
    Analysis analysis = analyze_elf(bytes);
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "stripped fixture analysis has no refusals");
    expect(analysis.elf.find_section(".symtab") == nullptr,
           "stripped fixture has no .symtab");
    expect(analysis.elf.find_section(".eh_frame") != nullptr,
           "stripped fixture keeps .eh_frame");
    expect(!analysis.function_ranges.empty() &&
               analysis.function_ranges[0].end - analysis.function_ranges[0].start >= 0x50,
           "stripped fixture recovers every function range from .eh_frame");
    expect(analysis.tp_reads == 1 && analysis.tp_writes == 1 && analysis.svcs == 1,
           "stripped fixture rewrites the same sites");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "stripped fixture conversion reports no error: " + error);
    verify_container(analysis, container, "libprobe_stripped.so");
}

void test_synthetic_rewrites() {
    test::ElfSpec spec;
    spec.code = {a64::mrs_tpidr_el0(3), a64::msr_tpidr_el0(7), a64::svc(0), a64::kRet};
    spec.symbols.push_back({"synthetic_fn", 0x1000, 16});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "synthetic ELF analysis has no refusals");
    expect(analysis.tp_reads == 1 && analysis.tp_writes == 1 && analysis.svcs == 1,
           "synthetic ELF finds all three rewrite sites");
    expect(analysis.nop_reads == 0, "synthetic ELF has no discarded reads");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "synthetic ELF converts: " + error);
    verify_container(analysis, container, "synthetic");
}

void test_discarded_read_becomes_nop() {
    test::ElfSpec spec;
    spec.code = {a64::mrs_tpidr_el0(31), a64::kRet};
    spec.symbols.push_back({"discard_fn", 0x1000, 8});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "discarded-read ELF analysis has no refusals");
    expect(analysis.nop_reads == 1 && analysis.tp_reads == 0,
           "MRS xzr, TPIDR_EL0 is counted as a discarded read");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "discarded-read ELF converts: " + error);
    verify_container(analysis, container, "discarded-read");
    const std::vector<Segment> segments = parse_segments(container);
    expect(find_segment(segments, "__PEAKARIUM_TEXT") == nullptr,
           "no island segment is emitted when every site becomes a NOP");
}

void test_nonzero_svc_refused() {
    test::ElfSpec spec;
    spec.code = {a64::svc(5), a64::kRet};
    spec.symbols.push_back({"bad_svc", 0x1000, 8});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "svc #5 is refused");
    expect(has_refusal(analysis, "non-zero immediate"), "refusal names the svc immediate");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(),
           "refused analysis produces no container");
}

void test_text_relocation_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.symbols.push_back({"reloc_fn", 0x1000, 4});
    spec.text_relocations.push_back(0x1000);
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "text relocation is refused");
    expect(has_refusal(analysis, "text relocations target executable memory"),
           "refusal names the text relocation");
}

void test_writable_executable_segment_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.symbols.push_back({"wx_fn", 0x1000, 4});
    std::vector<uint8_t> elf = test::build_test_elf(spec);
    test::put32(elf, 64 + 4, 7);  // PT_LOAD flags: PF_R | PF_W | PF_X
    Analysis analysis = analyze_elf(elf);
    expect(!analysis.ok(), "W+X PT_LOAD is refused");
    expect(has_refusal(analysis, "writable and executable"),
           "refusal names the writable and executable segment");
}

void test_dynamic_textrel_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.symbols.push_back({"textrel_fn", 0x1000, 4});
    spec.include_textrel_dynamic = true;
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "DT_TEXTREL is refused");
    expect(has_refusal(analysis, "DT_TEXTREL"), "refusal names DT_TEXTREL");
}

void test_unaligned_function_range_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet, a64::kRet};
    spec.symbols.push_back({"odd_fn", 0x1002, 4});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "function range starting mid-instruction is refused");
    expect(has_refusal(analysis, "not 4-byte aligned"), "refusal names the unaligned range");
}

void test_malformed_eh_frame_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.symbols.push_back({"eh_fn", 0x1000, 4});
    spec.include_eh_frame = true;
    spec.eh_frame = {0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00};
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "malformed .eh_frame is refused");
    expect(has_refusal(analysis, "malformed .eh_frame"), "refusal names .eh_frame");
}

void test_no_function_ranges_refused() {
    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.include_symtab = false;
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "ELF without function ranges is refused");
    expect(has_refusal(analysis, "no function ranges found"), "refusal names function ranges");
}

void test_invalid_inputs_refused() {
    Analysis garbage = analyze_elf({1, 2, 3, 4});
    expect(!garbage.ok() && has_refusal(garbage, "smaller than an ELF64 header"),
           "short file is refused");

    test::ElfSpec spec;
    spec.code = {a64::kRet};
    spec.symbols.push_back({"fn", 0x1000, 4});
    std::vector<uint8_t> wrong_machine = test::build_test_elf(spec);
    test::put16(wrong_machine, 18, 62);  // EM_X86_64
    Analysis x86 = analyze_elf(wrong_machine);
    expect(!x86.ok() && has_refusal(x86, "not an AArch64 ELF file"),
           "x86-64 ELF is refused");

    std::vector<uint8_t> exec_type = test::build_test_elf(spec);
    test::put16(exec_type, 16, 2);  // ET_EXEC
    Analysis executable = analyze_elf(exec_type);
    expect(!executable.ok() && has_refusal(executable, "not a shared object"),
           "ET_EXEC file is refused");
}

struct X18Case {
    uint32_t word;
    bool uses;
    const char* instruction;
};

void test_x18_decoder() {
    // Encodings checked against GNU binutils 2.42 (aarch64-linux-gnu-as and
    // objdump). Words whose fixed (should-be-one) fields hold 18 are not uses:
    // STLRB 0x0892ec2c, STXR 0xc8054820, LDXR 0xc8527c20, LDXP 0xc8720440 and
    // SMULH 0x9b4e4856. SVE and SME encodings are not decoded.
    const X18Case cases[] = {
        // Data Processing -- Immediate.
        {0x10000012, true, "adr x18, #0"},
        {0x90000012, true, "adrp x18, #0"},
        {0x91000412, true, "add x18, x0, #1"},
        {0x91000640, true, "add x0, x18, #1"},
        {0x92401c12, true, "and x18, x0, #0xff"},
        {0xd204ce40, true, "eor x0, x18, #0xf0f0f0f0f0f0f0f0"},
        {0x92800012, true, "mov x18, #-1"},
        {0xf2a24692, true, "movk x18, #0x1234, lsl #16"},
        {0xd3410c12, true, "ubfx x18, x0, #1, #3"},
        {0xb3410e40, true, "bfxil x0, x18, #1, #3"},
        {0x93d20c20, true, "extr x0, x1, x18, #3"},
        {0x91810412, true, "addg x18, x0, #0x10, #1"},
        {0x91810640, true, "addg x0, x18, #0x10, #1"},
        // Branches, Exception Generating and System instructions.
        {0xd61f0240, true, "br x18"},
        {0xd63f0240, true, "blr x18"},
        {0xd65f0240, true, "ret x18"},
        {0xd71f0a53, true, "braa x18, x19"},
        {0xd71f0812, true, "braa x0, x18"},
        {0xb4000012, true, "cbz x18, ..."},
        {0x36280012, true, "tbz w18, #5, ..."},
        {0xd53bd052, true, "mrs x18, tpidr_el0"},
        {0xd51b4212, true, "msr nzcv, x18"},
        {0xd50b7432, true, "dc zva, x18"},
        {0xd5287512, true, "sysl x18, #0, C7, C5, #0"},
        // Data Processing -- Register.
        {0x8b010012, true, "add x18, x0, x1"},
        {0x8b120020, true, "add x0, x1, x18"},
        {0x8a320020, true, "bic x0, x1, x18"},
        {0x9a120020, true, "adc x0, x1, x18"},
        {0xda120020, true, "sbc x0, x1, x18"},
        {0x9ad20820, true, "udiv x0, x1, x18"},
        {0x9ad22c20, true, "ror x0, x1, x18"},
        {0xdac00012, true, "rbit x18, x0"},
        {0x5ac01240, true, "clz w0, w18"},
        {0xdac10012, true, "pacia x18, x0"},
        {0xdac10240, true, "pacia x0, x18"},
        {0x9a920020, true, "csel x0, x1, x18, eq"},
        {0xfa520000, true, "ccmp x0, x18, #0, eq"},
        {0xfa450a40, true, "ccmp x18, #5, #0, eq"},
        {0xba008640, true, "rmif x18, #1, #0"},
        {0x3a000a4d, true, "setf8 w18"},
        {0x9b024820, true, "madd x0, x1, x2, x18"},
        {0x9b02c820, true, "msub x0, x1, x2, x18"},
        {0x9b2e4856, true, "smaddl x22, w2, w14, x18"},
        {0x9ba2c820, true, "umsubl x0, w1, w2, x18"},
        {0x9b4e7c52, true, "smulh x18, x2, x14"},
        {0x9b4e7e56, true, "smulh x22, x18, x14"},
        {0x9b527c56, true, "smulh x22, x2, x18"},
        // Scalar Floating-Point and Advanced SIMD (GPR operands only).
        {0x1e6a0240, false, "fcvtns s0, d18 (FPRCVT, FP operands only)"},
        {0x1e760012, false, "fcvtzs s18, d0 (FPRCVT, FP operands only)"},
        {0x9e660012, true, "fmov x18, d0"},
        {0x9e670240, true, "fmov d0, x18"},
        {0x9e780012, true, "fcvtzs x18, d0"},
        {0x9e620240, true, "scvtf d0, x18"},
        {0x9e42fe40, true, "scvtf d0, x18, #1"},
        {0x9e58fc12, true, "fcvtzs x18, d0, #1"},
        {0x1e230240, true, "ucvtf s0, w18"},
        {0x1e380012, true, "fcvtzs w18, s0"},
        {0x1e260012, true, "fmov w18, s0"},
        {0x1e270240, true, "fmov s0, w18"},
        {0x1e7e0012, true, "fjcvtzs w18, d0"},
        {0x0e043c12, true, "mov w18, v0.s[0]"},
        {0x4e012c12, true, "smov x18, v0.b[0]"},
        {0x4e010e40, true, "dup v0.16b, w18"},
        {0x4e080e40, true, "dup v0.2d, x18"},
        {0x4e181e40, true, "mov v0.d[1], x18"},
        {0x4e183c12, true, "mov x18, v0.d[1]"},
        // Loads and Stores.
        {0xf9400012, true, "ldr x18, [x0]"},
        {0xb9400012, true, "ldr w18, [x0]"},
        {0x39400012, true, "ldrb w18, [x0]"},
        {0xb9800012, true, "ldrsw x18, [x0]"},
        {0xf9400240, true, "ldr x0, [x18]"},
        {0xf9000640, true, "str x0, [x18, #8]"},
        {0xf85f8240, true, "ldur x0, [x18, #-8]"},
        {0xf8408412, true, "ldr x18, [x0], #8"},
        {0xf8726820, true, "ldr x0, [x1, x18]"},
        {0xf8327820, true, "str x0, [x1, x18, lsl #3]"},
        {0x58000f12, true, "ldr x18, <literal>"},
        {0xf9800240, true, "prfm pldl1keep, [x18]"},
        {0xf9800252, true, "prfm pstl2keep, [x18]"},
        {0xf8b26812, true, "prfm pstl2keep, [x0, x18]"},
        {0xa9404c12, true, "ldp x18, x19, [x0]"},
        {0xa9404813, true, "ldp x19, x18, [x0]"},
        {0xa9400640, true, "ldp x0, x1, [x18]"},
        {0x69404c12, true, "ldpsw x18, x19, [x0]"},
        {0x3dc00240, true, "ldr q0, [x18]"},
        {0xfd400252, true, "ldr d18, [x18]"},
        {0x3cf26800, true, "ldr q0, [x0, x18]"},
        {0xf9400252, true, "ldr x18, [x18]"},
        {0xf8326a52, true, "str x18, [x18, x18]"},
        {0xf8320020, true, "ldadd x18, x0, [x1]"},
        {0xf8200032, true, "ldadd x0, x18, [x1]"},
        {0xf8200241, true, "ldadd x0, x1, [x18]"},
        {0xc8b27c20, true, "cas x18, x0, [x1]"},
        {0xc8a07c32, true, "cas x0, x18, [x1]"},
        {0xc8a07e41, true, "cas x0, x1, [x18]"},
        {0xc8127c20, true, "stxr w18, x0, [x1]"},
        {0xc8007c32, true, "stxr w0, x18, [x1]"},
        {0xc8320440, true, "stxp w18, x0, x1, [x2]"},
        {0xc8200452, true, "stxp w0, x18, x1, [x2]"},
        {0xc8204841, true, "stxp w0, x1, x18, [x2]"},
        {0xc85f7c12, true, "ldxr x18, [x0]"},
        {0xc87f4c12, true, "ldxp x18, x19, [x0]"},
        {0xc87f4813, true, "ldxp x19, x18, [x0]"},
        {0xc8dffc12, true, "ldar x18, [x0]"},
        {0xc89ffe40, true, "stlr x0, [x18]"},
        {0x4c407240, true, "ld1 {v0.16b}, [x18]"},
        {0x4cd27000, true, "ld1 {v0.16b}, [x0], x18"},
        {0x0dd20000, true, "ld1 {v0.b}[0], [x0], x18"},
        {0x4c928800, true, "st2 {v0.4s-v1.4s}, [x0], x18"},
        {0xd9200832, true, "stg x18, [x1]"},
        {0xd9200a40, true, "stg x0, [x18]"},
        {0xd9600032, true, "ldg x18, [x1]"},
        {0xf8200412, true, "ldraa x18, [x0]"},
        {0xf8a00640, true, "ldrab x0, [x18]"},
        {0x48327c94, true, "casp x18, x19, x20, x21, [x4]"},
        {0x48207c92, true, "casp x0, x1, x18, x19, [x4]"},
        {0xF83F9030, true, "st64b x16, [x1] (block covers x18)"},
        {0xF83F9020, false, "st64b x0, [x1] (block excludes x18)"},
        {0xD5480012, true, "sysp #0, C0, C0, #0, x18, x19 (pair)"},
        {0xD5700011, true, "mrrs x17, x18, s2_0_c0_c0_0 (pair covers x18)"},
        {0xD5500012, true, "msrr s2_0_c0_c0_0, x18, x19 (pair)"},
        {0xD5480000, false, "sysp #0, C0, C0, #0, x0, x1 (pair excludes x18)"},
        {0xD5700000, false, "mrrs x0, x1, s2_0_c0_c0_0 (pair excludes x18)"},
        // FP/SIMD register 18 is not x18.
        {0x1e604012, false, "fmov d18, d0"},
        {0x1e604240, false, "fmov d0, d18"},
        {0x1e612812, false, "fadd d18, d0, d1"},
        {0x4e21d412, false, "fadd v18.4s, v0.4s, v1.4s"},
        {0x3dc00012, false, "ldr q18, [x0]"},
        {0xfd000012, false, "str d18, [x0]"},
        {0xad004c12, false, "stp q18, q19, [x0]"},
        {0xfc616812, false, "ldr d18, [x0, x1]"},
        {0x3cc10412, false, "ldr q18, [x0], #16"},
        {0x4cc17812, false, "ld1 {v18.4s}, [x0], x1"},
        {0x4d40c812, false, "ld1r {v18.4s}, [x0]"},
        {0x0e043e40, false, "mov w0, v18.s[0]"},
        {0x4e010c12, false, "dup v18.16b, w0"},
        {0x4e012e40, false, "smov x0, v18.b[0]"},
        {0x4e183e40, false, "mov x0, v18.d[1]"},
        {0x9e660240, false, "fmov x0, d18"},
        {0x9e670012, false, "fmov d18, x0"},
        {0x9e780240, false, "fcvtzs x0, d18"},
        {0x9e620012, false, "scvtf d18, x0"},
        {0x1e230012, false, "ucvtf s18, w0"},
        {0x1e7e0240, false, "fjcvtzs w0, d18"},
        // Immediate and prefetch fields that hold 18.
        {0x91004820, false, "add x0, x1, #18"},
        {0xd2800240, false, "mov x0, #18"},
        {0xf9404820, false, "ldr x0, [x1, #144]"},
        {0xb9004820, false, "str w0, [x1, #72]"},
        {0x8b024820, false, "add x0, x1, x2, lsl #18"},
        {0xf9800012, false, "prfm pstl2keep, [x0]"},
        {0xd8000232, false, "prfm pstl2keep, <literal>"},
        {0xf8800012, false, "prfum pstl2keep, [x0]"},
        {0x36900240, false, "tbz w0, #18, ..."},
        // Fixed fields set to 18 (non-canonical encodings).
        {0x0892ec2c, false, "stlrb w12, [x1] (Rs/Rt2 fixed)"},
        {0xc8054820, false, "stxr w5, x0, [x1] (Rt2 fixed)"},
        {0xc8527c20, false, "ldxr x0, [x1] (Rs fixed)"},
        {0xc8720440, false, "ldxp x0, x1, [x2] (Rs fixed)"},
        {0x9b4e4856, false, "smulh x22, x2, x14 (Ra fixed)"},
        // No x18 register at all.
        {0xf9400420, false, "ldr x0, [x1, #8]"},
        {0xf85f8020, false, "ldur x0, [x1, #-8]"},
        {0xa9090440, false, "stp x0, x1, [x2, #144]"},
        {0xf8200041, false, "ldadd x0, x1, [x2]"},
        {0xc8a07c41, false, "cas x0, x1, [x2]"},
        {0xc8007c41, false, "stxr w0, x1, [x2]"},
        {0xc8200861, false, "stxp w0, x1, x2, [x3]"},
        {0xc85f7c20, false, "ldxr x0, [x1]"},
        {0xc87f0440, false, "ldxp x0, x1, [x2]"},
        {0xc8dffc20, false, "ldar x0, [x1]"},
        {0xc89ffc20, false, "stlr x0, [x1]"},
        {0x9b020c20, false, "madd x0, x1, x2, x3"},
        {0xd71f0801, false, "braa x0, x1"},
        {0xd53b4200, false, "mrs x0, nzcv"},
        {0x4c407000, false, "ld1 {v0.16b}, [x0]"},
        {0x4cc17000, false, "ld1 {v0.16b}, [x0], x1"},
        {0x0dc18000, false, "ld1 {v0.s}[0], [x0], x1"},
    };
    for (const X18Case& c : cases) {
        char what[160];
        std::snprintf(what, sizeof what, "x18 decoder: %08x %s %s", c.word, c.instruction,
                      c.uses ? "uses x18" : "does not use x18");
        expect(a64::uses_x18(c.word) == c.uses, what);
    }
}

void test_x18_rewrite_simple() {
    test::ElfSpec spec;
    // add x18, x0, #1 ; ret
    spec.code = {0x91000412, a64::kRet};
    spec.symbols.push_back({"x18_fn", 0x1000, 8});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "x18 use is rewritten, not refused");
    expect(analysis.x18_uses == 1 && analysis.x18_rewrites == 1 &&
               analysis.x18_refusals == 0 && analysis.first_x18 == 0x1000,
           "x18 simple rewrite counts one use at 0x1000");
    expect(analysis.sites.size() == 1 && analysis.sites[0].kind == SiteKind::X18Small,
           "x18 simple use gets a small island");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "x18 simple ELF converts: " + error);
    verify_container(analysis, container, "x18-simple");
}

void test_x18_rewrite_multiple() {
    test::ElfSpec spec;
    // ret ; ldr x18, [x0] ; str x18, [x0, #8] ; ret
    spec.code = {a64::kRet, 0xf9400012, 0xf9000412, a64::kRet};
    spec.symbols.push_back({"x18_multi", 0x1000, 16});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "multiple x18 uses are rewritten, not refused");
    expect(analysis.x18_uses == 2 && analysis.x18_rewrites == 2 &&
               analysis.x18_refusals == 0 && analysis.first_x18 == 0x1004,
           "x18 uses are counted with the first address");
    expect(analysis.sites.size() == 2 && analysis.sites[0].kind == SiteKind::X18Small &&
               analysis.sites[1].kind == SiteKind::X18Small,
           "both x18 memory uses get small islands");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "multiple x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-multiple");
}

void test_x18_rewrite_big_and_mov() {
    test::ElfSpec spec;
    // ldr x18, [sp, #8] ; mov x0, x18 ; ret
    spec.code = {a64::ldr_x(18, 31, 8), 0xaa1203e0, a64::kRet};
    spec.symbols.push_back({"x18_big_fn", 0x1000, 12});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "x18 uses with SP/XZR fields are rewritten");
    expect(analysis.x18_uses == 2 && analysis.x18_rewrites == 2 &&
               analysis.x18_refusals == 0,
           "big x18 uses are counted as rewritten");
    expect(analysis.sites.size() == 2 && analysis.sites[0].kind == SiteKind::X18Big &&
               analysis.sites[1].kind == SiteKind::X18Big,
           "x18 uses naming a 31 field get big islands");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "big x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-big");
}

void test_x18_rewrite_cond_branches() {
    test::ElfSpec spec;
    spec.code = {
        a64::encode_cbz(true, false, 18, 8),   // cbz x18, +8
        a64::encode_cbz(false, true, 18, 8),   // cbnz w18, +8
        a64::encode_tbz(false, 18, 5, 8),      // tbz w18, #5, +8
        a64::encode_tbz(true, 18, 40, 4),      // tbnz x18, #40, +4
        a64::kRet,
    };
    spec.symbols.push_back({"x18_cond", 0x1000, static_cast<uint64_t>(spec.code.size()) * 4});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "x18 compare/test branches are rewritten");
    expect(analysis.x18_uses == 4 && analysis.x18_rewrites == 4 &&
               analysis.x18_refusals == 0,
           "four conditional x18 uses are rewritten");
    expect(analysis.sites.size() == 4, "four conditional x18 sites");
    for (const Site& site : analysis.sites) {
        expect(site.kind == SiteKind::X18CondBranch, "conditional x18 site kind");
    }
    if (analysis.sites.size() == 4) {
        expect(analysis.sites[0].target == 0x1008, "cbz x18 target");
        expect(analysis.sites[1].target == 0x100c, "cbnz w18 target");
        expect(analysis.sites[2].target == 0x1010, "tbz w18 target");
        expect(analysis.sites[3].target == 0x1010, "tbnz x18 target");
    }
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "conditional x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-cond");

    test::ElfSpec back;
    // ret ; cbz x18, -4 (backwards branch to the first instruction)
    back.code = {a64::kRet, a64::encode_cbz(true, false, 18, -4)};
    back.symbols.push_back({"x18_cond_back", 0x1000, 8});
    Analysis back_analysis = analyze_elf(test::build_test_elf(back));
    if (!back_analysis.ok()) dump_refusals(back_analysis);
    expect(back_analysis.ok(), "backward conditional x18 branch is rewritten");
    expect(back_analysis.sites.size() == 1 && back_analysis.sites[0].target == 0x1000,
           "backward conditional x18 target is decoded");
    std::string back_error;
    const std::vector<uint8_t> back_container = build_container(back_analysis, back_error);
    expect(back_error.empty(), "backward conditional x18 ELF converts: " + back_error);
    verify_container(back_analysis, back_container, "x18-cond-back");
}

void test_x18_branch_refused() {
    test::ElfSpec spec;
    spec.code = {
        0xD61F0240,  // br x18
        0xD63F0240,  // blr x18
        0xD65F0240,  // ret x18
        0x74000012,  // compare-branch-register family with Rt = x18
        0x75000012,  // compare-register-immediate branch family with Rt = x18
    };
    spec.symbols.push_back({"x18_branch", 0x1000, 20});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "x18 uses in branch instructions are refused");
    expect(analysis.x18_uses == 5 && analysis.x18_rewrites == 0 &&
               analysis.x18_refusals == 5 && analysis.first_x18_refusal == 0x1000,
           "branch x18 refusals are counted");
    expect(has_refusal(analysis,
                       "x18 use in a branch instruction is not rewritten yet (5 uses, first at 0x1000)"),
           "branch x18 refusal names the count and address");
    expect(analysis.elf.reasons.size() == 1, "branch refusals share one reason");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(), "branch x18 refusal produces no container");
}

void test_x18_multi_register_refused() {
    test::ElfSpec spec;
    spec.code = {
        0x48327c94,  // casp x18, x19, x20, x21, [x4]
        0xF83F9032,  // st64b x18, [x1]
        0xF83F9240,  // st64b x0, [x18]
        0x19320C20,  // rcwcasp x18, x19, x0, x1, [x1]
        0xF832B020,  // st64bv x18, x0, [x1]
        0xF83FD032,  // ld64b x18, [x1]
        0xF83F9030,  // st64b x16, [x1] (block covers x16..x23, including x18)
        0xF83FD02E,  // ld64b x14, [x1] (block covers x14..x21, including x18)
        0xD5480012,  // sysp #0, C0, C0, #0, x18, x19
        0xD5700011,  // mrrs x17, x18, s2_0_c0_c0_0 (pair covers x18)
        0xD5500012,  // msrr s2_0_c0_c0_0, x18, x19
    };
    spec.symbols.push_back({"x18_multi_reg", 0x1000, 44});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "x18 uses in multi-register instructions are refused");
    expect(analysis.x18_uses == 11 && analysis.x18_rewrites == 0 &&
               analysis.x18_refusals == 11 && analysis.first_x18_refusal == 0x1000,
           "multi-register x18 refusals are counted");
    expect(has_refusal(analysis,
                       "x18 use in a multi-register instruction is not rewritten yet (11 uses, first at 0x1000)"),
           "multi-register x18 refusal names the count and address");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(),
           "multi-register x18 refusal produces no container");
}

void test_x18_atomic_single_rewritten() {
    test::ElfSpec spec;
    // rcwcas x18, x0, [x1] ; ret
    spec.code = {0x19320820, a64::kRet};
    spec.symbols.push_back({"x18_rcwcas", 0x1000, 8});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "single-register RCW CAS with x18 is rewritten");
    expect(analysis.x18_uses == 1 && analysis.x18_rewrites == 1 &&
               analysis.x18_refusals == 0 && analysis.sites.size() == 1 &&
               analysis.sites[0].kind == SiteKind::X18Small,
           "RCW CAS x18 gets a small island");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "RCW CAS x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-rcwcas");

    test::ElfSpec lse128;
    // rcwclrp x0, x18, [x1] ; ret
    lse128.code = {0x19329020, a64::kRet};
    lse128.symbols.push_back({"x18_rcwclrp", 0x1000, 8});
    Analysis lse_analysis = analyze_elf(test::build_test_elf(lse128));
    if (!lse_analysis.ok()) dump_refusals(lse_analysis);
    expect(lse_analysis.ok(), "RCWCLRP with x18 is rewritten");
    expect(lse_analysis.x18_uses == 1 && lse_analysis.x18_rewrites == 1 &&
               lse_analysis.x18_refusals == 0 && lse_analysis.sites.size() == 1 &&
               lse_analysis.sites[0].kind == SiteKind::X18Small,
           "RCWCLRP x18 gets a small island");
    std::string lse_error;
    const std::vector<uint8_t> lse_container = build_container(lse_analysis, lse_error);
    expect(lse_error.empty(), "RCWCLRP x18 ELF converts: " + lse_error);
    verify_container(lse_analysis, lse_container, "x18-rcwclrp");
}

void test_x18_pc_relative_rewritten() {
    // Direct rewrite checks: the PC-relative immediate is adjusted so the
    // instruction reaches the same target from its island address.
    const a64::X18Info adr = a64::analyze_x18(0x10000092);  // adr x18, +16
    expect(adr.uses && adr.pc_relative == a64::X18PcRelative::Adr,
           "PC-relative: adr x18 is classified as ADR");
    uint32_t rewritten = 0;
    uint32_t expected_adr = 0;
    expect(a64::encode_adr(0x1100, 0x1010, 17, expected_adr),
           "PC-relative: adr encode helper");
    expect(a64::rewrite_x18_instruction(0x10000092, adr, 17, 0x1000, 0x1100,
                                        rewritten) &&
               rewritten == expected_adr,
           "PC-relative: adr target is preserved from the new PC");
    uint32_t adrp_word = 0;
    expect(a64::encode_adrp(0x1000, 0x2000, 18, adrp_word),
           "PC-relative: adrp encode helper");
    const a64::X18Info adrp = a64::analyze_x18(adrp_word);
    expect(adrp.uses && adrp.pc_relative == a64::X18PcRelative::Adrp,
           "PC-relative: adrp x18 is classified as ADRP");
    uint32_t expected_adrp = 0;
    expect(a64::encode_adrp(0x2400, 0x2000, 17, expected_adrp),
           "PC-relative: adrp expected encoding");
    expect(a64::rewrite_x18_instruction(adrp_word, adrp, 17, 0x1000, 0x2400,
                                        rewritten) &&
               rewritten == expected_adrp,
           "PC-relative: adrp page is preserved from the new page");
    const uint32_t lit_word = 0x58000000U | (2U << 5) | 18U;  // ldr x18, +8
    const a64::X18Info lit = a64::analyze_x18(lit_word);
    expect(lit.uses && lit.pc_relative == a64::X18PcRelative::Literal,
           "PC-relative: ldr literal x18 is classified as literal");
    expect(a64::rewrite_x18_instruction(lit_word, lit, 17, 0x1000, 0x1100,
                                        rewritten),
           "PC-relative: ldr literal rewrite fits");
    const uint32_t lit_expected =
        0x58000000U | ((static_cast<uint32_t>(-62) & 0x7FFFFU) << 5) | 17U;
    expect(rewritten == lit_expected,
           "PC-relative: ldr literal offset is adjusted from the new PC");
    expect(!a64::rewrite_x18_instruction(lit_word, lit, 17, 0x1000, 0x2000000,
                                         rewritten),
           "PC-relative: ldr literal out of range is rejected");

    test::ElfSpec spec;
    spec.code = {0x10000092, adrp_word, lit_word, a64::kRet};
    spec.symbols.push_back({"x18_pc_rel", 0x1000, 16});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "PC-relative x18 instructions are rewritten");
    expect(analysis.x18_uses == 3 && analysis.x18_rewrites == 3 &&
               analysis.x18_refusals == 0 && analysis.sites.size() == 3,
           "PC-relative x18 uses are counted as rewritten");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "PC-relative x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-pc-relative");
}

void test_x18_pc_relative_large_rewritten() {
    test::ElfSpec spec;
    const size_t words = 0x140000 / 4;  // 1.25 MiB image, past the 1 MiB literal range
    spec.code.assign(words, a64::kNop);
    spec.code[0] = 0x58000052;  // ldr x18, +8
    uint32_t adr_word = 0;
    expect(a64::encode_adr(0x1004, 0x100c, 18, adr_word), "large image adr encode helper");
    spec.code[1] = adr_word;    // adr x18, +8
    spec.code[2] = 0x18000052;  // ldr w18, +8
    spec.code[3] = a64::kRet;
    spec.symbols.push_back({"x18_pc_large", 0x1000, words * 4});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "large-image PC-relative x18 instructions are rewritten");
    expect(analysis.x18_uses == 3 && analysis.x18_rewrites == 3 &&
               analysis.x18_refusals == 0 && analysis.sites.size() == 3,
           "large-image PC-relative x18 uses are counted as rewritten");
    size_t literals = 0;
    for (const Site& site : analysis.sites) {
        if (site.kind == SiteKind::X18Literal) ++literals;
    }
    expect(literals == 2, "large-image literal loads get literal islands");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "large-image PC-relative x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-pc-large");
}

void test_x18_pair_fields_rewritten() {
    test::ElfSpec spec;
    // ldp x18, x19, [x0] ; ldp x19, x18, [x0] ; ret
    spec.code = {0xa9404c12, 0xa9404813, a64::kRet};
    spec.symbols.push_back({"x18_pair", 0x1000, 12});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "x18 in load-pair fields is rewritten");
    expect(analysis.x18_uses == 2 && analysis.x18_rewrites == 2 &&
               analysis.x18_refusals == 0 && analysis.sites.size() == 2,
           "load-pair x18 uses are counted");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "load-pair x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-pair");
}

void test_x18_tp_combined_and_tpidrro_refused() {
    test::ElfSpec spec;
    spec.code = {a64::mrs_tpidr_el0(18), a64::msr_tpidr_el0(18), a64::kRet};
    spec.symbols.push_back({"x18_tp", 0x1000, 12});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "TPIDR_EL0 moves through x18 are rewritten");
    expect(analysis.tp_reads == 0 && analysis.tp_writes == 0,
           "TPIDR_EL0/x18 sites are not counted as plain TP sites");
    expect(analysis.x18_uses == 2 && analysis.x18_rewrites == 2 &&
               analysis.x18_refusals == 0 && analysis.sites.size() == 2,
           "TPIDR_EL0/x18 sites are counted as x18 rewrites");
    if (analysis.sites.size() == 2) {
        expect(analysis.sites[0].kind == SiteKind::TpReadX18,
               "mrs x18, TPIDR_EL0 gets a combined read island");
        expect(analysis.sites[1].kind == SiteKind::TpWriteX18,
               "msr TPIDR_EL0, x18 gets a combined write island");
    }
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "TPIDR_EL0/x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-tp");

    test::ElfSpec bad;
    // mrs x18, TPIDRRO_EL0 ; ret
    bad.code = {0xD53BD072, a64::kRet};
    bad.symbols.push_back({"x18_tpidrro", 0x1000, 8});
    Analysis bad_analysis = analyze_elf(test::build_test_elf(bad));
    expect(!bad_analysis.ok(), "mrs x18, TPIDRRO_EL0 is refused");
    expect(bad_analysis.x18_uses == 1 && bad_analysis.x18_rewrites == 0 &&
               bad_analysis.x18_refusals == 1 && bad_analysis.first_x18_refusal == 0x1000,
           "TPIDRRO_EL0 x18 refusal is counted");
    expect(has_refusal(bad_analysis,
                       "x18 use in an unsupported thread-pointer instruction is not rewritten yet (1 use, first at 0x1000)"),
           "TPIDRRO_EL0 x18 refusal names the count and address");
    std::string bad_error;
    const std::vector<uint8_t> bad_container = build_container(bad_analysis, bad_error);
    expect(bad_container.empty() && !bad_error.empty(),
           "TPIDRRO_EL0 x18 refusal produces no container");
}

void test_x18_classification_and_encoders() {
    const a64::X18Info add = a64::analyze_x18(0x91000412);  // add x18, x0, #1
    expect(add.uses && !add.branch && !add.cond_branch && !add.multi_register &&
               !add.unsupported_tp,
           "classification: add x18 is a plain use");
    expect(add.x18_bits == 0x1FU,
           "classification: add x18 marks the Rd field");
    expect(add.field_bits == ((0x1FU << 5) | 0x1FU),
           "classification: add x18 tracks Rd and Rn fields");
    const a64::X18Info cbz = a64::analyze_x18(a64::encode_cbz(true, false, 18, 8));
    expect(cbz.uses && cbz.cond_branch && !cbz.branch && cbz.x18_bits == 0x1FU,
           "classification: cbz x18 is a conditional branch");
    const a64::X18Info br = a64::analyze_x18(0xD61F0240);  // br x18
    expect(br.uses && br.branch && !br.cond_branch,
           "classification: br x18 is a branch");
    const a64::X18Info casp = a64::analyze_x18(0x48327c94);  // casp x18, x19, ...
    expect(casp.uses && casp.multi_register, "classification: casp x18 is multi-register");
    const a64::X18Info ls64 = a64::analyze_x18(0xF83F9032);  // st64b x18, [x1]
    expect(ls64.uses && ls64.multi_register, "classification: st64b x18 is multi-register");
    const a64::X18Info sysp = a64::analyze_x18(0xD5480012);  // sysp ..., x18, x19
    expect(sysp.uses && sysp.multi_register, "classification: sysp pair is multi-register");
    const a64::X18Info mrrs = a64::analyze_x18(0xD5700011);  // mrrs x17, x18, ...
    expect(mrrs.uses && mrrs.multi_register, "classification: mrrs pair covering x18 is multi-register");
    const a64::X18Info msrr = a64::analyze_x18(0xD5500012);  // msrr ..., x18, x19
    expect(msrr.uses && msrr.multi_register, "classification: msrr pair is multi-register");
    const a64::X18Info fprcvt_src = a64::analyze_x18(0x1E6A0240);  // fcvtns s0, d18
    expect(!fprcvt_src.uses, "classification: FPRCVT FP source is not a GPR x18 use");
    const a64::X18Info fprcvt_dst = a64::analyze_x18(0x1E760012);  // fcvtzs s18, d0
    expect(!fprcvt_dst.uses, "classification: FPRCVT FP destination is not a GPR x18 use");
    const a64::X18Info rcwpair = a64::analyze_x18(0x19320C20);  // rcwcasp x18, ...
    expect(rcwpair.uses && rcwpair.multi_register,
           "classification: rcwcasp x18 is multi-register");
    const a64::X18Info tpidrro = a64::analyze_x18(0xD53BD072);  // mrs x18, tpidrro_el0
    expect(tpidrro.uses && tpidrro.unsupported_tp,
           "classification: TPIDRRO_EL0 x18 is unsupported");
    const a64::X18Info tpidr = a64::analyze_x18(a64::mrs_tpidr_el0(18));
    expect(tpidr.uses && !tpidr.unsupported_tp && !tpidr.branch && !tpidr.multi_register,
           "classification: TPIDR_EL0 x18 is handled by the TP island");

    a64::X18Scratch scratch;
    expect(a64::choose_x18_scratch(0x91000412, add, false, scratch) &&
               scratch.block == 16 && scratch.value == 17,
           "scratch: add x18 chooses x16/x17");
    expect(a64::substitute_x18_fields(0x91000412, add, 17) == 0x91000411U,
           "substitute: add x18, x0, #1 becomes add x17, x0, #1");
    const uint32_t big_word = a64::ldr_x(18, 31, 8);
    const a64::X18Info big = a64::analyze_x18(big_word);
    expect(big.uses && a64::gpr_field_has_value(big_word, big.field_bits, 31),
           "scratch: big instruction names a 31 field");
    expect(a64::choose_x18_scratch(big_word, big, true, scratch) &&
               scratch.extra == 16 && scratch.block == 17 && scratch.value == 15,
           "scratch: big instruction chooses three distinct registers");
    expect(a64::substitute_x18_fields(big_word, big, 15) == a64::ldr_x(15, 31, 8),
           "substitute: big instruction keeps the SP field and replaces x18");
    expect(!a64::uses_x18(a64::substitute_x18_fields(big_word, big, 15)),
           "substitute: rewritten big instruction has no x18");

    // Known encodings verified with GNU as/objdump (aarch64-linux-gnu).
    expect(a64::stp_pre_index(3, 5, 31, -16) == 0xA9BF17E3U, "stp pre-index encoding");
    expect(a64::ldp_post_index(3, 5, 31, 16) == 0xA8C117E3U, "ldp post-index encoding");
    expect(a64::stp_pre_index(7, 16, 31, -16) == 0xA9BF43E7U, "stp pre-index x7/x16 encoding");
    expect(a64::ldp_post_index(7, 16, 31, 16) == 0xA8C143E7U, "ldp post-index x7/x16 encoding");
    expect(a64::stp_pre_index(16, 17, 31, -16) == a64::kStpX16X17PreIndex,
           "stp x16/x17 constant matches encoder");
    expect(a64::ldp_post_index(16, 17, 31, 16) == a64::kLdpX16X17PostIndex,
           "ldp x16/x17 constant matches encoder");
    expect(a64::stp_pre_index(3, 5, 31, -512) == 0xA9A017E3U,
           "stp pre-index -512 encoding");
    expect(a64::sub_imm(5, 5, 32) == 0xD10080A5U, "sub immediate encoding");
    expect(a64::add_imm(31, 31, 16) == 0x910043FFU, "add sp #16 encoding");
    expect(a64::add_imm(31, 31, 512) == 0x910803FFU, "add sp #512 encoding");
    expect(a64::add_imm(17, 5, 32) == 0x910080B1U, "add block save top encoding");
    expect(a64::ldr_x(17, 31, 0) == 0xF94003F1U, "ldr [sp] encoding");
    expect(a64::ldr_x(17, 31, 8) == 0xF94007F1U, "ldr [sp, #8] encoding");
    expect(a64::ldr_x(17, 16, 48) == 0xF9401A11U, "ldr [x16, #48] encoding");
    expect(a64::str_x(17, 16, 0) == 0xF9000211U, "str [x16] encoding");
    expect(a64::ldr_x(17, 16, 8) == 0xF9400611U, "ldr [x16, #8] encoding");
    expect(a64::str_x(17, 16, 16) == 0xF9000A11U, "str [x16, #16] encoding");
    expect(a64::mrs_tpidrro_el0(5) == 0xD53BD065U, "mrs tpidrro_el0 encoding");
    expect(a64::and_clear_low_three_bits(5) == 0x927DF0A5U, "and #~7 encoding");
    expect(a64::mov_x(0, 18) == 0xAA1203E0U, "mov x0, x18 encoding");
    expect(a64::mov_x(16, 31) == 0xAA1F03F0U, "mov x16, xzr encoding");
    expect(a64::encode_cbz(true, false, 17, 12) == 0xB4000071U, "cbz encoding");
    expect(a64::encode_cbz(false, true, 17, 12) == 0x35000071U, "cbnz w encoding");
    expect(a64::encode_tbz(false, 17, 5, 12) == 0x36280071U, "tbz w encoding");
    expect(a64::encode_tbz(true, 17, 40, 12) == 0xB7400071U, "tbnz x encoding");
    uint32_t local = 0;
    expect(a64::rewrite_cond_branch_local(0xB4000012, 17, 12, local) &&
               local == 0xB4000071U,
           "conditional branch local rewrite encoding");
    uint64_t target = 0;
    expect(a64::cond_branch_target(0x1000, a64::encode_cbz(true, false, 18, 8), target) &&
               target == 0x1008,
           "cbz target decoding (forward)");
    expect(a64::cond_branch_target(0x1004, a64::encode_tbz(true, 18, 40, -4), target) &&
               target == 0x1000,
           "tbnz target decoding (backward)");
}

void test_x18_simd_and_immediates_allowed() {
    test::ElfSpec spec;
    spec.code = {
        0x1e604012,  // fmov d18, d0
        0x9e780240,  // fcvtzs x0, d18
        0x3dc00012,  // ldr q18, [x0]
        0x0e043e40,  // mov w0, v18.s[0]
        0x4e010c12,  // dup v18.16b, w0
        0x91004820,  // add x0, x1, #18
        0xd2800240,  // mov x0, #18
        0xf9404820,  // ldr x0, [x1, #144]
        0xb9004820,  // str w0, [x1, #72]
        0x8b024820,  // add x0, x1, x2, lsl #18
        0xf9800012,  // prfm pstl2keep, [x0]
        0x0892ec2c,  // non-canonical stlrb (fixed fields set to 18)
        0x9b4e4856,  // non-canonical smulh (fixed Ra set to 18)
        a64::kRet,
    };
    spec.symbols.push_back({"x18_free", 0x1000, static_cast<uint64_t>(spec.code.size()) * 4});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "SIMD register 18 and immediates 18 are not refused");
    expect(analysis.x18_uses == 0, "SIMD register 18 and immediates 18 count as zero x18 uses");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "x18-free ELF converts: " + error);
    verify_container(analysis, container, "x18-free");
}

void test_x18_rewrite_combines_with_bad_svc() {
    test::ElfSpec spec;
    spec.code = {0x91000412, a64::svc(5), a64::kRet};  // add x18 ; svc #5 ; ret
    spec.symbols.push_back({"x18_svc_fn", 0x1000, 12});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "rewritten x18 plus a bad svc is still refused");
    expect(analysis.x18_uses == 1 && analysis.x18_rewrites == 1 &&
               analysis.x18_refusals == 0,
           "combined analysis still rewrites the x18 use");
    expect(has_refusal(analysis, "non-zero immediate"),
           "combined analysis reports the bad svc immediate");
    expect(!has_refusal(analysis, "x18 use in"), "combined analysis has no x18 refusal");
    expect(analysis.elf.reasons.size() == 1,
           "combined analysis lists only the svc refusal");
    expect(analysis.sites.size() == 1 && analysis.sites[0].kind == SiteKind::X18Small,
           "combined analysis keeps the x18 site for diagnostics");
}

void test_x18_eh_frame_only_rewritten() {
    test::ElfSpec spec;
    spec.code = {0x91000412, a64::kRet};  // add x18, x0, #1 ; ret
    spec.include_symtab = false;
    spec.include_eh_frame = true;
    // CIE: version 1, "zR", code align 1, data align -8, return reg 30,
    // augmentation length 1 with FDE encoding 0x03 (absolute u32).
    // FDE: CIE pointer 21, initial 0x1000, range 8, augmentation length 0.
    spec.eh_frame = {
        13, 0, 0, 0,              // CIE length
        0, 0, 0, 0,              // CIE id
        1,                        // version
        'z', 'R', 0,              // augmentation string
        1,                        // code alignment factor
        0x78,                     // data alignment factor (-8)
        30,                       // return address register
        1, 0x03,                  // augmentation length, FDE encoding
        13, 0, 0, 0,              // FDE length
        21, 0, 0, 0,              // CIE pointer
        0x00, 0x10, 0, 0,         // initial location 0x1000
        8, 0, 0, 0,               // address range 8
        0,                        // augmentation length
    };
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "x18 use in an .eh_frame-only ELF is rewritten");
    expect(analysis.x18_uses == 1 && analysis.x18_rewrites == 1 &&
               analysis.x18_refusals == 0 && analysis.first_x18 == 0x1000,
           "stripped x18 ELF finds and rewrites one use at 0x1000 from .eh_frame");
    expect(analysis.sites.size() == 1 && analysis.sites[0].kind == SiteKind::X18Small,
           "stripped x18 ELF gets a small island");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "stripped x18 ELF converts: " + error);
    verify_container(analysis, container, "x18-eh-frame");
}

void test_sve_sme_refused() {
    test::ElfSpec sve;
    sve.code = {0x25381255, a64::kRet};  // whilegt p5.b, x18, x24
    sve.symbols.push_back({"sve_fn", 0x1000, 8});
    Analysis sve_analysis = analyze_elf(test::build_test_elf(sve));
    expect(!sve_analysis.ok(), "SVE instruction is refused");
    expect(sve_analysis.sve_sme_instructions == 1 && sve_analysis.first_sve_sme == 0x1000,
           "SVE instruction is counted at 0x1000");
    expect(has_refusal(sve_analysis,
                       "SVE/SME instructions are not supported on the iPhone 11 (A13) (1 instruction, first at 0x1000)"),
           "SVE refusal names the count and address");
    std::string error;
    const std::vector<uint8_t> sve_container = build_container(sve_analysis, error);
    expect(sve_container.empty() && !error.empty(), "SVE refusal produces no container");

    test::ElfSpec sme;
    sme.code = {a64::kRet, 0xe062424b, a64::kRet};  // ret ; SME st1h [x18, ...] ; ret
    sme.symbols.push_back({"sme_fn", 0x1000, 12});
    Analysis sme_analysis = analyze_elf(test::build_test_elf(sme));
    expect(!sme_analysis.ok(), "SME instruction is refused");
    expect(sme_analysis.sve_sme_instructions == 1 && sme_analysis.first_sve_sme == 0x1004,
           "SME instruction is counted at 0x1004");
    expect(sme_analysis.x18_uses == 0, "SME word is counted as SVE/SME, not as a baseline x18 use");
    expect(has_refusal(sme_analysis, "(1 instruction, first at 0x1004)"),
           "SME refusal names the first address");
}

void test_x18_fixture(const std::string& dir) {
    const std::vector<uint8_t> bytes = read_file(dir + "/libprobe_x18.so");
    expect(!bytes.empty(), "fixture libprobe_x18.so is readable");
    Analysis analysis = analyze_elf(bytes);
    if (!analysis.ok()) dump_refusals(analysis);
    expect(analysis.ok(), "libprobe_x18.so converts without refusals");
    expect(analysis.x18_uses == 4 && analysis.x18_rewrites == 4 &&
               analysis.x18_refusals == 0,
           "libprobe_x18.so has four rewritten x18 uses");
    expect(!analysis.function_ranges.empty() &&
               analysis.first_x18 == analysis.function_ranges.front().start,
           "libprobe_x18.so first x18 use is the first instruction of pk_x18_add");
    expect(analysis.sites.size() == 4, "libprobe_x18.so has four x18 sites");
    int small = 0;
    int big = 0;
    for (const Site& site : analysis.sites) {
        if (site.kind == SiteKind::X18Small) ++small;
        if (site.kind == SiteKind::X18Big) ++big;
    }
    expect(small == 3 && big == 1,
           "libprobe_x18.so gets three small islands and one big island (mov x0, x18 names xzr)");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(error.empty(), "libprobe_x18.so converts: " + error);
    verify_container(analysis, container, "libprobe_x18.so");
}

}  // namespace

int main(int argc, char** argv) {
    const std::string fixtures = argc > 1 ? argv[1] : "tests/fixtures";
    test_fixture_conversion(fixtures);
    test_stripped_fixture(fixtures);
    test_synthetic_rewrites();
    test_discarded_read_becomes_nop();
    test_nonzero_svc_refused();
    test_text_relocation_refused();
    test_writable_executable_segment_refused();
    test_dynamic_textrel_refused();
    test_unaligned_function_range_refused();
    test_malformed_eh_frame_refused();
    test_no_function_ranges_refused();
    test_invalid_inputs_refused();
    test_x18_decoder();
    test_x18_classification_and_encoders();
    test_x18_rewrite_simple();
    test_x18_rewrite_multiple();
    test_x18_rewrite_big_and_mov();
    test_x18_rewrite_cond_branches();
    test_x18_branch_refused();
    test_x18_multi_register_refused();
    test_x18_atomic_single_rewritten();
    test_x18_pc_relative_rewritten();
    test_x18_pc_relative_large_rewritten();
    test_x18_pair_fields_rewritten();
    test_x18_tp_combined_and_tpidrro_refused();
    test_x18_simd_and_immediates_allowed();
    test_x18_rewrite_combines_with_bad_svc();
    test_x18_eh_frame_only_rewritten();
    test_sve_sme_refused();
    test_x18_fixture(fixtures);
    if (g_failures != 0) {
        std::cout << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "all converter tests passed\n";
    return 0;
}
