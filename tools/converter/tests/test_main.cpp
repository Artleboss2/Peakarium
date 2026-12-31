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
        if (island_signed < 0 ||
            static_cast<uint64_t>(island_signed) + 24 > container.size()) {
            expect(false, tag + ": island address lies inside the container");
            continue;
        }
        const uint64_t island = static_cast<uint64_t>(island_signed);
        saw_island = true;
        expect(islands != nullptr && island >= islands->vmaddr &&
                   island + 24 <= islands->vmaddr + islands->vmsize,
               tag + ": site branch targets __PEAKARIUM_TEXT");
        if (islands == nullptr) continue;

        uint64_t back_pc = 0;
        if (site.kind == SiteKind::TpRead) {
            expect(rd32(container, static_cast<size_t>(island)) ==
                       a64::mrs_tpidrro_el0(site.reg),
                   tag + ": TP read island starts with mrs tpidrro_el0");
            expect(rd32(container, static_cast<size_t>(island + 4)) ==
                       a64::and_clear_low_three_bits(site.reg),
                   tag + ": TP read island clears the low three bits");
            expect(rd32(container, static_cast<size_t>(island + 8)) ==
                       a64::ldr_x(site.reg, site.reg, a64::kTsdSlot6Offset),
                   tag + ": TP read island loads TSD slot 6");
            back_pc = island + 12;
        } else if (site.kind == SiteKind::TpWrite) {
            expect(rd32(container, static_cast<size_t>(island)) == a64::kStpX16X17PreIndex,
                   tag + ": TP write island saves x16/x17");
            expect(rd32(container, static_cast<size_t>(island + 4)) ==
                       a64::mov_x(16, site.reg),
                   tag + ": TP write island moves the value into x16");
            expect(rd32(container, static_cast<size_t>(island + 8)) ==
                       a64::mrs_tpidrro_el0(17),
                   tag + ": TP write island reads tpidrro_el0");
            expect(rd32(container, static_cast<size_t>(island + 12)) ==
                       a64::and_clear_low_three_bits(17),
                   tag + ": TP write island clears the low three bits");
            expect(rd32(container, static_cast<size_t>(island + 16)) ==
                       a64::str_x(16, 17, a64::kTsdSlot6Offset),
                   tag + ": TP write island stores TSD slot 6");
            expect(rd32(container, static_cast<size_t>(island + 20)) ==
                       a64::kLdpX16X17PostIndex,
                   tag + ": TP write island restores x16/x17");
            back_pc = island + 24;
        } else if (site.kind == SiteKind::Svc) {
            expect(rd32(container, static_cast<size_t>(island)) == a64::kStpX16X30PreIndex,
                   tag + ": SVC island saves x16 and LR (x30)");
            const uint32_t adrp = rd32(container, static_cast<size_t>(island + 4));
            expect((adrp & 0x9F00001FU) == 0x90000010U, tag + ": SVC island adrp x16");
            const int64_t immlo = static_cast<int64_t>((adrp >> 29) & 3U);
            const int64_t immhi = static_cast<int64_t>((adrp >> 5) & 0x7FFFFU);
            int64_t pages = (immhi << 2) | immlo;
            if ((pages & (int64_t(1) << 20)) != 0) pages -= (int64_t(1) << 21);
            const uint64_t page =
                ((island + 4) & ~uint64_t(0xFFF)) + static_cast<uint64_t>(pages << 12);
            const uint32_t ldr = rd32(container, static_cast<size_t>(island + 8));
            expect((ldr & 0xFFC003FFU) == 0xF9400210U,
                   tag + ": SVC island loads the helper from the slot");
            const uint64_t offset = static_cast<uint64_t>((ldr >> 10) & 0xFFFU) * 8U;
            expect(page + offset == slot, tag + ": SVC island targets the syscall slot");
            expect(rd32(container, static_cast<size_t>(island + 12)) == a64::kBlrX16,
                   tag + ": SVC island calls the helper with blr x16");
            expect(rd32(container, static_cast<size_t>(island + 16)) == a64::kLdpX16X30PostIndex,
                   tag + ": SVC island restores x16 and LR (x30)");
            back_pc = island + 20;
        }
        int64_t back_delta = 0;
        if (!decode_b(rd32(container, static_cast<size_t>(back_pc)), back_delta)) {
            expect(false, tag + ": island ends with a branch back");
            continue;
        }
        const uint64_t back_target =
            static_cast<uint64_t>(static_cast<int64_t>(back_pc) + back_delta);
        expect(back_target == site_off + 4,
               tag + ": island branches back to the instruction after the site");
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
    if (g_failures != 0) {
        std::cout << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "all converter tests passed\n";
    return 0;
}
