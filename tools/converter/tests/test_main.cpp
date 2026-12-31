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

void test_x18_use_refused() {
    test::ElfSpec spec;
    spec.code = {0x91000412, a64::kRet};  // add x18, x0, #1 ; ret
    spec.symbols.push_back({"x18_fn", 0x1000, 8});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "x18 use is refused");
    expect(analysis.x18_uses == 1 && analysis.first_x18 == 0x1000,
           "x18 refusal counts one use at 0x1000");
    expect(has_refusal(analysis,
                       "x18 is reserved on iOS and not rewritten yet (1 use, first at 0x1000)"),
           "x18 refusal names the count and address");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(), "x18 refusal produces no container");
}

void test_x18_multiple_uses_refused() {
    test::ElfSpec spec;
    // ret ; ldr x18, [x0] ; str x18, [x0, #8] ; ret
    spec.code = {a64::kRet, 0xf9400012, 0xf9000412, a64::kRet};
    spec.symbols.push_back({"x18_multi", 0x1000, 16});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "multiple x18 uses are refused");
    expect(analysis.x18_uses == 2 && analysis.first_x18 == 0x1004,
           "x18 uses are counted with the first address");
    expect(has_refusal(analysis,
                       "x18 is reserved on iOS and not rewritten yet (2 uses, first at 0x1004)"),
           "x18 refusal uses the plural and the first address");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(), "multiple x18 uses produce no container");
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

void test_x18_refusal_combines_with_svc() {
    test::ElfSpec spec;
    spec.code = {0x91000412, a64::svc(5), a64::kRet};  // add x18 ; svc #5 ; ret
    spec.symbols.push_back({"x18_svc_fn", 0x1000, 12});
    Analysis analysis = analyze_elf(test::build_test_elf(spec));
    expect(!analysis.ok(), "x18 plus a bad svc is refused");
    expect(analysis.x18_uses == 1 && has_refusal(analysis, "x18 is reserved on iOS"),
           "combined refusal still reports the x18 use");
    expect(has_refusal(analysis, "non-zero immediate"),
           "combined refusal still reports the bad svc immediate");
    expect(analysis.elf.reasons.size() == 2, "combined refusal lists both reasons at once");
}

void test_x18_eh_frame_only_refused() {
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
    expect(!analysis.ok(), "x18 use in an .eh_frame-only ELF is refused");
    expect(analysis.x18_uses == 1 && analysis.first_x18 == 0x1000,
           "stripped x18 ELF counts one use at 0x1000 from .eh_frame");
    expect(has_refusal(analysis, "x18 is reserved on iOS and not rewritten yet (1 use, first at 0x1000)"),
           "stripped x18 ELF refusal names the count and address");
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
    expect(!analysis.ok(), "libprobe_x18.so is refused");
    expect(analysis.x18_uses == 4, "libprobe_x18.so has four x18 uses");
    expect(!analysis.function_ranges.empty() &&
               analysis.first_x18 == analysis.function_ranges.front().start,
           "libprobe_x18.so first x18 use is the first instruction of pk_x18_add");
    expect(has_refusal(analysis, "x18 is reserved on iOS and not rewritten yet (4 uses, first at 0x"),
           "libprobe_x18.so refusal names four uses and the first address");
    std::string error;
    const std::vector<uint8_t> container = build_container(analysis, error);
    expect(container.empty() && !error.empty(), "libprobe_x18.so refusal produces no container");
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
    test_x18_use_refused();
    test_x18_multiple_uses_refused();
    test_x18_simd_and_immediates_allowed();
    test_x18_refusal_combines_with_svc();
    test_x18_eh_frame_only_refused();
    test_sve_sme_refused();
    test_x18_fixture(fixtures);
    if (g_failures != 0) {
        std::cout << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "all converter tests passed\n";
    return 0;
}
