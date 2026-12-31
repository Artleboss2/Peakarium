// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace peakarium {

constexpr uint64_t kContainerPage = 0x4000;        // 16 KiB, iOS page size
constexpr uint64_t kContainerHeaderShift = 0x4000; // guest vaddr 0 sits here
constexpr char kContainerMagic[8] = {'P', 'K', 'R', 'M', 'A', 'C', 'H', '1'};
constexpr uint32_t kContainerVersion = 1;

// One guest PT_LOAD segment as found in the ELF file.
struct LoadSegment {
    uint32_t flags = 0;  // ELF p_flags: PF_X=1, PF_W=2, PF_R=4
    uint64_t offset = 0;
    uint64_t vaddr = 0;
    uint64_t filesz = 0;
    uint64_t memsz = 0;
    uint64_t align = 0;
};

struct Section {
    std::string name;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t addr = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t link = 0;
    uint64_t entsize = 0;
};

struct Range {
    uint64_t start = 0;
    uint64_t end = 0;
};

struct ElfImage {
    std::vector<uint8_t> bytes;
    std::vector<LoadSegment> loads;
    std::vector<Section> sections;
    std::vector<std::string> needed;
    std::vector<std::string> reasons;

    bool vaddr_to_offset(uint64_t vaddr, uint64_t size, uint64_t& offset) const;
    bool in_executable(uint64_t vaddr) const;
    const LoadSegment* executable_load_for(uint64_t vaddr) const;
    const Section* find_section(const std::string& name) const;
};

enum class SiteKind {
    TpRead,
    TpWrite,
    TpReadX18,
    TpWriteX18,
    Svc,
    NopRead,
    X18Small,
    X18Literal,
    X18Big,
    X18CondBranch,
};

struct Site {
    uint64_t vaddr = 0;
    SiteKind kind = SiteKind::TpRead;
    uint8_t reg = 0;
    uint64_t target = 0;  // X18CondBranch guest target
    uint32_t word = 0;    // original instruction (X18Small/X18Literal/X18Big/X18CondBranch)
};

struct Analysis {
    ElfImage elf;
    std::vector<Range> function_ranges;
    std::vector<Site> sites;
    uint64_t tp_reads = 0;
    uint64_t tp_writes = 0;
    uint64_t svcs = 0;
    uint64_t nop_reads = 0;
    uint64_t x18_uses = 0;
    uint64_t first_x18 = 0;
    uint64_t x18_rewrites = 0;
    uint64_t x18_refusals = 0;
    uint64_t first_x18_refusal = 0;
    uint64_t sve_sme_instructions = 0;
    uint64_t first_sve_sme = 0;

    bool ok() const { return elf.reasons.empty(); }
};

// Reads an ELF64 AArch64 shared object. Structural refusals are collected in
// Analysis::elf.reasons; the function never throws on bad input.
Analysis analyze_elf(std::vector<uint8_t> bytes);

// Builds a Mach-O dylib container carrying the guest segments, the islands
// and the container header. Returns an empty vector and sets error on failure.
std::vector<uint8_t> build_container(Analysis& analysis, std::string& error);

}  // namespace peakarium
