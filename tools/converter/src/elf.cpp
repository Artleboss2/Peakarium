// SPDX-License-Identifier: GPL-2.0-or-later
#include "converter.hpp"

#include "a64.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <string>
#include <utility>

namespace peakarium {
namespace {

constexpr uint16_t kPtLoad = 1;
constexpr uint16_t kShtSymtab = 2;
constexpr uint16_t kShtStrtab = 3;
constexpr uint16_t kShtRela = 4;
constexpr uint16_t kShtNobits = 8;
constexpr uint16_t kShtRel = 9;
constexpr uint16_t kShtDynsym = 11;
constexpr uint32_t kPfX = 1;
constexpr uint32_t kPfW = 2;
constexpr uint16_t kElfMachineAArch64 = 183;
constexpr uint64_t kShnXindex = 0xFFFF;

uint16_t le16(const std::vector<uint8_t>& b, uint64_t off) {
    return static_cast<uint16_t>(b[off]) |
           static_cast<uint16_t>(static_cast<uint16_t>(b[off + 1]) << 8);
}
uint32_t le32(const std::vector<uint8_t>& b, uint64_t off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}
uint64_t le64(const std::vector<uint8_t>& b, uint64_t off) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= static_cast<uint64_t>(b[off + i]) << (8 * i);
    }
    return value;
}

std::string hex(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof buffer, "0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

bool range_fits(uint64_t start, uint64_t length, uint64_t limit) {
    return start <= limit && length <= limit - start;
}

// Reads bytes from the ELF file inside [pos, end); never reads out of bounds.
struct Cursor {
    const std::vector<uint8_t>& file;
    uint64_t pos;
    uint64_t end;
    bool ok = true;

    uint8_t u8() {
        if (pos >= end) {
            ok = false;
            return 0;
        }
        return file[pos++];
    }
    uint64_t fixed(unsigned width) {
        if (width > 8 || end - pos < width) {
            ok = false;
            return 0;
        }
        uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) {
            value |= static_cast<uint64_t>(file[pos + i]) << (8 * i);
        }
        pos += width;
        return value;
    }
    uint16_t u16() { return static_cast<uint16_t>(fixed(2)); }
    uint32_t u32() { return static_cast<uint32_t>(fixed(4)); }
    uint64_t u64() { return fixed(8); }
    uint64_t uleb() {
        uint64_t value = 0;
        unsigned shift = 0;
        for (;;) {
            const uint8_t byte = u8();
            if (!ok) return 0;
            if (shift < 64) value |= static_cast<uint64_t>(byte & 0x7F) << shift;
            if ((byte & 0x80) == 0) break;
            shift += 7;
            if (shift > 70) {
                ok = false;
                return 0;
            }
        }
        return value;
    }
    int64_t sleb() {
        uint64_t value = 0;
        unsigned shift = 0;
        uint8_t byte = 0;
        for (;;) {
            byte = u8();
            if (!ok) return 0;
            if (shift < 64) value |= static_cast<uint64_t>(byte & 0x7F) << shift;
            shift += 7;
            if ((byte & 0x80) == 0) break;
            if (shift > 70) {
                ok = false;
                return 0;
            }
        }
        if (shift < 64 && (byte & 0x40) != 0) {
            value |= ~uint64_t(0) << shift;
        }
        return static_cast<int64_t>(value);
    }
};

// DWARF exception-header pointer encoding (used by .eh_frame).
bool read_eh_pointer(Cursor& cur, uint64_t section_base, uint64_t section_addr, uint8_t enc,
                     bool apply_base, uint64_t& out, std::string& error) {
    if (enc == 0xFF) {
        error = "invalid pointer encoding 0xff";
        return false;
    }
    const uint64_t field_addr = section_addr + (cur.pos - section_base);
    const unsigned format = enc & 0x0F;
    const unsigned application = enc & 0x70;
    bool is_signed = false;
    uint64_t raw_unsigned = 0;
    int64_t raw_signed = 0;
    switch (format) {
        case 0x00: raw_unsigned = cur.u64(); break;  // absptr, 64-bit target
        case 0x01: raw_unsigned = cur.uleb(); break;
        case 0x02: raw_unsigned = cur.u16(); break;
        case 0x03: raw_unsigned = cur.u32(); break;
        case 0x04: raw_unsigned = cur.u64(); break;
        case 0x09: is_signed = true; raw_signed = cur.sleb(); break;
        case 0x0A: is_signed = true; raw_signed = static_cast<int16_t>(cur.u16()); break;
        case 0x0B: is_signed = true; raw_signed = static_cast<int32_t>(cur.u32()); break;
        case 0x0C: is_signed = true; raw_signed = static_cast<int64_t>(cur.u64()); break;
        default: error = "unsupported pointer format " + hex(format); return false;
    }
    if (!cur.ok) {
        error = "truncated encoded pointer";
        return false;
    }
    if (apply_base) {
        if (application == 0x00) {
            // absolute, no base
        } else if (application == 0x10) {
            if (is_signed) {
                raw_signed = static_cast<int64_t>(static_cast<uint64_t>(raw_signed) + field_addr);
            } else {
                raw_unsigned += field_addr;
            }
        } else {
            error = "unsupported pointer base " + hex(application);
            return false;
        }
    }
    out = is_signed ? static_cast<uint64_t>(raw_signed) : raw_unsigned;
    return true;
}

// Parses .eh_frame and returns the code ranges of all FDEs.
bool parse_eh_frame(const std::vector<uint8_t>& file, uint64_t section_base, uint64_t size,
                    uint64_t section_addr, std::vector<Range>& ranges, std::string& error) {
    struct Cie {
        uint8_t fde_encoding = 0x00;
        bool has_z = false;
    };
    std::map<uint64_t, Cie> cies;
    uint64_t pos = 0;
    while (pos + 4 <= size) {
        const uint64_t record_start = pos;
        Cursor head{file, section_base + pos, section_base + size};
        const uint32_t length = head.u32();
        if (!head.ok) {
            error = "truncated record length";
            return false;
        }
        if (length == 0) break;
        uint64_t content_start = 0;
        uint64_t record_end_abs = 0;
        if (length == 0xFFFFFFFFU) {
            const uint64_t extended = head.u64();
            if (!head.ok) {
                error = "truncated extended length";
                return false;
            }
            content_start = head.pos;
            if (extended > section_base + size - content_start) {
                error = "record exceeds .eh_frame";
                return false;
            }
            record_end_abs = section_base + size;
            // Keep the precise record boundary.
            record_end_abs = content_start + extended;
        } else {
            content_start = head.pos;
            if (!range_fits(content_start - section_base, length, size)) {
                error = "record exceeds .eh_frame";
                return false;
            }
            record_end_abs = content_start + length;
        }

        Cursor cur{file, content_start, record_end_abs};
        const uint32_t id = cur.u32();
        if (!cur.ok) {
            error = "truncated record identifier";
            return false;
        }
        const uint64_t id_pos = content_start - section_base;

        if (id == 0) {
            Cie cie;
            const uint8_t version = cur.u8();
            if (!cur.ok) {
                error = "truncated CIE";
                return false;
            }
            if (version != 1 && version != 3 && version != 4) {
                error = "unsupported CIE version " + std::to_string(version);
                return false;
            }
            std::string augmentation;
            while (cur.ok) {
                const uint8_t c = cur.u8();
                if (!cur.ok || c == 0) break;
                augmentation.push_back(static_cast<char>(c));
                if (augmentation.size() > 64) {
                    cur.ok = false;
                    break;
                }
            }
            if (!cur.ok) {
                error = "truncated CIE augmentation string";
                return false;
            }
            if (version >= 4) {
                cur.u8();  // address size
                cur.u8();  // segment selector size
            }
            cur.uleb();  // code alignment factor
            cur.sleb();  // data alignment factor
            if (version == 1) {
                cur.u8();
            } else {
                cur.uleb();
            }
            if (!cur.ok) {
                error = "truncated CIE header";
                return false;
            }
            if (!augmentation.empty()) {
                if (augmentation[0] != 'z') {
                    error = "unsupported CIE augmentation";
                    return false;
                }
                const uint64_t aug_len = cur.uleb();
                if (!cur.ok || aug_len > record_end_abs - cur.pos) {
                    error = "invalid CIE augmentation length";
                    return false;
                }
                const uint64_t aug_end = cur.pos + aug_len;
                for (size_t i = 1; i < augmentation.size(); ++i) {
                    const char flag = augmentation[i];
                    if (flag == 'L') {
                        cur.u8();  // LSDA pointer encoding
                    } else if (flag == 'P') {
                        const uint8_t enc = cur.u8();
                        uint64_t ignored = 0;
                        if (!cur.ok || !read_eh_pointer(cur, section_base, section_addr, enc, true,
                                                        ignored, error)) {
                            return false;
                        }
                    } else if (flag == 'R') {
                        cie.fde_encoding = cur.u8();
                    } else if (flag == 'S') {
                        // signal frame marker, no data
                    } else {
                        error = std::string("unsupported CIE augmentation flag '") + flag + "'";
                        return false;
                    }
                    if (!cur.ok || cur.pos > aug_end) {
                        error = "truncated CIE augmentation data";
                        return false;
                    }
                }
                cur.pos = aug_end;
                cie.has_z = true;
            }
            cies[record_start] = cie;
        } else {
            if (id > id_pos) {
                error = "FDE CIE pointer points before .eh_frame";
                return false;
            }
            const uint64_t cie_start = id_pos - id;
            auto it = cies.find(cie_start);
            if (it == cies.end()) {
                error = "FDE references an unknown CIE";
                return false;
            }
            const Cie& cie = it->second;
            uint64_t initial = 0;
            if (!read_eh_pointer(cur, section_base, section_addr, cie.fde_encoding, true, initial,
                                 error)) {
                return false;
            }
            uint64_t range = 0;
            const uint8_t range_encoding = cie.fde_encoding & 0x0F;
            if (!read_eh_pointer(cur, section_base, section_addr, range_encoding, false, range,
                                 error)) {
                return false;
            }
            if (cie.has_z) {
                const uint64_t aug_len = cur.uleb();
                if (!cur.ok || aug_len > record_end_abs - cur.pos) {
                    error = "invalid FDE augmentation length";
                    return false;
                }
            }
            if (!cur.ok) {
                error = "truncated FDE";
                return false;
            }
            if (range != 0) {
                if (initial > UINT64_MAX - range) {
                    error = "FDE range overflows the address space";
                    return false;
                }
                ranges.push_back({initial, initial + range});
            }
        }
        pos = record_end_abs - section_base;
    }
    return true;
}

}  // namespace

const Section* ElfImage::find_section(const std::string& name) const {
    for (const Section& section : sections) {
        if (section.name == name) return &section;
    }
    return nullptr;
}

const LoadSegment* ElfImage::executable_load_for(uint64_t vaddr) const {
    for (const LoadSegment& load : loads) {
        if ((load.flags & kPfX) == 0) continue;
        if (vaddr < load.vaddr) continue;
        if (vaddr - load.vaddr >= load.memsz) continue;
        return &load;
    }
    return nullptr;
}

bool ElfImage::in_executable(uint64_t vaddr) const {
    return executable_load_for(vaddr) != nullptr;
}

bool ElfImage::vaddr_to_offset(uint64_t vaddr, uint64_t size, uint64_t& offset) const {
    for (const LoadSegment& load : loads) {
        if (vaddr < load.vaddr) continue;
        const uint64_t delta = vaddr - load.vaddr;
        if (delta > load.filesz || size > load.filesz - delta) continue;
        if (!range_fits(load.offset + delta, size, bytes.size())) continue;
        offset = load.offset + delta;
        return true;
    }
    return false;
}

Analysis analyze_elf(std::vector<uint8_t> bytes) {
    Analysis analysis;
    ElfImage& elf = analysis.elf;
    elf.bytes = std::move(bytes);
    const std::vector<uint8_t>& b = elf.bytes;

    auto refuse = [&](std::string reason) -> Analysis {
        elf.reasons.push_back(std::move(reason));
        return analysis;
    };

    if (b.size() < 64) return refuse("file is smaller than an ELF64 header");
    if (b[0] != 0x7F || b[1] != 'E' || b[2] != 'L' || b[3] != 'F') return refuse("not an ELF file");
    if (b[4] != 2) return refuse("not a 64-bit ELF file");
    if (b[5] != 1) return refuse("not a little-endian ELF file");
    if (le16(b, 16) != 3) return refuse("not a shared object (ELF type is not ET_DYN)");
    if (le16(b, 18) != kElfMachineAArch64) return refuse("not an AArch64 ELF file");

    const uint64_t phoff = le64(b, 32);
    const uint64_t shoff = le64(b, 40);
    const uint64_t phentsize = le16(b, 54);
    const uint64_t phnum = le16(b, 56);
    const uint64_t shentsize = le16(b, 58);
    const uint64_t shnum = le16(b, 60);
    const uint64_t shstrndx = le16(b, 62);

    if (phnum == 0 || phentsize < 56 || !range_fits(phoff, phnum * phentsize, b.size())) {
        return refuse("truncated or invalid program header table");
    }
    if (shnum == 0 || shnum == kShnXindex || shstrndx == kShnXindex || shentsize < 64 ||
        !range_fits(shoff, shnum * shentsize, b.size())) {
        return refuse("missing or invalid section header table");
    }

    for (uint64_t i = 0; i < phnum; ++i) {
        const uint64_t base = phoff + i * phentsize;
        const uint32_t type = le32(b, base);
        if (type != kPtLoad) continue;
        LoadSegment load;
        load.flags = le32(b, base + 4);
        load.offset = le64(b, base + 8);
        load.vaddr = le64(b, base + 16);
        load.filesz = le64(b, base + 32);
        load.memsz = le64(b, base + 40);
        load.align = le64(b, base + 48);
        if (load.filesz > load.memsz) return refuse("PT_LOAD has p_filesz larger than p_memsz");
        if (!range_fits(load.offset, load.filesz, b.size())) {
            return refuse("PT_LOAD segment extends beyond the end of the file");
        }
        if (!range_fits(load.vaddr, load.memsz, UINT64_MAX)) {
            return refuse("PT_LOAD segment overflows the address space");
        }
        if ((load.flags & kPfW) != 0 && (load.flags & kPfX) != 0) {
            return refuse("PT_LOAD segment at " + hex(load.vaddr) +
                          " is writable and executable; Peakarium requires W^X memory");
        }
        elf.loads.push_back(load);
    }
    if (elf.loads.empty()) return refuse("ELF has no PT_LOAD segment");
    bool has_exec_load = false;
    for (const LoadSegment& load : elf.loads) {
        if ((load.flags & kPfX) != 0 && load.filesz > 0 && load.memsz > 0) has_exec_load = true;
    }
    if (!has_exec_load) return refuse("ELF has no file-backed executable PT_LOAD segment");

    // Section headers (raw, then names through .shstrtab).
    struct RawSection {
        uint32_t name_offset = 0;
        Section section;
    };
    std::vector<RawSection> raw_sections(static_cast<size_t>(shnum));
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint64_t base = shoff + i * shentsize;
        RawSection& raw = raw_sections[static_cast<size_t>(i)];
        raw.name_offset = le32(b, base);
        Section& section = raw.section;
        section.type = le32(b, base + 4);
        section.flags = le64(b, base + 8);
        section.addr = le64(b, base + 16);
        section.offset = le64(b, base + 24);
        section.size = le64(b, base + 32);
        section.link = le32(b, base + 40);
        section.entsize = le64(b, base + 56);
        if (section.type != kShtNobits && !range_fits(section.offset, section.size, b.size())) {
            return refuse("section " + std::to_string(i) + " extends beyond the end of the file");
        }
    }
    if (shstrndx == 0 || shstrndx >= shnum) return refuse("ELF has no section name string table");
    const Section& shstr = raw_sections[static_cast<size_t>(shstrndx)].section;
    if (shstr.type != kShtStrtab) return refuse("section name table is not a string table");
    for (RawSection& raw : raw_sections) {
        if (raw.name_offset >= shstr.size) continue;
        const uint64_t begin = shstr.offset + raw.name_offset;
        const uint64_t end = shstr.offset + shstr.size;
        uint64_t p = begin;
        while (p < end && b[p] != 0) ++p;
        raw.section.name.assign(reinterpret_cast<const char*>(b.data() + begin),
                                static_cast<size_t>(p - begin));
    }
    elf.sections.reserve(raw_sections.size());
    for (RawSection& raw : raw_sections) elf.sections.push_back(std::move(raw.section));
    const std::vector<Section>& sections = elf.sections;

    // Text relocations: no relocation may target executable memory.
    uint64_t text_reloc_count = 0;
    uint64_t first_text_reloc = 0;
    for (const Section& section : sections) {
        if (section.type != kShtRela && section.type != kShtRel) continue;
        const uint64_t fallback = section.type == kShtRela ? 24 : 16;
        const uint64_t entry_size = section.entsize ? section.entsize : fallback;
        if (entry_size < 16 || section.size % entry_size != 0) {
            elf.reasons.push_back("malformed relocation section " + section.name);
            continue;
        }
        for (uint64_t offset = 0; offset < section.size; offset += entry_size) {
            const uint64_t r_offset = le64(b, section.offset + offset);
            if (elf.in_executable(r_offset)) {
                if (text_reloc_count == 0) first_text_reloc = r_offset;
                ++text_reloc_count;
            }
        }
    }
    if (text_reloc_count != 0) {
        elf.reasons.push_back("text relocations target executable memory (" +
                              std::to_string(text_reloc_count) + " entries, first at " +
                              hex(first_text_reloc) + ")");
    }

    // Dynamic section: DT_NEEDED names and dynamic text-relocation flags.
    if (const Section* dynamic = elf.find_section(".dynamic")) {
        auto linked_string = [&sections, &b](uint32_t index, uint64_t offset) -> std::string {
            if (index >= sections.size()) return {};
            const Section& table = sections[index];
            if (table.type != kShtStrtab || offset >= table.size) return {};
            if (!range_fits(table.offset, table.size, b.size())) return {};
            const uint64_t begin = table.offset + offset;
            const uint64_t end = table.offset + table.size;
            uint64_t p = begin;
            while (p < end && b[p] != 0) ++p;
            return std::string(reinterpret_cast<const char*>(b.data() + begin),
                               static_cast<size_t>(p - begin));
        };
        const uint64_t entry_size = dynamic->entsize ? dynamic->entsize : 16;
        if (entry_size < 16 || dynamic->size % entry_size != 0) {
            elf.reasons.push_back("malformed .dynamic section");
        } else {
            bool textrel_flag = false;
            for (uint64_t offset = 0; offset < dynamic->size; offset += entry_size) {
                const uint64_t base = dynamic->offset + offset;
                const int64_t tag = static_cast<int64_t>(le64(b, base));
                const uint64_t value = le64(b, base + 8);
                if (tag == 0) break;       // DT_NULL
                if (tag == 1) {            // DT_NEEDED
                    std::string name = linked_string(dynamic->link, value);
                    if (!name.empty()) elf.needed.push_back(std::move(name));
                } else if (tag == 22) {    // DT_TEXTREL
                    textrel_flag = true;
                } else if (tag == 30 && (value & 0x4U) != 0) {  // DT_FLAGS & DF_TEXTREL
                    textrel_flag = true;
                }
            }
            if (textrel_flag) {
                elf.reasons.push_back("dynamic table requests text relocations (DT_TEXTREL)");
            }
        }
    }

    // Function ranges: .eh_frame FDEs, .symtab and .dynsym STT_FUNC entries.
    std::vector<Range> raw_ranges;
    bool eh_frame_failed = false;
    if (const Section* eh_frame = elf.find_section(".eh_frame")) {
        std::string error;
        if (!parse_eh_frame(b, eh_frame->offset, eh_frame->size, eh_frame->addr, raw_ranges,
                            error)) {
            elf.reasons.push_back("malformed .eh_frame: " + error);
            eh_frame_failed = true;
            raw_ranges.clear();
        }
    }
    for (const Section& section : sections) {
        if (section.type != kShtSymtab && section.type != kShtDynsym) continue;
        const uint64_t entry_size = section.entsize ? section.entsize : 24;
        if (entry_size < 24 || section.size % entry_size != 0) {
            elf.reasons.push_back("malformed symbol table section " + section.name);
            continue;
        }
        for (uint64_t offset = 0; offset < section.size; offset += entry_size) {
            const uint64_t base = section.offset + offset;
            const uint8_t info = b[base + 4];
            const uint16_t shndx = le16(b, base + 6);
            const uint64_t value = le64(b, base + 8);
            const uint64_t size = le64(b, base + 16);
            if (shndx == 0) continue;
            if ((info & 0x0F) != 2 || size == 0) continue;  // STT_FUNC
            const LoadSegment* load = elf.executable_load_for(value);
            if (load == nullptr) continue;
            if (!range_fits(value, size, load->vaddr + load->filesz)) continue;
            raw_ranges.push_back({value, value + size});
        }
    }

    std::vector<Range> cleaned;
    bool alignment_reported = false;
    for (const Range& range : raw_ranges) {
        if (range.end <= range.start) continue;
        const LoadSegment* load = elf.executable_load_for(range.start);
        if (load == nullptr || range.end > load->vaddr + load->filesz) continue;
        if (range.start % 4 != 0 || range.end % 4 != 0) {
            elf.reasons.push_back("function range " + hex(range.start) + ".." + hex(range.end) +
                                  " is not 4-byte aligned");
            alignment_reported = true;
            continue;
        }
        cleaned.push_back(range);
    }
    if (cleaned.empty()) {
        if (raw_ranges.empty()) {
            if (!eh_frame_failed) {
                elf.reasons.push_back(
                    "no function ranges found (no .eh_frame, .symtab or .dynsym entries)");
            }
        } else if (!alignment_reported) {
            elf.reasons.push_back("no valid function ranges inside executable segments");
        }
    }

    std::sort(cleaned.begin(), cleaned.end(), [](const Range& a, const Range& b) {
        if (a.start != b.start) return a.start < b.start;
        return a.end < b.end;
    });
    for (const Range& range : cleaned) {
        if (!analysis.function_ranges.empty() &&
            range.start <= analysis.function_ranges.back().end) {
            if (range.end > analysis.function_ranges.back().end) {
                analysis.function_ranges.back().end = range.end;
            }
        } else {
            analysis.function_ranges.push_back(range);
        }
    }

    // Instruction scan inside the function ranges.
    uint64_t unsupported_svc = 0;
    uint64_t first_unsupported_svc = 0;
    uint64_t x18_branch_refusals = 0;
    uint64_t first_x18_branch_refusal = 0;
    uint64_t x18_multi_refusals = 0;
    uint64_t first_x18_multi_refusal = 0;
    uint64_t x18_tp_refusals = 0;
    uint64_t first_x18_tp_refusal = 0;
    bool scan_gap_reported = false;
    for (const Range& range : analysis.function_ranges) {
        for (uint64_t vaddr = range.start; vaddr + 4 <= range.end; vaddr += 4) {
            uint64_t offset = 0;
            if (!elf.vaddr_to_offset(vaddr, 4, offset)) {
                if (!scan_gap_reported) {
                    elf.reasons.push_back("function range " + hex(range.start) + ".." +
                                          hex(range.end) +
                                          " is not fully backed by file data");
                    scan_gap_reported = true;
                }
                break;
            }
            const uint32_t word = le32(b, offset);
            if (a64::is_sve_or_sme(word)) {
                if (analysis.sve_sme_instructions == 0) analysis.first_sve_sme = vaddr;
                ++analysis.sve_sme_instructions;
            }
            const bool tp_read = a64::is_mrs_tpidr_el0(word);
            const bool tp_write = a64::is_msr_tpidr_el0(word);
            if (a64::uses_x18(word)) {
                if (analysis.x18_uses == 0) analysis.first_x18 = vaddr;
                ++analysis.x18_uses;
                if (tp_read && a64::mrs_register(word) == 18) {
                    analysis.sites.push_back({vaddr, SiteKind::TpReadX18, 0});
                    ++analysis.x18_rewrites;
                } else if (tp_write && a64::msr_register(word) == 18) {
                    analysis.sites.push_back({vaddr, SiteKind::TpWriteX18, 0});
                    ++analysis.x18_rewrites;
                } else {
                    const a64::X18Info info = a64::analyze_x18(word);
                    uint64_t target = 0;
                    const bool bad_cond =
                        info.cond_branch &&
                        (!a64::cond_branch_target(vaddr, word, target) ||
                         !elf.in_executable(target));
                    if (info.branch || bad_cond || info.multi_register ||
                        info.unsupported_tp) {
                        ++analysis.x18_refusals;
                        if (analysis.first_x18_refusal == 0) {
                            analysis.first_x18_refusal = vaddr;
                        }
                        if (info.branch || bad_cond) {
                            if (x18_branch_refusals == 0) {
                                first_x18_branch_refusal = vaddr;
                            }
                            ++x18_branch_refusals;
                        }
                        if (info.multi_register) {
                            if (x18_multi_refusals == 0) {
                                first_x18_multi_refusal = vaddr;
                            }
                            ++x18_multi_refusals;
                        }
                        if (info.unsupported_tp) {
                            if (x18_tp_refusals == 0) first_x18_tp_refusal = vaddr;
                            ++x18_tp_refusals;
                        }
                    } else {
                        Site site;
                        site.vaddr = vaddr;
                        site.word = word;
                        if (info.cond_branch) {
                            site.kind = SiteKind::X18CondBranch;
                            site.target = target;
                        } else if (info.pc_relative == a64::X18PcRelative::Literal) {
                            site.kind = SiteKind::X18Literal;
                        } else {
                            site.kind = a64::gpr_field_has_value(word, info.field_bits, 31)
                                            ? SiteKind::X18Big
                                            : SiteKind::X18Small;
                        }
                        analysis.sites.push_back(site);
                        ++analysis.x18_rewrites;
                    }
                }
            }
            if (tp_read) {
                const unsigned reg = a64::mrs_register(word);
                if (reg == 31) {
                    analysis.sites.push_back({vaddr, SiteKind::NopRead, 31});
                    ++analysis.nop_reads;
                } else if (reg != 18) {
                    analysis.sites.push_back(
                        {vaddr, SiteKind::TpRead, static_cast<uint8_t>(reg)});
                    ++analysis.tp_reads;
                }
            } else if (tp_write) {
                const unsigned reg = a64::msr_register(word);
                if (reg != 18) {
                    analysis.sites.push_back(
                        {vaddr, SiteKind::TpWrite, static_cast<uint8_t>(reg)});
                    ++analysis.tp_writes;
                }
            } else if (a64::is_svc(word)) {
                const unsigned immediate = a64::svc_immediate(word);
                if (immediate != 0) {
                    if (unsupported_svc == 0) first_unsupported_svc = vaddr;
                    ++unsupported_svc;
                    continue;
                }
                analysis.sites.push_back({vaddr, SiteKind::Svc, 0});
                ++analysis.svcs;
            }
        }
    }
    if (unsupported_svc != 0) {
        elf.reasons.push_back("svc instruction with a non-zero immediate is not supported (" +
                              std::to_string(unsupported_svc) + " sites, first at " +
                              hex(first_unsupported_svc) + ")");
    }
    auto x18_refusal_reason = [&](const char* what, uint64_t count, uint64_t first) {
        if (count == 0) return;
        elf.reasons.push_back(std::string("x18 use in ") + what + " is not rewritten yet (" +
                              std::to_string(count) +
                              (count == 1 ? " use, first at " : " uses, first at ") +
                              hex(first) + ")");
    };
    x18_refusal_reason("a branch instruction", x18_branch_refusals,
                       first_x18_branch_refusal);
    x18_refusal_reason("a multi-register instruction", x18_multi_refusals,
                       first_x18_multi_refusal);
    x18_refusal_reason("an unsupported thread-pointer instruction", x18_tp_refusals,
                       first_x18_tp_refusal);
    if (analysis.sve_sme_instructions != 0) {
        elf.reasons.push_back(
            "SVE/SME instructions are not supported on the iPhone 11 (A13) (" +
            std::to_string(analysis.sve_sme_instructions) +
            (analysis.sve_sme_instructions == 1 ? " instruction, first at "
                                                : " instructions, first at ") +
            hex(analysis.first_sve_sme) + ")");
    }
    return analysis;
}

}  // namespace peakarium
