// SPDX-License-Identifier: GPL-2.0-or-later
// Minimal ELF64 AArch64 ET_DYN writer used only by the converter tests.
#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace peakarium::test {

struct TestSymbol {
    std::string name;
    uint64_t value = 0;
    uint64_t size = 0;
};

struct ElfSpec {
    std::vector<uint32_t> code;
    std::vector<TestSymbol> symbols;
    bool include_symtab = true;
    std::vector<uint64_t> text_relocations;
    bool include_textrel_dynamic = false;
    bool include_eh_frame = false;
    std::vector<uint8_t> eh_frame;
    uint64_t text_vaddr = 0x1000;
};

inline void put16(std::vector<uint8_t>& out, size_t offset, uint16_t value) {
    for (unsigned i = 0; i < 2; ++i) out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
inline void put32(std::vector<uint8_t>& out, size_t offset, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
inline void put64(std::vector<uint8_t>& out, size_t offset, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

inline std::vector<uint8_t> build_test_elf(const ElfSpec& spec) {
    // Section name table with fixed offsets.
    std::string shstr;
    auto add_name = [&shstr](const std::string& name) {
        const uint32_t offset = static_cast<uint32_t>(shstr.size());
        shstr += name;
        shstr.push_back('\0');
        return offset;
    };
    const uint32_t name_text = add_name(".text");
    const uint32_t name_symtab = add_name(".symtab");
    const uint32_t name_strtab = add_name(".strtab");
    const uint32_t name_rela = add_name(".rela.dyn");
    const uint32_t name_dynamic = add_name(".dynamic");
    const uint32_t name_eh = add_name(".eh_frame");
    const uint32_t name_shstr = add_name(".shstrtab");

    std::vector<uint8_t> code_bytes(spec.code.size() * 4);
    for (size_t i = 0; i < spec.code.size(); ++i) put32(code_bytes, i * 4, spec.code[i]);

    std::vector<uint8_t> strtab(1, 0);
    struct SymbolEntry {
        uint32_t name = 0;
        uint64_t value = 0;
        uint64_t size = 0;
    };
    std::vector<SymbolEntry> symbol_entries;
    if (spec.include_symtab) {
        for (const TestSymbol& symbol : spec.symbols) {
            SymbolEntry entry;
            entry.name = static_cast<uint32_t>(strtab.size());
            strtab.insert(strtab.end(), symbol.name.begin(), symbol.name.end());
            strtab.push_back(0);
            entry.value = symbol.value;
            entry.size = symbol.size;
            symbol_entries.push_back(entry);
        }
    }
    std::vector<uint8_t> symtab(24, 0);  // null symbol
    for (const SymbolEntry& entry : symbol_entries) {
        std::vector<uint8_t> raw(24, 0);
        put32(raw, 0, entry.name);
        raw[4] = (1U << 4) | 2U;  // STB_GLOBAL, STT_FUNC
        raw[5] = 0;
        put16(raw, 6, 1);        // st_shndx: .text
        put64(raw, 8, entry.value);
        put64(raw, 16, entry.size);
        symtab.insert(symtab.end(), raw.begin(), raw.end());
    }

    std::vector<uint8_t> rela(spec.text_relocations.size() * 24, 0);
    for (size_t i = 0; i < spec.text_relocations.size(); ++i) {
        put64(rela, i * 24, spec.text_relocations[i]);
        put64(rela, i * 24 + 8, 0x0000000000000401ULL);  // arbitrary R_AARCH64_GLOB_DAT-ish
    }

    std::vector<uint8_t> dynamic;
    if (spec.include_textrel_dynamic) {
        dynamic.assign(32, 0);
        put64(dynamic, 0, 22);   // DT_TEXTREL
        put64(dynamic, 8, 0);
        put64(dynamic, 16, 0);   // DT_NULL
        put64(dynamic, 24, 0);
    }

    // Section indices.
    const uint32_t idx_text = 1;
    uint32_t next_index = 2;
    uint32_t idx_symtab = 0, idx_strtab = 0, idx_rela = 0, idx_dynamic = 0, idx_eh = 0;
    if (spec.include_symtab) {
        idx_symtab = next_index++;
        idx_strtab = next_index++;
    }
    if (!spec.text_relocations.empty()) idx_rela = next_index++;
    if (spec.include_textrel_dynamic) idx_dynamic = next_index++;
    if (spec.include_eh_frame) idx_eh = next_index++;
    const uint32_t idx_shstr = next_index++;
    const uint32_t shnum = next_index;

    // File layout.
    size_t cursor = 0x1000;
    const size_t text_off = cursor;
    cursor += code_bytes.size();
    cursor = (cursor + 7) & ~size_t(7);
    size_t symtab_off = 0, strtab_off = 0;
    if (spec.include_symtab) {
        symtab_off = cursor;
        cursor += symtab.size();
        strtab_off = cursor;
        cursor += strtab.size();
        cursor = (cursor + 7) & ~size_t(7);
    }
    size_t rela_off = 0;
    if (!spec.text_relocations.empty()) {
        rela_off = cursor;
        cursor += rela.size();
    }
    size_t dynamic_off = 0;
    if (spec.include_textrel_dynamic) {
        dynamic_off = cursor;
        cursor += dynamic.size();
        cursor = (cursor + 7) & ~size_t(7);
    }
    size_t eh_off = 0;
    if (spec.include_eh_frame) {
        eh_off = cursor;
        cursor += spec.eh_frame.size();
        cursor = (cursor + 7) & ~size_t(7);
    }
    const size_t shstr_off = cursor;
    cursor += shstr.size();
    cursor = (cursor + 7) & ~size_t(7);
    const size_t shoff = cursor;
    cursor += shnum * 64;

    std::vector<uint8_t> elf(cursor, 0);
    // ELF header.
    elf[0] = 0x7F;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2;  // ELFCLASS64
    elf[5] = 1;  // ELFDATA2LSB
    elf[6] = 1;  // EV_CURRENT
    put16(elf, 16, 3);    // ET_DYN
    put16(elf, 18, 183);  // EM_AARCH64
    put32(elf, 20, 1);
    put64(elf, 32, 64);   // e_phoff
    put64(elf, 40, shoff);
    put16(elf, 52, 64);   // e_ehsize
    put16(elf, 54, 56);   // e_phentsize
    put16(elf, 56, 1);    // e_phnum
    put16(elf, 58, 64);   // e_shentsize
    put16(elf, 60, static_cast<uint16_t>(shnum));
    put16(elf, 62, static_cast<uint16_t>(idx_shstr));

    // Program header: one PT_LOAD, PF_R | PF_X.
    const size_t ph = 64;
    put32(elf, ph, 1);                        // PT_LOAD
    put32(elf, ph + 4, 5);                    // PF_R | PF_X
    put64(elf, ph + 8, text_off);             // p_offset
    put64(elf, ph + 16, spec.text_vaddr);     // p_vaddr
    put64(elf, ph + 24, spec.text_vaddr);     // p_paddr
    put64(elf, ph + 32, code_bytes.size());   // p_filesz
    put64(elf, ph + 40, code_bytes.size());   // p_memsz
    put64(elf, ph + 48, 0x1000);              // p_align

    if (!code_bytes.empty()) {
        std::copy(code_bytes.begin(), code_bytes.end(), elf.begin() + static_cast<long>(text_off));
    }
    if (spec.include_symtab) {
        std::copy(symtab.begin(), symtab.end(), elf.begin() + static_cast<long>(symtab_off));
        std::copy(strtab.begin(), strtab.end(), elf.begin() + static_cast<long>(strtab_off));
    }
    if (!spec.text_relocations.empty()) {
        std::copy(rela.begin(), rela.end(), elf.begin() + static_cast<long>(rela_off));
    }
    if (spec.include_textrel_dynamic) {
        std::copy(dynamic.begin(), dynamic.end(), elf.begin() + static_cast<long>(dynamic_off));
    }
    if (spec.include_eh_frame) {
        std::copy(spec.eh_frame.begin(), spec.eh_frame.end(),
                  elf.begin() + static_cast<long>(eh_off));
    }
    std::copy(shstr.begin(), shstr.end(), elf.begin() + static_cast<long>(shstr_off));

    auto write_section = [&elf, shoff](size_t index, uint32_t name, uint32_t type, uint64_t flags,
                                uint64_t addr, uint64_t offset, uint64_t size, uint32_t link,
                                uint64_t entsize) {
        const size_t base = shoff + index * 64;
        put32(elf, base, name);
        put32(elf, base + 4, type);
        put64(elf, base + 8, flags);
        put64(elf, base + 16, addr);
        put64(elf, base + 24, offset);
        put64(elf, base + 32, size);
        put32(elf, base + 40, link);
        put32(elf, base + 44, 0);
        put64(elf, base + 48, 8);
        put64(elf, base + 56, entsize);
    };
    // Section 0 stays all zero (SHT_NULL).
    write_section(idx_text, name_text, 1, 6, spec.text_vaddr, text_off, code_bytes.size(), 0, 0);
    if (spec.include_symtab) {
        write_section(idx_symtab, name_symtab, 2, 0, 0, symtab_off, symtab.size(), idx_strtab, 24);
        write_section(idx_strtab, name_strtab, 3, 0, 0, strtab_off, strtab.size(), 0, 0);
    }
    if (!spec.text_relocations.empty()) {
        write_section(idx_rela, name_rela, 4, 0, 0, rela_off, rela.size(), 0, 24);
    }
    if (spec.include_textrel_dynamic) {
        write_section(idx_dynamic, name_dynamic, 6, 0, 0, dynamic_off, dynamic.size(), 0, 16);
    }
    if (spec.include_eh_frame) {
        write_section(idx_eh, name_eh, 1, 0, 0, eh_off, spec.eh_frame.size(), 0, 0);
    }
    write_section(idx_shstr, name_shstr, 3, 0, 0, shstr_off, shstr.size(), 0, 0);
    return elf;
}

}  // namespace peakarium::test
