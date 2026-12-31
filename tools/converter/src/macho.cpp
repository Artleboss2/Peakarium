// SPDX-License-Identifier: GPL-2.0-or-later
#include "converter.hpp"

#include "a64.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace peakarium {
namespace {

constexpr uint32_t kElfPfX = 1;
constexpr uint32_t kElfPfW = 2;
constexpr uint32_t kElfPfR = 4;

constexpr uint32_t kVmProtRead = 1;
constexpr uint32_t kVmProtWrite = 2;
constexpr uint32_t kVmProtExecute = 4;

constexpr uint32_t kLcSegment64 = 0x19;
constexpr uint32_t kLcSymtab = 0x02;
constexpr uint32_t kLcLoadDylib = 0x0C;
constexpr uint32_t kLcIdDylib = 0x0D;
constexpr uint32_t kLcUuid = 0x1B;
constexpr uint32_t kLcBuildVersion = 0x32;

constexpr uint32_t kMhMagic64 = 0xFEEDFACF;
constexpr uint32_t kCpuTypeArm64 = 0x0100000C;
constexpr uint32_t kMhDylib = 6;
constexpr uint32_t kMhFlags = 0x1 | 0x4 | 0x80;  // NOUNDEFS | DYLDLINK | TWOLEVEL
constexpr uint32_t kPlatformIos = 2;
constexpr uint32_t kIos26Version = 0x001A0000;
constexpr uint32_t kIos27Version = 0x001B0000;

constexpr size_t kContainerHeaderSize = 32;
constexpr size_t kGuestDescriptorSize = 32;

bool checked_add(uint64_t a, uint64_t b, uint64_t& out) {
    if (a > UINT64_MAX - b) return false;
    out = a + b;
    return true;
}

bool checked_align_up(uint64_t value, uint64_t alignment, uint64_t& out) {
    if (value > UINT64_MAX - (alignment - 1)) return false;
    out = (value + alignment - 1) & ~(alignment - 1);
    return (out & (alignment - 1)) == 0;
}

void put_u32(std::vector<uint8_t>& out, size_t offset, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
void put_u64(std::vector<uint8_t>& out, size_t offset, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
void put_u32_le(std::vector<uint8_t>& out, uint64_t offset, uint32_t value) {
    put_u32(out, static_cast<size_t>(offset), value);
}

void append_u32(std::vector<uint8_t>& out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}
void append_u64(std::vector<uint8_t>& out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

uint32_t macho_protection(uint32_t elf_flags) {
    uint32_t prot = 0;
    if ((elf_flags & kElfPfR) != 0) prot |= kVmProtRead;
    if ((elf_flags & kElfPfW) != 0) prot |= kVmProtWrite;
    if ((elf_flags & kElfPfX) != 0) prot |= kVmProtExecute;
    return prot;
}

void append_segment_command(std::vector<uint8_t>& commands, const char* name, uint64_t vmaddr,
                            uint64_t vmsize, uint64_t fileoff, uint64_t filesize,
                            uint32_t maxprot, uint32_t initprot) {
    append_u32(commands, kLcSegment64);
    append_u32(commands, 72);
    char segname[16] = {0};
    std::memcpy(segname, name, std::min<size_t>(std::strlen(name), sizeof segname));
    commands.insert(commands.end(), segname, segname + sizeof segname);
    append_u64(commands, vmaddr);
    append_u64(commands, vmsize);
    append_u64(commands, fileoff);
    append_u64(commands, filesize);
    append_u32(commands, maxprot);
    append_u32(commands, initprot);
    append_u32(commands, 0);  // nsects
    append_u32(commands, 0);  // flags
}

void append_dylib_command(std::vector<uint8_t>& commands, uint32_t cmd, const std::string& name) {
    const size_t name_bytes = name.size() + 1;
    const size_t size = 24 + ((name_bytes + 7) & ~size_t(7));
    append_u32(commands, cmd);
    append_u32(commands, static_cast<uint32_t>(size));
    append_u32(commands, 24);       // name offset
    append_u32(commands, 0);        // timestamp
    append_u32(commands, 0x00010000);  // current version 1.0.0
    append_u32(commands, 0x00010000);  // compatibility version 1.0.0
    commands.insert(commands.end(), name.begin(), name.end());
    for (size_t i = 24 + name.size(); i < size; ++i) commands.push_back(0);
}

struct DeterministicUuid {
    uint64_t high = 0;
    uint64_t low = 0;
};

DeterministicUuid uuid_for(const std::vector<uint8_t>& bytes) {
    auto fnv1a = [&bytes](uint64_t seed) {
        uint64_t hash = seed;
        for (uint8_t byte : bytes) {
            hash ^= byte;
            hash *= 0x100000001B3ULL;
        }
        return hash;
    };
    DeterministicUuid uuid;
    uuid.high = fnv1a(0xCBF29CE484222325ULL);
    uuid.low = fnv1a(0x9E3779B97F4A7C15ULL);
    return uuid;
}

struct GuestSegment {
    uint64_t guest_vaddr = 0;      // ELF p_vaddr
    uint64_t guest_memsz = 0;      // ELF p_memsz
    uint64_t guest_filesz = 0;     // ELF p_filesz
    uint64_t guest_offset = 0;     // ELF p_offset
    uint32_t elf_flags = 0;
    uint64_t container_base = 0;   // container vmaddr == fileoff of page_down(p_vaddr)
    uint64_t container_filesize = 0;
    uint64_t container_vmsize = 0;
};

struct IslandSlot {
    uint64_t vaddr = 0;
    size_t size = 0;
    bool present = false;
};

size_t island_size(SiteKind kind, uint8_t reg) {
    switch (kind) {
        case SiteKind::TpRead: return reg == 31 ? 0 : 20;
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

}  // namespace

std::vector<uint8_t> build_container(Analysis& analysis, std::string& error) {
    error.clear();
    if (!analysis.ok()) {
        error = "analysis has refusals; nothing was converted";
        return {};
    }
    const ElfImage& elf = analysis.elf;
    const std::vector<uint8_t>& bytes = elf.bytes;

    // Guest PT_LOAD segments in ascending vaddr order, with overlap checks.
    std::vector<GuestSegment> guests;
    guests.reserve(elf.loads.size());
    for (const LoadSegment& load : elf.loads) {
        GuestSegment guest;
        guest.guest_vaddr = load.vaddr;
        guest.guest_memsz = load.memsz;
        guest.guest_filesz = load.filesz;
        guest.guest_offset = load.offset;
        guest.elf_flags = load.flags;
        guest.container_base = kContainerHeaderShift + (load.vaddr & ~(kContainerPage - 1));
        uint64_t file_end = 0;
        uint64_t mem_end = 0;
        if (!checked_add(load.vaddr, load.filesz, file_end) ||
            !checked_add(load.vaddr, load.memsz, mem_end)) {
            error = "guest segment address overflows";
            return {};
        }
        uint64_t aligned_file_end = 0;
        uint64_t aligned_mem_end = 0;
        if (!checked_align_up(file_end, kContainerPage, aligned_file_end) ||
            !checked_align_up(mem_end, kContainerPage, aligned_mem_end) ||
            !checked_add(kContainerHeaderShift, aligned_mem_end, aligned_mem_end) ||
            !checked_add(kContainerHeaderShift, aligned_file_end, aligned_file_end)) {
            error = "guest segment size overflows";
            return {};
        }
        guest.container_filesize = aligned_file_end - guest.container_base;
        guest.container_vmsize = aligned_mem_end - guest.container_base;
        if (guest.container_vmsize < guest.container_filesize) {
            error = "guest segment has a larger file size than memory size";
            return {};
        }
        guests.push_back(guest);
    }
    std::sort(guests.begin(), guests.end(), [](const GuestSegment& a, const GuestSegment& b) {
        return a.container_base < b.container_base;
    });
    uint64_t guest_vaddr_end = kContainerHeaderShift;
    for (size_t i = 0; i < guests.size(); ++i) {
        const GuestSegment& guest = guests[i];
        if (i != 0) {
            const GuestSegment& previous = guests[i - 1];
            if (guest.container_base < previous.container_base + previous.container_vmsize) {
                error = "guest PT_LOAD segments overlap after page alignment";
                return {};
            }
        }
        guest_vaddr_end = std::max(guest_vaddr_end,
                                   guest.container_base + guest.container_vmsize);
    }

    // Island layout: one island per rewritten site, in ascending site order.
    uint64_t island_base = 0;
    if (!checked_align_up(guest_vaddr_end, kContainerPage, island_base)) {
        error = "island segment address overflows";
        return {};
    }
    std::vector<IslandSlot> slots(analysis.sites.size());
    uint64_t island_bytes = 0;
    bool any_island = false;
    for (size_t i = 0; i < analysis.sites.size(); ++i) {
        const Site& site = analysis.sites[i];
        const size_t size = island_size(site.kind, site.reg);
        slots[i].size = size;
        slots[i].present = size != 0;
        if (size != 0) {
            slots[i].vaddr = island_base + island_bytes;
            island_bytes += size;
            any_island = true;
        }
    }
    uint64_t island_vmsize = 0;
    if (!checked_align_up(island_bytes, kContainerPage, island_vmsize)) {
        error = "island segment size overflows";
        return {};
    }

    // Data segment: container header, guest descriptors, syscall slot.
    uint64_t data_base = island_base + island_vmsize;
    uint64_t descriptors_bytes = static_cast<uint64_t>(guests.size()) * kGuestDescriptorSize;
    uint64_t slot_offset = 0;
    if (!checked_add(kContainerHeaderSize, descriptors_bytes, slot_offset) ||
        !checked_align_up(slot_offset, 8, slot_offset)) {
        error = "container metadata size overflows";
        return {};
    }
    const uint64_t data_content_size = slot_offset + 8;
    uint64_t data_vmsize = 0;
    if (!checked_align_up(data_content_size, kContainerPage, data_vmsize)) {
        error = "container metadata size overflows";
        return {};
    }
    const uint64_t syscall_slot_vmaddr = data_base + slot_offset;

    // Fixed file layout: header page(s), guest segments, islands, data, __LINKEDIT.
    uint64_t total_size = 0;
    if (!checked_align_up(data_base + data_vmsize, kContainerPage, total_size)) {
        error = "container size overflows";
        return {};
    }
    const uint64_t linkedit_vmaddr = data_base + data_vmsize;
    const uint64_t linkedit_fileoff = total_size;
    const uint64_t linkedit_size = kContainerPage;
    total_size = linkedit_fileoff + linkedit_size;
    if (total_size > (uint64_t(1) << 31)) {
        error = "container would exceed 2 GiB";
        return {};
    }

    // Load commands.
    std::vector<uint8_t> commands;
    append_segment_command(commands, "__TEXT", 0, kContainerHeaderShift, 0,
                           kContainerHeaderShift, kVmProtRead | kVmProtExecute,
                           kVmProtRead | kVmProtExecute);
    for (size_t i = 0; i < guests.size(); ++i) {
        const GuestSegment& guest = guests[i];
        const uint32_t prot = macho_protection(guest.elf_flags);
        const std::string name = "__GUEST_" + std::to_string(i);
        append_segment_command(commands, name.c_str(), guest.container_base,
                               guest.container_vmsize, guest.container_base,
                               guest.container_filesize, prot, prot);
    }
    if (any_island) {
        append_segment_command(commands, "__PEAKARIUM_TEXT", island_base, island_vmsize,
                               island_base, island_vmsize, kVmProtRead | kVmProtExecute,
                               kVmProtRead | kVmProtExecute);
    }
    append_segment_command(commands, "__PEAKARIUM_DATA", data_base, data_vmsize, data_base,
                           data_vmsize, kVmProtRead | kVmProtWrite, kVmProtRead | kVmProtWrite);
    append_segment_command(commands, "__LINKEDIT", linkedit_vmaddr, kContainerPage,
                           linkedit_fileoff, linkedit_size, kVmProtRead, kVmProtRead);

    const DeterministicUuid uuid = uuid_for(bytes);
    const std::string install_name = "@rpath/Peakarium-" + [&uuid] {
        char buffer[32];
        std::snprintf(buffer, sizeof buffer, "%016llx", static_cast<unsigned long long>(uuid.high));
        return std::string(buffer);
    }() + ".dylib";

    append_dylib_command(commands, kLcIdDylib, install_name);
    append_dylib_command(commands, kLcLoadDylib, "/usr/lib/libSystem.B.dylib");

    append_u32(commands, kLcUuid);
    append_u32(commands, 24);
    for (unsigned i = 0; i < 8; ++i) commands.push_back(static_cast<uint8_t>(uuid.high >> (8 * i)));
    for (unsigned i = 0; i < 8; ++i) commands.push_back(static_cast<uint8_t>(uuid.low >> (8 * i)));

    append_u32(commands, kLcBuildVersion);
    append_u32(commands, 24);
    append_u32(commands, kPlatformIos);
    append_u32(commands, kIos26Version);
    append_u32(commands, kIos27Version);
    append_u32(commands, 0);

    append_u32(commands, kLcSymtab);
    append_u32(commands, 24);
    append_u32(commands, 0);
    append_u32(commands, 0);
    append_u32(commands, 0);
    append_u32(commands, 0);

    // Segments: __TEXT, guests, [__PEAKARIUM_TEXT], __PEAKARIUM_DATA, __LINKEDIT.
    // Others: LC_ID_DYLIB, LC_LOAD_DYLIB, LC_UUID, LC_BUILD_VERSION, LC_SYMTAB.
    const uint32_t ncmds =
        static_cast<uint32_t>(3 + guests.size() + (any_island ? 1 : 0) + 5);
    if (32 + commands.size() > kContainerHeaderShift) {
        error = "load commands do not fit in the container header";
        return {};
    }

    std::vector<uint8_t> container(static_cast<size_t>(total_size), 0);
    put_u32(container, 0, kMhMagic64);
    put_u32(container, 4, kCpuTypeArm64);
    put_u32(container, 8, 0);
    put_u32(container, 12, kMhDylib);
    put_u32(container, 16, ncmds);
    put_u32(container, 20, static_cast<uint32_t>(commands.size()));
    put_u32(container, 24, kMhFlags);
    put_u32(container, 28, 0);
    std::memcpy(container.data() + 32, commands.data(), commands.size());

    // Guest segment contents, placed so that guest vaddr V sits at V + D.
    for (const GuestSegment& guest : guests) {
        if (guest.guest_filesz == 0) continue;
        const uint64_t src = guest.guest_offset;
        const uint64_t dst = kContainerHeaderShift + guest.guest_vaddr;
        if (dst + guest.guest_filesz > container.size()) {
            error = "guest segment copy exceeds container";
            return {};
        }
        std::memcpy(container.data() + dst, bytes.data() + src,
                    static_cast<size_t>(guest.guest_filesz));
    }

    // Container header in __PEAKARIUM_DATA.
    std::memcpy(container.data() + data_base, kContainerMagic, 8);
    put_u32(container, static_cast<size_t>(data_base + 8), kContainerVersion);
    put_u32(container, static_cast<size_t>(data_base + 12), static_cast<uint32_t>(guests.size()));
    put_u64(container, static_cast<size_t>(data_base + 16), kContainerHeaderShift);
    put_u64(container, static_cast<size_t>(data_base + 24), syscall_slot_vmaddr);
    for (size_t i = 0; i < guests.size(); ++i) {
        const uint64_t offset = data_base + kContainerHeaderSize + i * kGuestDescriptorSize;
        const GuestSegment& guest = guests[i];
        put_u64(container, static_cast<size_t>(offset), guest.guest_vaddr);
        put_u64(container, static_cast<size_t>(offset + 8), guest.guest_memsz);
        put_u32(container, static_cast<size_t>(offset + 16), guest.elf_flags);
        put_u32(container, static_cast<size_t>(offset + 20), 0);
        put_u64(container, static_cast<size_t>(offset + 24), guest.container_base);
    }

    // Patch call sites and emit islands.
    auto branch_to = [&](uint64_t pc, uint64_t target, uint32_t& out) -> bool {
        const int64_t delta = static_cast<int64_t>(target) - static_cast<int64_t>(pc);
        if (!a64::branch_delta_fits(delta)) return false;
        out = a64::encode_b(delta);
        return true;
    };
    for (size_t i = 0; i < analysis.sites.size(); ++i) {
        const Site& site = analysis.sites[i];
        const IslandSlot& slot = slots[i];
        const uint64_t site_container = kContainerHeaderShift + site.vaddr;
        if (site_container + 4 > container.size()) {
            error = "rewrite site lies outside the container";
            return {};
        }
        if (!slot.present) {
            put_u32_le(container, site_container, a64::kNop);
            continue;
        }
        const uint64_t site_runtime = site_container;
        const uint64_t island_runtime = slot.vaddr;
        const int64_t to_island =
            static_cast<int64_t>(island_runtime) - static_cast<int64_t>(site_runtime);
        if (!a64::branch_delta_fits(to_island)) {
            error = "site at 0x" + [&site] {
                char buffer[32];
                std::snprintf(buffer, sizeof buffer, "%llx",
                              static_cast<unsigned long long>(site.vaddr));
                return std::string(buffer);
            }() + " is out of branch range of its island";
            return {};
        }
        put_u32_le(container, site_container, a64::encode_b(to_island));

        const uint64_t back_target = site_runtime + 4;
        auto emit = [&container, &error](uint64_t vaddr, uint32_t word) {
            if (vaddr + 4 > container.size()) {
                error = "island exceeds container";
                return;
            }
            put_u32_le(container, vaddr, word);
        };
        const size_t n = slot.size / 4;
        std::vector<uint32_t> words;
        words.reserve(n);
        bool append_back_branch = true;
        switch (site.kind) {
            case SiteKind::TpRead: {
                const unsigned reg = site.reg;
                words.push_back(a64::mrs_tpidrro_el0(reg));
                words.push_back(a64::and_clear_low_three_bits(reg));
                words.push_back(a64::ldr_x(reg, reg, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(reg, reg, a64::kThreadBlockTpOffset));
                break;
            }
            case SiteKind::TpWrite: {
                words.push_back(a64::kStpX16X17PreIndex);
                words.push_back(a64::mov_x(16, site.reg));
                words.push_back(a64::mrs_tpidrro_el0(17));
                words.push_back(a64::and_clear_low_three_bits(17));
                words.push_back(a64::ldr_x(17, 17, a64::kTsdSlot6Offset));
                words.push_back(a64::str_x(16, 17, a64::kThreadBlockTpOffset));
                words.push_back(a64::kLdpX16X17PostIndex);
                break;
            }
            case SiteKind::TpReadX18: {
                words.push_back(a64::kStpX16X17PreIndex);
                words.push_back(a64::mrs_tpidrro_el0(16));
                words.push_back(a64::and_clear_low_three_bits(16));
                words.push_back(a64::ldr_x(16, 16, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(17, 16, a64::kThreadBlockTpOffset));
                words.push_back(a64::str_x(17, 16, a64::kThreadBlockX18Offset));
                words.push_back(a64::kLdpX16X17PostIndex);
                break;
            }
            case SiteKind::TpWriteX18: {
                words.push_back(a64::kStpX16X17PreIndex);
                words.push_back(a64::mrs_tpidrro_el0(16));
                words.push_back(a64::and_clear_low_three_bits(16));
                words.push_back(a64::ldr_x(16, 16, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(17, 16, a64::kThreadBlockX18Offset));
                words.push_back(a64::str_x(17, 16, a64::kThreadBlockTpOffset));
                words.push_back(a64::kLdpX16X17PostIndex);
                break;
            }
            case SiteKind::Svc: {
                // blr x16 overwrites X30, so the island saves the guest LR as well.
                words.push_back(a64::kStpX16X30PreIndex);
                uint32_t adrp = 0;
                if (!a64::encode_adrp(slot.vaddr + 4, syscall_slot_vmaddr, 16, adrp)) {
                    error = "syscall slot is out of ADRP range";
                    return {};
                }
                words.push_back(adrp);
                const uint64_t page_offset = syscall_slot_vmaddr & 0xFFF;
                if (page_offset % 8 != 0 || page_offset > 32760) {
                    error = "syscall slot offset is not encodable";
                    return {};
                }
                words.push_back(a64::ldr_x(16, 16, static_cast<unsigned>(page_offset)));
                words.push_back(a64::kBlrX16);
                words.push_back(a64::kLdpX16X30PostIndex);
                break;
            }
            case SiteKind::NopRead:
                break;
            case SiteKind::X18Small: {
                const a64::X18Info info = a64::analyze_x18(site.word);
                a64::X18Scratch scratch;
                if (!info.uses || !a64::choose_x18_scratch(site.word, info, false, scratch)) {
                    error = "internal error: cannot pick x18 scratch registers";
                    return {};
                }
                const unsigned b = scratch.block;
                const unsigned v = scratch.value;
                words.push_back(a64::stp_pre_index(b, v, 31, -16));
                words.push_back(a64::mrs_tpidrro_el0(b));
                words.push_back(a64::and_clear_low_three_bits(b));
                words.push_back(a64::ldr_x(b, b, a64::kTsdSlot6Offset));
                if (info.pc_relative == a64::X18PcRelative::Adr ||
                    info.pc_relative == a64::X18PcRelative::Adrp) {
                    uint64_t target_runtime = 0;
                    if (!a64::x18_pc_relative_target(site.word, info.pc_relative,
                                                     site_runtime, target_runtime)) {
                        error = "x18 PC-relative target address overflows";
                        return {};
                    }
                    uint32_t adrp = 0;
                    if (!a64::encode_adrp(slot.vaddr + 4 * 4,
                                          target_runtime & ~uint64_t(0xFFF), v, adrp)) {
                        error = "x18 PC-relative target is out of ADRP range";
                        return {};
                    }
                    words.push_back(adrp);
                    const unsigned low = static_cast<unsigned>(target_runtime & 0xFFFU);
                    words.push_back(a64::add_imm(v, v, low));
                    words.push_back(a64::str_x(v, b, a64::kThreadBlockX18Offset));
                    words.push_back(a64::ldp_post_index(b, v, 31, 16));
                    break;
                }
                words.push_back(a64::ldr_x(v, b, a64::kThreadBlockX18Offset));
                uint32_t rewritten = 0;
                if (!a64::rewrite_x18_instruction(site.word, info, v, site_runtime,
                                                  slot.vaddr + words.size() * 4,
                                                  rewritten)) {
                    error = "x18 instruction cannot be rewritten";
                    return {};
                }
                words.push_back(rewritten);
                words.push_back(a64::str_x(v, b, a64::kThreadBlockX18Offset));
                words.push_back(a64::ldp_post_index(b, v, 31, 16));
                break;
            }
            case SiteKind::X18Literal: {
                const a64::X18Info info = a64::analyze_x18(site.word);
                a64::X18Scratch scratch;
                if (!info.uses || info.pc_relative != a64::X18PcRelative::Literal ||
                    !a64::choose_x18_scratch(site.word, info, false, scratch)) {
                    error = "internal error: cannot pick x18 literal scratch registers";
                    return {};
                }
                const unsigned b = scratch.block;
                const unsigned v = scratch.value;
                words.push_back(a64::stp_pre_index(b, v, 31, -16));
                words.push_back(a64::mrs_tpidrro_el0(b));
                words.push_back(a64::and_clear_low_three_bits(b));
                words.push_back(a64::ldr_x(b, b, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(v, b, a64::kThreadBlockX18Offset));
                uint64_t target_runtime = 0;
                if (!a64::x18_pc_relative_target(site.word, info.pc_relative,
                                                 site_runtime, target_runtime)) {
                    error = "x18 LDR literal target address overflows";
                    return {};
                }
                uint32_t adrp = 0;
                if (!a64::encode_adrp(slot.vaddr + 5 * 4,
                                      target_runtime & ~uint64_t(0xFFF), b, adrp)) {
                    error = "x18 LDR literal target is out of ADRP range";
                    return {};
                }
                words.push_back(adrp);
                words.push_back(a64::add_imm(b, b, static_cast<unsigned>(target_runtime & 0xFFFU)));
                uint32_t load = 0;
                const unsigned opc = (site.word >> 30) & 3U;
                if (!a64::ldr_literal_load(opc, v, b, load)) {
                    error = "x18 LDR literal form is not supported";
                    return {};
                }
                words.push_back(load);
                words.push_back(a64::mrs_tpidrro_el0(b));
                words.push_back(a64::and_clear_low_three_bits(b));
                words.push_back(a64::ldr_x(b, b, a64::kTsdSlot6Offset));
                words.push_back(a64::str_x(v, b, a64::kThreadBlockX18Offset));
                words.push_back(a64::ldp_post_index(b, v, 31, 16));
                break;
            }
            case SiteKind::X18Big: {
                const a64::X18Info info = a64::analyze_x18(site.word);
                a64::X18Scratch scratch;
                if (!info.uses || !a64::choose_x18_scratch(site.word, info, true, scratch)) {
                    error = "internal error: cannot pick x18 scratch registers";
                    return {};
                }
                const unsigned a = scratch.extra;
                const unsigned b = scratch.block;
                const unsigned v = scratch.value;
                words.push_back(a64::stp_pre_index(a, b, 31,
                                                    -static_cast<int64_t>(
                                                        a64::kX18BigScratchOffset)));
                words.push_back(a64::mrs_tpidrro_el0(a));
                words.push_back(a64::and_clear_low_three_bits(a));
                words.push_back(a64::ldr_x(a, a, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(b, a, a64::kThreadBlockSaveTopOffset));
                words.push_back(a64::sub_imm(b, b, a64::kThreadBlockSaveChunk));
                words.push_back(a64::str_x(b, a, a64::kThreadBlockSaveTopOffset));
                words.push_back(a64::str_x(v, b, 16));
                words.push_back(a64::ldr_x(v, 31, 0));
                words.push_back(a64::str_x(v, b, 0));
                words.push_back(a64::ldr_x(v, 31, 8));
                words.push_back(a64::str_x(v, b, 8));
                words.push_back(a64::add_imm(31, 31, a64::kX18BigScratchOffset));
                words.push_back(a64::ldr_x(v, a, a64::kThreadBlockX18Offset));
                uint32_t rewritten = 0;
                if (!a64::rewrite_x18_instruction(site.word, info, v, site_runtime,
                                                  slot.vaddr + words.size() * 4,
                                                  rewritten)) {
                    error = "x18 PC-relative instruction target is out of range of its island";
                    return {};
                }
                words.push_back(rewritten);
                words.push_back(a64::str_x(v, a, a64::kThreadBlockX18Offset));
                words.push_back(a64::add_imm(v, b, a64::kThreadBlockSaveChunk));
                words.push_back(a64::str_x(v, a, a64::kThreadBlockSaveTopOffset));
                words.push_back(a64::ldr_x(v, b, 16));
                words.push_back(a64::ldr_x(a, b, 0));
                words.push_back(a64::ldr_x(b, b, 8));
                break;
            }
            case SiteKind::X18CondBranch: {
                const a64::X18Info info = a64::analyze_x18(site.word);
                a64::X18Scratch scratch;
                if (!info.uses || !a64::choose_x18_scratch(site.word, info, false, scratch)) {
                    error = "internal error: cannot pick x18 scratch registers";
                    return {};
                }
                const unsigned b = scratch.block;
                const unsigned v = scratch.value;
                words.push_back(a64::stp_pre_index(b, v, 31, -16));
                words.push_back(a64::mrs_tpidrro_el0(b));
                words.push_back(a64::and_clear_low_three_bits(b));
                words.push_back(a64::ldr_x(b, b, a64::kTsdSlot6Offset));
                words.push_back(a64::ldr_x(v, b, a64::kThreadBlockX18Offset));
                uint32_t local = 0;
                if (!a64::rewrite_cond_branch_local(site.word, v, 12, local)) {
                    error = "internal error: cannot encode x18 conditional branch";
                    return {};
                }
                words.push_back(local);
                words.push_back(a64::ldp_post_index(b, v, 31, 16));
                uint32_t back_branch = 0;
                if (!branch_to(slot.vaddr + 7 * 4, back_target, back_branch)) {
                    error = "island branch back to the site is out of range";
                    return {};
                }
                words.push_back(back_branch);
                words.push_back(a64::ldp_post_index(b, v, 31, 16));
                uint64_t target_runtime = 0;
                if (!checked_add(kContainerHeaderShift, site.target, target_runtime) ||
                    target_runtime >= container.size()) {
                    error = "x18 conditional branch target lies outside the container";
                    return {};
                }
                uint32_t target_branch = 0;
                if (!branch_to(slot.vaddr + 9 * 4, target_runtime, target_branch)) {
                    error = "x18 conditional branch target is out of range of its island";
                    return {};
                }
                words.push_back(target_branch);
                append_back_branch = false;
                break;
            }
        }
        if (append_back_branch) {
            const uint64_t branch_pc = slot.vaddr + words.size() * 4;
            uint32_t back_branch = 0;
            if (!branch_to(branch_pc, back_target, back_branch)) {
                error = "island branch back to the site is out of range";
                return {};
            }
            words.push_back(back_branch);
        }
        if (words.size() * 4 != slot.size) {
            error = "internal error: island size mismatch";
            return {};
        }
        for (size_t w = 0; w < words.size(); ++w) {
            emit(slot.vaddr + w * 4, words[w]);
            if (!error.empty()) return {};
        }
    }
    return container;
}

}  // namespace peakarium
