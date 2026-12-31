// SPDX-License-Identifier: GPL-2.0-or-later
#include "loader.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace peakarium::loader;

namespace {

int g_checks = 0;
int g_failures = 0;

void expect(bool condition, const std::string& message) {
  ++g_checks;
  if (!condition) {
    ++g_failures;
    std::cerr << "FAIL: " << message << "\n";
  }
}

template <typename Fn>
void expect_loader_error(Fn&& fn, const std::string& needle, const std::string& label) {
  try {
    fn();
    expect(false, label + ": expected LoaderError containing '" + needle + "'");
  } catch (const LoaderError& error) {
    const std::string text = error.what();
    expect(text.find(needle) != std::string::npos,
           label + ": expected '" + needle + "' in '" + text + "'");
  } catch (const std::exception& error) {
    expect(false, label + ": unexpected exception: " + error.what());
  }
}

// ---------------------------------------------------------------------------
// Little-endian helpers and synthetic container builder
// ---------------------------------------------------------------------------

uint64_t rd64(const std::vector<uint8_t>& data, uint64_t offset) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value |= static_cast<uint64_t>(data[offset + i]) << (8 * i);
  return value;
}
void wr16(std::vector<uint8_t>& data, uint64_t offset, uint16_t value) {
  data[offset] = static_cast<uint8_t>(value);
  data[offset + 1] = static_cast<uint8_t>(value >> 8);
}
void wr32(std::vector<uint8_t>& data, uint64_t offset, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) data[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
void wr64(std::vector<uint8_t>& data, uint64_t offset, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) data[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}
void append_u16(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
}
void append_u32(std::vector<uint8_t>& out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}
void append_u64(std::vector<uint8_t>& out, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}
void append_i64(std::vector<uint8_t>& out, int64_t value) {
  append_u64(out, static_cast<uint64_t>(value));
}
void append_sleb128(std::vector<uint8_t>& out, int64_t value) {
  for (;;) {
    const uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    const int64_t next = value >> 7;
    const bool sign = (byte & 0x40) != 0;
    if ((next == 0 && !sign) || (next == -1 && sign)) {
      out.push_back(byte);
      return;
    }
    out.push_back(static_cast<uint8_t>(byte | 0x80));
    value = next;
  }
}
std::vector<uint8_t> make_aps2(const std::vector<int64_t>& values) {
  std::vector<uint8_t> out = {'A', 'P', 'S', '2'};
  for (int64_t value : values) append_sleb128(out, value);
  return out;
}

uint64_t align_up(uint64_t value, uint64_t alignment) {
  return (value + alignment - 1) & ~(alignment - 1);
}

struct GuestPage {
  uint64_t vaddr = 0;
  uint64_t memsz = 0x4000;
  uint32_t elf_flags = 0;
  std::vector<uint8_t> bytes;
};

struct BuiltContainer {
  std::vector<uint8_t> bytes;
  uint64_t data_vmaddr = 0;
  uint64_t slot_vmaddr = 0;
};

uint32_t mach_prot(uint32_t flags) {
  uint32_t prot = 0;
  if (flags & 4) prot |= 1;
  if (flags & 2) prot |= 2;
  if (flags & 1) prot |= 4;
  return prot;
}

std::vector<uint8_t> segment_command(const std::string& name, uint64_t vmaddr, uint64_t vmsize,
                                     uint64_t fileoff, uint64_t filesize, uint32_t maxprot,
                                     uint32_t initprot) {
  std::vector<uint8_t> out;
  append_u32(out, 0x19);
  append_u32(out, 72);
  char raw[16] = {0};
  std::memcpy(raw, name.data(), std::min<size_t>(name.size(), 16));
  out.insert(out.end(), raw, raw + 16);
  append_u64(out, vmaddr);
  append_u64(out, vmsize);
  append_u64(out, fileoff);
  append_u64(out, filesize);
  append_u32(out, maxprot);
  append_u32(out, initprot);
  append_u32(out, 0);
  append_u32(out, 0);
  return out;
}

BuiltContainer build_container_pages(std::vector<GuestPage> guests, bool include_peak_text) {
  std::sort(guests.begin(), guests.end(),
            [](const GuestPage& a, const GuestPage& b) { return a.vaddr < b.vaddr; });
  const uint64_t guest_count = guests.size();
  bool has_peak_text = include_peak_text;
  uint64_t data_vmaddr = 0;
  uint64_t cursor = 0x4000;
  std::vector<uint64_t> guest_offsets;
  for (const GuestPage& guest : guests) {
    if (guest.bytes.size() > 0x4000) throw std::runtime_error("test page too large");
    const uint64_t expected = 0x4000 + guest.vaddr;
    if (expected != cursor) throw std::runtime_error("test guests must be contiguous pages");
    guest_offsets.push_back(cursor);
    cursor += 0x4000;
  }
  if (has_peak_text) cursor += 0x4000;
  data_vmaddr = cursor;
  cursor += 0x4000;
  const uint64_t linkedit = cursor;
  cursor += 0x4000;
  const uint64_t total = cursor;

  struct OutSegment {
    std::string name;
    uint64_t vmaddr;
    uint64_t fileoff;
    uint32_t maxprot;
    uint32_t initprot;
    bool include_in_commands = true;
  };
  std::vector<OutSegment> commands;
  commands.push_back({"__TEXT", 0, 0, 5, 5, true});
  for (size_t i = 0; i < guests.size(); ++i) {
    const uint32_t prot = mach_prot(guests[i].elf_flags);
    commands.push_back({"__GUEST_" + std::to_string(i), guest_offsets[i], guest_offsets[i], prot,
                        prot, true});
  }
  if (has_peak_text) commands.push_back({"__PEAKARIUM_TEXT", data_vmaddr - 0x4000,
                                         data_vmaddr - 0x4000, 5, 5, true});
  commands.push_back({"__PEAKARIUM_DATA", data_vmaddr, data_vmaddr, 3, 3, true});
  commands.push_back({"__LINKEDIT", linkedit, linkedit, 1, 1, true});

  std::vector<uint8_t> load_commands;
  for (const OutSegment& segment : commands) {
    std::vector<uint8_t> cmd = segment_command(segment.name, segment.vmaddr, 0x4000,
                                               segment.fileoff, 0x4000, segment.maxprot,
                                               segment.initprot);
    load_commands.insert(load_commands.end(), cmd.begin(), cmd.end());
  }
  std::vector<uint8_t> build_version;
  append_u32(build_version, 0x32);
  append_u32(build_version, 24);
  append_u32(build_version, 2);  // iOS
  append_u32(build_version, 0x001A0000);
  append_u32(build_version, 0x001B0000);
  append_u32(build_version, 0);
  load_commands.insert(load_commands.end(), build_version.begin(), build_version.end());

  std::vector<uint8_t> bytes(total, 0);
  if (32 + load_commands.size() > 0x4000) throw std::runtime_error("load commands too large");
  wr32(bytes, 0, 0xFEEDFACF);
  wr32(bytes, 4, 0x0100000C);
  wr32(bytes, 8, 0);
  wr32(bytes, 12, 6);  // MH_DYLIB
  wr32(bytes, 16, static_cast<uint32_t>(commands.size() + 1));
  wr32(bytes, 20, static_cast<uint32_t>(load_commands.size()));
  wr32(bytes, 24, 0x85);
  wr32(bytes, 28, 0);
  std::memcpy(bytes.data() + 32, load_commands.data(), load_commands.size());

  for (size_t i = 0; i < guests.size(); ++i) {
    std::memcpy(bytes.data() + guest_offsets[i], guests[i].bytes.data(), guests[i].bytes.size());
  }

  const uint64_t slot_offset = align_up(32 + guest_count * 32, 8);
  const uint64_t slot = data_vmaddr + slot_offset;
  std::memcpy(bytes.data() + data_vmaddr, "PKRMACH1", 8);
  wr32(bytes, data_vmaddr + 8, 1);
  wr32(bytes, data_vmaddr + 12, static_cast<uint32_t>(guest_count));
  wr64(bytes, data_vmaddr + 16, 0x4000);
  wr64(bytes, data_vmaddr + 24, slot);
  for (size_t i = 0; i < guests.size(); ++i) {
    const uint64_t descriptor = data_vmaddr + 32 + i * 32;
    wr64(bytes, descriptor, guests[i].vaddr);
    wr64(bytes, descriptor + 8, guests[i].memsz);
    wr32(bytes, descriptor + 16, guests[i].elf_flags);
    wr32(bytes, descriptor + 20, 0);
    wr64(bytes, descriptor + 24, 0x4000 + (guests[i].vaddr & ~uint64_t(0x3fff)));
  }
  return BuiltContainer{std::move(bytes), data_vmaddr, slot};
}

struct ContainerStorage {
  std::unique_ptr<std::vector<uint8_t>> bytes;
  ContainerImage image;

  explicit ContainerStorage(std::vector<uint8_t>&& data)
      : bytes(std::make_unique<std::vector<uint8_t>>(std::move(data))),
        image(ContainerImage::parse(bytes->data(), bytes->size(),
                                    reinterpret_cast<uint64_t>(bytes->data()))) {}
  ContainerStorage(const ContainerStorage&) = delete;
  ContainerStorage& operator=(const ContainerStorage&) = delete;
  ContainerStorage(ContainerStorage&&) = default;
  ContainerStorage& operator=(ContainerStorage&&) = default;
};

// ---------------------------------------------------------------------------
// Synthetic guest ELF64 builder
// ---------------------------------------------------------------------------

constexpr uint64_t kInitArrayGuest = 0x4400;
constexpr uint64_t kDataGuest = 0x5000;
constexpr uint64_t kFn1 = 0x3000;
constexpr uint64_t kFn2 = 0x3004;
constexpr uint64_t kResolver = 0x3008;

struct SymbolDef {
  std::string name;
  uint64_t value = 0;
  uint64_t size = 0;
  uint8_t bind = 1;
  uint8_t type = 2;
  uint8_t visibility = 0;
  uint16_t shndx = 1;
  uint16_t version_index = 1;
};

struct RelocDef {
  uint64_t offset = 0;
  uint32_t type = 0;
  std::string symbol;
  int64_t addend = 0;
};

struct VersionDefDef {
  uint16_t index = 0;
  std::string name;
};

struct VersionNeedDef {
  uint16_t index = 0;
  std::string name;
  std::string file;
};

struct RelrDef {
  uint64_t target = 0;
  uint64_t initial = 0;
};

struct ElfSpec {
  std::string soname;
  std::vector<std::string> needed;
  std::vector<SymbolDef> symbols;
  std::vector<RelocDef> rela;
  std::vector<RelocDef> jmprel;
  std::vector<RelrDef> relr;
  std::vector<uint8_t> aps2;
  std::vector<uint64_t> init_array;
  uint64_t init_vaddr = 0;
  bool use_gnu_hash = true;
  bool use_sysv_hash = false;
  bool symbolic = false;
  std::vector<VersionDefDef> version_defs;
  std::vector<VersionNeedDef> version_needs;
  bool has_tls = false;
  uint64_t tls_memsz = 0;
  uint64_t tls_align = 1;
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> rw_writes;
  std::vector<std::pair<int64_t, uint64_t>> extra_dynamic;
};

SymbolDef sym_func(const std::string& name, uint64_t value = kFn1) {
  return SymbolDef{name, value, 16, 1, 2, 0, 1, 1};
}
SymbolDef sym_undef(const std::string& name, uint8_t bind = 1) {
  return SymbolDef{name, 0, 0, bind, 2, 0, 0, 1};
}
SymbolDef sym_undef_tls(const std::string& name) {
  return SymbolDef{name, 0, 0, 1, 6, 0, 0, 1};
}
SymbolDef sym_data(const std::string& name, uint64_t value, uint64_t size) {
  return SymbolDef{name, value, size, 1, 1, 0, 2, 1};
}
SymbolDef sym_tls(const std::string& name, uint64_t offset) {
  return SymbolDef{name, offset, 8, 1, 6, 0, 3, 1};
}
RelocDef reloc(uint64_t offset, uint32_t type, const std::string& symbol = "",
               int64_t addend = 0) {
  return RelocDef{offset, type, symbol, addend};
}

uint32_t gnu_hash_name(const std::string& name) {
  uint32_t hash = 5381;
  for (unsigned char c : name) hash = hash * 33 + c;
  return hash;
}
uint32_t sysv_hash_name(const std::string& name) {
  uint32_t hash = 0;
  for (unsigned char c : name) {
    hash = (hash << 4) + c;
    const uint32_t high = hash & 0xf0000000U;
    if (high != 0) hash ^= high >> 24;
    hash &= ~high;
  }
  return hash;
}

constexpr uint32_t kGnuBuckets = 4;

void build_elf_pages(const ElfSpec& spec, std::vector<uint8_t>& rx, std::vector<uint8_t>& rw) {
  rx.assign(0x4000, 0);
  rw.assign(0x4000, 0);
  const bool versioning = !spec.version_defs.empty() || !spec.version_needs.empty();

  struct Placed {
    SymbolDef def;
    uint32_t name_off = 0;
  };
  std::vector<SymbolDef> unhashed;
  std::vector<SymbolDef> hashed;
  for (const SymbolDef& def : spec.symbols) {
    const bool exported = def.shndx != 0 && def.bind != 0 && def.visibility != 1 &&
                          def.visibility != 2;
    if (spec.use_gnu_hash && exported) {
      hashed.push_back(def);
    } else {
      unhashed.push_back(def);
    }
  }
  if (spec.use_gnu_hash) {
    std::stable_sort(hashed.begin(), hashed.end(), [](const SymbolDef& a, const SymbolDef& b) {
      return (gnu_hash_name(a.name) % kGnuBuckets) < (gnu_hash_name(b.name) % kGnuBuckets);
    });
  }
  std::vector<SymbolDef> ordered;
  if (spec.use_gnu_hash) {
    ordered.insert(ordered.end(), unhashed.begin(), unhashed.end());
    ordered.insert(ordered.end(), hashed.begin(), hashed.end());
  } else {
    ordered = spec.symbols;
  }

  std::vector<uint8_t> strtab(1, 0);
  auto intern = [&strtab](const std::string& text) -> uint32_t {
    if (text.empty()) return 0;
    const uint32_t offset = static_cast<uint32_t>(strtab.size());
    strtab.insert(strtab.end(), text.begin(), text.end());
    strtab.push_back(0);
    return offset;
  };

  std::vector<Placed> placed;
  placed.push_back({SymbolDef{"", 0, 0, 0, 0, 0, 0, 1}, 0});
  std::unordered_map<std::string, uint32_t> symbol_index;
  for (const SymbolDef& def : ordered) {
    Placed p;
    p.def = def;
    p.name_off = intern(def.name);
    const uint32_t index = static_cast<uint32_t>(placed.size());
    if (!def.name.empty()) symbol_index[def.name] = index;
    placed.push_back(std::move(p));
  }
  const uint32_t symbol_count = static_cast<uint32_t>(placed.size());
  const uint32_t symoffset =
      spec.use_gnu_hash ? static_cast<uint32_t>(1 + unhashed.size() + 1) - 1 : symbol_count;
  // When hashing, unhashed specs are indices 1..unhashed.size(), hashed start after them.
  const uint32_t gnu_symoffset =
      spec.use_gnu_hash ? static_cast<uint32_t>(1 + unhashed.size()) : symbol_count;

  std::vector<uint32_t> needed_offsets;
  for (const std::string& name : spec.needed) needed_offsets.push_back(intern(name));
  const uint32_t soname_offset = intern(spec.soname);
  std::vector<uint32_t> def_name_offsets;
  for (const VersionDefDef& def : spec.version_defs) def_name_offsets.push_back(intern(def.name));
  std::vector<uint32_t> need_name_offsets;
  std::vector<uint32_t> need_file_offsets;
  for (const VersionNeedDef& need : spec.version_needs) {
    need_name_offsets.push_back(intern(need.name));
    need_file_offsets.push_back(intern(need.file));
  }

  // Symbol table.
  std::vector<uint8_t> dynsym;
  for (const Placed& p : placed) {
    append_u32(dynsym, p.name_off);
    dynsym.push_back(static_cast<uint8_t>((p.def.bind << 4) | (p.def.type & 0x0f)));
    dynsym.push_back(p.def.visibility);
    append_u16(dynsym, p.def.shndx);
    append_u64(dynsym, p.def.value);
    append_u64(dynsym, p.def.size);
  }

  // Version tables.
  std::vector<uint8_t> versym_bytes;
  std::vector<uint8_t> verdef_bytes;
  std::vector<uint8_t> verneed_bytes;
  if (versioning) {
    for (uint32_t i = 0; i < symbol_count; ++i) {
      uint16_t value = i == 0 ? 0 : placed[i].def.version_index;
      append_u16(versym_bytes, value);
    }
    for (size_t i = 0; i < spec.version_defs.size(); ++i) {
      const VersionDefDef& def = spec.version_defs[i];
      append_u16(verdef_bytes, 1);  // vd_version
      append_u16(verdef_bytes, 0);  // vd_flags
      append_u16(verdef_bytes, def.index);
      append_u16(verdef_bytes, 1);  // vd_cnt
      append_u32(verdef_bytes, sysv_hash_name(def.name));
      append_u32(verdef_bytes, 20);  // vd_aux
      append_u32(verdef_bytes, i + 1 < spec.version_defs.size() ? 36 : 0);
      append_u32(verdef_bytes, sysv_hash_name(def.name));
      append_u16(verdef_bytes, 0);
      append_u16(verdef_bytes, def.index);
      append_u32(verdef_bytes, def_name_offsets[i]);
      append_u32(verdef_bytes, 0);
    }
    for (size_t i = 0; i < spec.version_needs.size(); ++i) {
      const VersionNeedDef& need = spec.version_needs[i];
      append_u16(verneed_bytes, 1);  // vn_version
      append_u16(verneed_bytes, 1);  // vn_cnt
      append_u32(verneed_bytes, need_file_offsets[i]);
      append_u32(verneed_bytes, 16);  // vn_aux
      append_u32(verneed_bytes, i + 1 < spec.version_needs.size() ? 32 : 0);
      append_u32(verneed_bytes, sysv_hash_name(need.name));
      append_u16(verneed_bytes, 0);
      append_u16(verneed_bytes, need.index);
      append_u32(verneed_bytes, need_name_offsets[i]);
      append_u32(verneed_bytes, 0);
    }
  }

  // GNU hash table.
  std::vector<uint8_t> gnu_hash_bytes;
  if (spec.use_gnu_hash) {
    std::vector<uint64_t> bloom(1, 0);
    std::vector<uint32_t> buckets(kGnuBuckets, 0);
    const size_t hashed_count = symbol_count - gnu_symoffset;
    std::vector<uint32_t> chains(hashed_count, 0);
    for (size_t pos = 0; pos < hashed_count; ++pos) {
      const uint32_t index = gnu_symoffset + static_cast<uint32_t>(pos);
      const std::string& name = placed[index].def.name;
      const uint32_t hash = gnu_hash_name(name);
      const uint32_t bucket = hash % kGnuBuckets;
      if (buckets[bucket] == 0) buckets[bucket] = index;
      const uint64_t bit0 = uint64_t(1) << (hash % 64);
      const uint64_t bit1 = uint64_t(1) << ((hash >> 6) % 64);
      bloom[0] |= bit0 | bit1;
      uint32_t chain = hash & ~1U;
      const bool last =
          pos + 1 == hashed_count ||
          (gnu_hash_name(placed[index + 1].def.name) % kGnuBuckets) != bucket;
      if (last) chain |= 1U;
      chains[pos] = chain;
    }
    append_u32(gnu_hash_bytes, kGnuBuckets);
    append_u32(gnu_hash_bytes, gnu_symoffset);
    append_u32(gnu_hash_bytes, 1);  // bloom_size
    append_u32(gnu_hash_bytes, 6);  // bloom_shift
    append_u64(gnu_hash_bytes, bloom[0]);
    for (uint32_t bucket : buckets) append_u32(gnu_hash_bytes, bucket);
    for (uint32_t chain : chains) append_u32(gnu_hash_bytes, chain);
  }

  // SysV hash table.
  std::vector<uint8_t> sysv_hash_bytes;
  if (spec.use_sysv_hash) {
    const uint32_t nbucket = 4;
    std::vector<uint32_t> buckets(nbucket, 0);
    std::vector<uint32_t> chains(symbol_count, 0);
    for (uint32_t i = 1; i < symbol_count; ++i) {
      const uint32_t bucket = sysv_hash_name(placed[i].def.name) % nbucket;
      chains[i] = buckets[bucket];
      buckets[bucket] = i;
    }
    append_u32(sysv_hash_bytes, nbucket);
    append_u32(sysv_hash_bytes, symbol_count);
    for (uint32_t bucket : buckets) append_u32(sysv_hash_bytes, bucket);
    for (uint32_t chain : chains) append_u32(sysv_hash_bytes, chain);
  }

  // Relocation tables.
  std::vector<RelocDef> all_rela = spec.rela;
  for (size_t i = 0; i < spec.init_array.size(); ++i) {
    all_rela.push_back(reloc(kInitArrayGuest + i * 8, 1027, "", static_cast<int64_t>(spec.init_array[i])));
  }
  auto encode_relocs = [&symbol_index, &placed](const std::vector<RelocDef>& list,
                                                const std::string& table_name) {
    std::vector<uint8_t> out;
    for (const RelocDef& entry : list) {
      uint32_t sym = 0;
      if (!entry.symbol.empty()) {
        const auto it = symbol_index.find(entry.symbol);
        if (it == symbol_index.end()) {
          throw std::runtime_error("test builder: unknown symbol '" + entry.symbol + "' in " +
                                   table_name);
        }
        sym = it->second;
      }
      append_u64(out, entry.offset);
      append_u64(out, (static_cast<uint64_t>(sym) << 32) | entry.type);
      append_i64(out, entry.addend);
    }
    (void)placed;
    return out;
  };
  std::vector<uint8_t> rela_bytes = encode_relocs(all_rela, "rela");
  std::vector<uint8_t> jmprel_bytes = encode_relocs(spec.jmprel, "jmprel");

  // RELR words and initial data.
  std::vector<uint8_t> relr_bytes;
  for (size_t i = 0; i < spec.relr.size();) {
    const RelrDef& first = spec.relr[i];
    if (first.target < 0x4000 || first.target + 8 > 0x8000) {
      throw std::runtime_error("test builder: RELR target outside RW page");
    }
    wr64(rw, first.target - 0x4000, first.initial);
    append_u64(relr_bytes, first.target);
    size_t next = i + 1;
    uint64_t bitmap = 1;
    uint64_t count = 0;
    while (next < spec.relr.size() && count < 63 &&
           spec.relr[next].target == first.target + 8 * (count + 1)) {
      if (spec.relr[next].target + 8 > 0x8000) {
        throw std::runtime_error("test builder: RELR target outside RW page");
      }
      wr64(rw, spec.relr[next].target - 0x4000, spec.relr[next].initial);
      bitmap |= (uint64_t(2) << count);
      ++count;
      ++next;
    }
    if (count != 0) append_u64(relr_bytes, bitmap);
    i = next;
  }

  // Init tokens are written before the RELATIVE relocation overwrites them.
  for (size_t i = 0; i < spec.init_array.size(); ++i) {
    if (i >= 64) throw std::runtime_error("test builder: too many init_array entries");
    wr64(rw, (kInitArrayGuest - 0x4000) + i * 8, spec.init_array[i]);
  }

  uint32_t phnum = 3;
  if (spec.has_tls) ++phnum;
  uint64_t cursor = 64 + static_cast<uint64_t>(phnum) * 56;
  auto alloc = [&cursor, &rx](const std::vector<uint8_t>& data, uint64_t alignment = 8) {
    cursor = align_up(cursor, alignment);
    if (cursor + data.size() > 0x4000) throw std::runtime_error("test ELF tables exceed RX page");
    const uint64_t address = cursor;
    if (!data.empty()) std::memcpy(rx.data() + cursor, data.data(), data.size());
    cursor += data.size();
    return address;
  };

  const uint64_t strtab_addr = alloc(strtab);
  const uint64_t dynsym_addr = alloc(dynsym);
  const uint64_t gnu_addr = gnu_hash_bytes.empty() ? 0 : alloc(gnu_hash_bytes);
  const uint64_t sysv_addr = sysv_hash_bytes.empty() ? 0 : alloc(sysv_hash_bytes);
  const uint64_t versym_addr = versym_bytes.empty() ? 0 : alloc(versym_bytes);
  const uint64_t verdef_addr = verdef_bytes.empty() ? 0 : alloc(verdef_bytes);
  const uint64_t verneed_addr = verneed_bytes.empty() ? 0 : alloc(verneed_bytes);
  const uint64_t rela_addr = rela_bytes.empty() ? 0 : alloc(rela_bytes);
  const uint64_t jmprel_addr = jmprel_bytes.empty() ? 0 : alloc(jmprel_bytes);
  const uint64_t relr_addr = relr_bytes.empty() ? 0 : alloc(relr_bytes);
  const uint64_t aps2_addr = spec.aps2.empty() ? 0 : alloc(spec.aps2);

  // Dynamic table in RW at guest 0x4000.
  std::vector<std::pair<int64_t, uint64_t>> tags;
  for (uint32_t offset : needed_offsets) tags.push_back({1, offset});
  if (!spec.soname.empty()) tags.push_back({14, soname_offset});
  tags.push_back({5, strtab_addr});
  tags.push_back({10, strtab.size()});
  tags.push_back({6, dynsym_addr});
  tags.push_back({11, 24});
  if (!gnu_hash_bytes.empty()) tags.push_back({0x6ffffef5, gnu_addr});
  if (!sysv_hash_bytes.empty()) tags.push_back({4, sysv_addr});
  if (!rela_bytes.empty()) {
    tags.push_back({7, rela_addr});
    tags.push_back({8, rela_bytes.size()});
    tags.push_back({9, 24});
  }
  if (!jmprel_bytes.empty()) {
    tags.push_back({23, jmprel_addr});
    tags.push_back({2, jmprel_bytes.size()});
    tags.push_back({20, 7});
  }
  if (!relr_bytes.empty()) {
    tags.push_back({36, relr_addr});
    tags.push_back({35, relr_bytes.size()});
    tags.push_back({37, 8});
  }
  if (!spec.aps2.empty()) {
    tags.push_back({0x60000011LL, aps2_addr});
    tags.push_back({0x60000012LL, spec.aps2.size()});
  }
  if (spec.init_vaddr != 0) tags.push_back({12, spec.init_vaddr});
  if (!spec.init_array.empty()) {
    tags.push_back({25, kInitArrayGuest});
    tags.push_back({27, spec.init_array.size() * 8});
  }
  if (spec.symbolic) tags.push_back({16, 0});
  if (!versym_bytes.empty()) tags.push_back({0x6ffffff0, versym_addr});
  if (!verdef_bytes.empty()) {
    tags.push_back({0x6ffffffc, verdef_addr});
    tags.push_back({0x6ffffffd, spec.version_defs.size()});
  }
  if (!verneed_bytes.empty()) {
    tags.push_back({0x6ffffffe, verneed_addr});
    tags.push_back({0x6fffffff, spec.version_needs.size()});
  }
  for (const auto& extra : spec.extra_dynamic) tags.push_back(extra);
  tags.push_back({0, 0});
  std::vector<uint8_t> dynamic_bytes;
  for (const auto& tag : tags) {
    append_i64(dynamic_bytes, tag.first);
    append_u64(dynamic_bytes, tag.second);
  }
  if (dynamic_bytes.size() > 0x400) throw std::runtime_error("test ELF dynamic table too large");
  std::memcpy(rw.data(), dynamic_bytes.data(), dynamic_bytes.size());

  for (const auto& write : spec.rw_writes) {
    if (write.first < 0x4000 || write.first + write.second.size() > 0x8000) {
      throw std::runtime_error("test builder: rw write outside RW page");
    }
    const uint64_t offset = write.first - 0x4000;
    std::memcpy(rw.data() + offset, write.second.data(), write.second.size());
  }

  // ELF header and program headers.
  rx[0] = 0x7f;
  rx[1] = 'E';
  rx[2] = 'L';
  rx[3] = 'F';
  rx[4] = 2;  // 64-bit
  rx[5] = 1;  // little-endian
  rx[6] = 1;  // version
  wr16(rx, 16, 3);    // ET_DYN
  wr16(rx, 18, 183);  // EM_AARCH64
  wr32(rx, 20, 1);
  wr64(rx, 32, 64);  // e_phoff
  wr16(rx, 52, 64);
  wr16(rx, 54, 56);
  wr16(rx, 56, static_cast<uint16_t>(phnum));
  auto write_phdr = [&rx](uint32_t index, uint32_t type, uint32_t flags, uint64_t offset,
                          uint64_t vaddr, uint64_t filesz, uint64_t memsz, uint64_t alignment) {
    const uint64_t base = 64 + static_cast<uint64_t>(index) * 56;
    wr32(rx, base, type);
    wr32(rx, base + 4, flags);
    wr64(rx, base + 8, offset);
    wr64(rx, base + 16, vaddr);
    wr64(rx, base + 24, 0);
    wr64(rx, base + 32, filesz);
    wr64(rx, base + 40, memsz);
    wr64(rx, base + 48, alignment);
  };
  write_phdr(0, 1, 5, 0, 0, 0x4000, 0x4000, 0x4000);
  write_phdr(1, 1, 6, 0x4000, 0x4000, 0x4000, 0x4000, 0x4000);
  write_phdr(2, 2, 6, 0x4000, 0x4000, dynamic_bytes.size(), dynamic_bytes.size(), 8);
  if (spec.has_tls) {
    write_phdr(3, 7, 4, 0x4800, 0x4800, 0, spec.tls_memsz, spec.tls_align);
  }
  (void)symoffset;
}

struct ElfContainer {
  uint64_t data_vmaddr = 0;
  uint64_t slot_vmaddr = 0;
  std::unique_ptr<ContainerStorage> storage;
};

ElfContainer make_elf_container(const ElfSpec& spec, bool include_peak_text = true) {
  std::vector<uint8_t> rx;
  std::vector<uint8_t> rw;
  build_elf_pages(spec, rx, rw);
  std::vector<GuestPage> pages;
  pages.push_back(GuestPage{0, 0x4000, 5, std::move(rx)});
  pages.push_back(GuestPage{0x4000, 0x4000, 6, std::move(rw)});
  BuiltContainer built = build_container_pages(std::move(pages), include_peak_text);
  ElfContainer out;
  out.data_vmaddr = built.data_vmaddr;
  out.slot_vmaddr = built.slot_vmaddr;
  out.storage = std::make_unique<ContainerStorage>(std::move(built.bytes));
  return out;
}

ContainerInput input_for(const ElfContainer& container, const std::string& fallback = {}) {
  return ContainerInput{container.storage->image, fallback};
}

uint64_t read_guest_literal(const ElfContainer& container, uint64_t guest_vaddr) {
  return rd64(*container.storage->bytes, 0x4000 + guest_vaddr);
}
std::string read_guest_string(const ElfContainer& container, uint64_t guest_vaddr, size_t size) {
  const auto& bytes = *container.storage->bytes;
  const uint64_t offset = 0x4000 + guest_vaddr;
  return std::string(reinterpret_cast<const char*>(bytes.data() + offset), size);
}

ElfSpec base_spec(const std::string& soname = "libtest.so") {
  ElfSpec spec;
  spec.soname = soname;
  spec.symbols = {sym_func("foo", kFn1)};
  return spec;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

void test_container_parse_and_validation() {
  ElfContainer good = make_elf_container(base_spec("libgood.so"), false);
  const ContainerImage& image = good.storage->image;
  expect(image.size() == good.storage->bytes->size(), "container size");
  const uint64_t base = reinterpret_cast<uint64_t>(good.storage->bytes->data());
  expect(image.image_base() == base, "container image base");
  expect(image.guest_base() == base + 0x4000, "container guest base");
  expect(image.guest_segments().size() == 2, "two guest descriptors");
  expect(image.syscall_slot_vmaddr() == good.slot_vmaddr, "syscall slot vmaddr");
  expect(image.syscall_slot_runtime() == base + good.slot_vmaddr, "syscall slot runtime");
  expect(image.find_segment("__PEAKARIUM_TEXT") == nullptr, "optional islands segment");
  expect(image.find_segment("__PEAKARIUM_DATA") != nullptr, "data segment");
  expect(image.guest_to_runtime(0x3000) == image.guest_base() + 0x3000, "guest translation");
  expect(image.guest_range_is_writable_data(0x5000, 8), "rw guest range is writable");
  expect(!image.guest_range_is_writable_data(0x3000, 8), "rx guest range is not writable");
  uint8_t* guest_bytes = image.guest_pointer(0x3000, 4);
  expect(guest_bytes == good.storage->bytes->data() + 0x4000 + 0x3000, "guest pointer");
  expect_loader_error([&] { (void)image.guest_to_runtime(0x9000, 1); }, "outside the guest segments",
                      "guest translation outside segments");
}

void test_container_rejections() {
  auto expect_parse_error = [](std::vector<uint8_t>& bytes, const std::string& needle,
                               const std::string& label) {
    try {
      (void)ContainerImage::parse(bytes.data(), bytes.size(),
                                  reinterpret_cast<uint64_t>(bytes.data()));
      expect(false, label + ": expected error");
    } catch (const LoaderError& error) {
      const std::string text = error.what();
      expect(text.find(needle) != std::string::npos,
             label + ": expected '" + needle + "' in '" + text + "'");
    }
  };
  {
    ElfContainer c = make_elf_container(base_spec());
    wr64(*c.storage->bytes, c.data_vmaddr + 16, 0x3000);
    expect_parse_error(*c.storage->bytes, "guest bias", "bad bias");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    (*c.storage->bytes)[c.data_vmaddr] = 'X';
    expect_parse_error(*c.storage->bytes, "magic", "bad metadata magic");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    wr32(*c.storage->bytes, c.data_vmaddr + 8, 2);
    expect_parse_error(*c.storage->bytes, "metadata version", "bad metadata version");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    wr32(*c.storage->bytes, c.data_vmaddr + 12, 3);
    expect_parse_error(*c.storage->bytes, "descriptor count", "bad descriptor count");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    wr32(*c.storage->bytes, c.data_vmaddr + 32 + 20, 1);
    expect_parse_error(*c.storage->bytes, "reserved", "non-zero reserved field");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    wr64(*c.storage->bytes, c.data_vmaddr + 32 + 24, 0x5000);
    expect_parse_error(*c.storage->bytes, "container address", "bad descriptor vmaddr");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    wr64(*c.storage->bytes, c.data_vmaddr + 24, c.slot_vmaddr + 8);
    expect_parse_error(*c.storage->bytes, "syscall slot address", "bad syscall slot address");
  }
  {
    std::vector<GuestPage> pages;
    pages.push_back(GuestPage{0, 0x4000, 3, std::vector<uint8_t>(0x4000, 0)});
    BuiltContainer built = build_container_pages(std::move(pages), false);
    expect_parse_error(built.bytes, "writable and executable", "W+X guest segment");
  }
  {
    ElfContainer c = make_elf_container(base_spec());
    // Corrupt the Mach-O header magic.
    wr32(*c.storage->bytes, 0, 0xDEADBEEF);
    expect_parse_error(*c.storage->bytes, "not a 64-bit Mach-O", "bad Mach-O magic");
  }
  {
    auto bytes = std::vector<uint8_t>(16, 0);
    expect_parse_error(bytes, "truncated Mach-O header", "truncated container");
  }
}

void test_syscall_slot_and_thread_block() {
  ElfContainer c = make_elf_container(base_spec());
  const uint64_t base = reinterpret_cast<uint64_t>(c.storage->bytes->data());
  const uint64_t helper = 0x1122334455667788ULL;
  const uint64_t runtime = c.storage->image.fill_syscall_slot(helper);
  expect(runtime == base + c.slot_vmaddr, "fill returns slot runtime address");
  expect(c.storage->image.syscall_slot_value() == helper, "slot value after fill");
  expect(rd64(*c.storage->bytes, c.slot_vmaddr) == helper, "slot bytes are little-endian");
  expect(c.storage->image.fill_syscall_slot(0) == runtime, "refill returns same runtime address");
  expect(c.storage->image.syscall_slot_value() == 0, "refill clears slot");

  alignas(16) uint8_t block[1024];
  std::memset(block, 0xAA, sizeof block);
  ThreadBlock::initialize(block, sizeof block);
  const uint64_t block_addr = reinterpret_cast<uint64_t>(block);
  expect(ThreadBlock::guest_tp(block) == 0, "thread block TP starts at zero");
  expect(ThreadBlock::guest_x18(block) == 0, "thread block x18 starts at zero");
  expect(ThreadBlock::save_stack_top(block) == block_addr + 1024, "thread block save top");
  ThreadBlock::set_guest_tp(block, 0x1234);
  ThreadBlock::set_guest_x18(block, 0x5678);
  ThreadBlock::set_save_stack_top(block, block_addr + 992);
  expect(ThreadBlock::guest_tp(block) == 0x1234, "set guest TP");
  expect(ThreadBlock::guest_x18(block) == 0x5678, "set guest x18");
  expect(ThreadBlock::save_stack_top(block) == block_addr + 992, "set save top");
  alignas(16) uint8_t small[100];
  expect_loader_error([&] { ThreadBlock::initialize(small, sizeof small); }, "smaller than 1024",
                      "small thread block");
  alignas(16) uint8_t unaligned_storage[1040];
  expect_loader_error([&] { ThreadBlock::initialize(unaligned_storage + 1, 1024); },
                      "16-byte aligned", "unaligned thread block");
}

void test_elf_hashes_and_symbols() {
  ElfSpec spec;
  spec.soname = "libhash.so";
  spec.needed = {"libc.so", "libm.so"};
  spec.symbols = {
      sym_func("exported", kFn1),
      sym_undef("imported"),
      SymbolDef{"hidden_vis", kFn1, 8, 1, 2, 2, 1, 1},
      SymbolDef{"local_sym", kFn2, 8, 0, 2, 0, 1, 1},
      sym_func("other", kFn2),
  };
  ElfContainer c = make_elf_container(spec);
  GuestImage image = GuestImage::parse(c.storage->image, "fallback.so");
  expect(image.name() == "libhash.so", "SONAME wins over fallback");
  expect(image.needed().size() == 2 && image.needed()[0] == "libc.so" &&
             image.needed()[1] == "libm.so",
         "DT_NEEDED list");
  expect(image.symbols().size() == 6, "symbol count");
  const std::vector<size_t> exported = image.find_symbol_indices("exported");
  expect(exported.size() == 1 && image.symbols()[exported[0]].value == kFn1,
         "GNU hash finds exported symbol");
  expect(image.symbols()[exported[0]].bind == 1 && image.symbols()[exported[0]].type == 2,
         "symbol bind/type");
  expect(image.find_symbol_indices("other").size() == 1, "GNU hash finds second symbol");
  expect(image.find_symbol_indices("absent").empty(), "GNU hash misses absent symbol");
  expect(image.symbols()[exported[0]].visibility == 0, "symbol visibility parsed");
  expect(!image.symbolic(), "not symbolic");

  ElfSpec sysv;
  sysv.soname = "libsysv.so";
  sysv.use_gnu_hash = false;
  sysv.use_sysv_hash = true;
  sysv.symbols = {sym_func("alpha", kFn1), sym_undef("beta"), sym_func("gamma", kFn2)};
  ElfContainer sc = make_elf_container(sysv, false);
  GuestImage simage = GuestImage::parse(sc.storage->image, "unused.so");
  expect(simage.name() == "libsysv.so", "SysV image SONAME");
  expect(!simage.find_symbol_indices("gamma").empty(), "SysV hash finds defined symbol");
  expect(simage.find_symbol_indices("nope").empty(), "SysV hash misses absent symbol");
  expect(simage.find_symbol_indices("beta").size() == 1, "SysV hash finds any symbol");
  expect(simage.find_symbol_indices("gamma")[0] == simage.find_symbol_indices("gamma")[0],
         "stable symbol index");
  const GuestImage* image_ptr = &simage;
  expect(image_ptr->tables().sysv_nbucket == 4, "sysv nbucket");

  ElfSpec fallback = base_spec("");
  fallback.symbols = {sym_func("foo")};
  ElfContainer fc = make_elf_container(fallback);
  GuestImage fimage = GuestImage::parse(fc.storage->image, "libfallback.so");
  expect(fimage.name() == "libfallback.so", "fallback name when no SONAME");
  ElfContainer nc = make_elf_container(fallback);
  expect_loader_error([&] { (void)GuestImage::parse(nc.storage->image, ""); }, "no DT_SONAME",
                      "missing SONAME and fallback");
}

void test_elf_versioning_and_errors() {
  ElfSpec dep;
  dep.soname = "libdep.so";
  dep.symbols = {
      SymbolDef{"foo_v1", kFn1, 16, 1, 2, 0, 1, 2},
      SymbolDef{"foo_v2", kFn2, 16, 1, 2, 0, 1, 0x8003},
      SymbolDef{"plain", kFn1, 16, 1, 2, 0, 1, 1},
  };
  dep.version_defs = {{2, "VER_1"}, {3, "VER_2"}};
  ElfSpec app;
  app.soname = "libapp.so";
  app.needed = {"libdep.so"};
  app.symbols = {
      SymbolDef{"foo_v2", 0, 0, 1, 2, 0, 0, 2},
      SymbolDef{"foo_v1", 0, 0, 1, 2, 0, 0, 1},
  };
  app.version_needs = {{2, "VER_2", "libdep.so"}};
  app.rela = {reloc(kDataGuest, 1025, "foo_v2", 0),
              reloc(kDataGuest + 8, 1025, "foo_v1", 0)};
  ElfContainer dc = make_elf_container(dep);
  ElfContainer ac = make_elf_container(app);
  GuestImage dimage = GuestImage::parse(dc.storage->image, "");
  const std::vector<size_t> v1 = dimage.find_symbol_indices("foo_v1");
  const std::vector<size_t> v2 = dimage.find_symbol_indices("foo_v2");
  expect(v1.size() == 1 && v2.size() == 1, "versioned symbols found");
  expect(dimage.definition_version(v2[0]) == "VER_2", "hidden definition version");
  expect(dimage.symbols()[v2[0]].version_hidden, "hidden versym bit");
  expect(dimage.definition_version(v1[0]) == "VER_1", "default definition version");
  GuestImage aimage = GuestImage::parse(ac.storage->image, "");
  expect(aimage.requirement_version(1) == "VER_2", "DT_VERNEED requirement");
  expect(aimage.requirement_version(2).empty(), "unversioned requirement");

  LoadGroup group({input_for(ac, "libapp.so"), input_for(dc, "libdep.so")});
  expect(read_guest_literal(ac, kDataGuest) ==
             dc.storage->image.guest_base() + kFn2,
         "versioned import binds hidden VER_2 symbol");
  expect(read_guest_literal(ac, kDataGuest + 8) ==
             dc.storage->image.guest_base() + kFn1,
         "unversioned import binds default symbol");
  expect(group.lookup_symbol("foo_v2", "", "VER_2").found, "lookup by version");
  expect(!group.lookup_symbol("foo_v2", "", "").found, "hidden version skipped by default");
  expect(group.lookup_symbol("foo_v1", "", "").found, "default version lookup");
  expect(!group.lookup_symbol("foo_v1", "", "VER_2").found, "wrong version rejected");
  expect(group.lookup_symbol("plain", "", "").found, "unversioned symbol still found");
  expect(!group.lookup_symbol("plain", "", "VER_2").found,
         "unversioned definition rejected for a versioned request");

  // Unsupported / malformed ELF features.
  {
    ElfSpec bad = base_spec("libandroidrel.so");
    bad.extra_dynamic = {{0x6000000fLL, 0x5000}, {0x60000010LL, 8}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "Android REL packed relocations are not supported",
                        "DT_ANDROID_REL refused");
  }
  {
    ElfSpec bad = base_spec("libandroidrelr.so");
    bad.extra_dynamic = {{0x6fffe000LL, 0x5000}, {0x6fffe001LL, 8}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "Android RELR tags are not supported",
                        "DT_ANDROID_RELR refused");
  }
  {
    ElfSpec bad = base_spec("libaps2sizeless.so");
    bad.extra_dynamic = {{0x60000011LL, 0x5000}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "DT_ANDROID_RELA is set but DT_ANDROID_RELASZ is missing",
                        "DT_ANDROID_RELA without size refused");
  }
  {
    ElfSpec bad = base_spec("libtextrel.so");
    bad.extra_dynamic = {{22, 0}};
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); }, "text relocations",
                        "DT_TEXTREL refused");
  }
  {
    ElfSpec bad = base_spec("libflagrel.so");
    bad.extra_dynamic = {{30, 4}};
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); }, "text relocations",
                        "DF_TEXTREL refused");
  }
  {
    ElfSpec bad = base_spec("libnohash.so");
    bad.use_gnu_hash = false;
    bad.use_sysv_hash = false;
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); }, "DT_HASH",
                        "missing hash table");
  }
  {
    ElfContainer bc = make_elf_container(base_spec("libmismatch.so"));
    // Mutate PT_LOAD[1].p_flags in the guest ELF (container offset 0x4000 + 124).
    wr32(*bc.storage->bytes, 0x4000 + 64 + 56 + 4, 5);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "does not match its guest descriptor", "PT_LOAD mismatch");
  }
  {
    ElfSpec bad = base_spec("librx.so");
    bad.symbols = {sym_func("rx_fn")};
    bad.rela = {reloc(0x100, 1027, "", 0x10)};
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error(
        [&] {
          LoadOptions options;
          LoadGroup g({input_for(bc, "librx.so")}, options);
          (void)g;
        },
        "RX pages are never patched", "RELATIVE targeting RX refused");
  }
}

void test_non_default_visibility_and_protected_binding() {
  ElfSpec dep;
  dep.soname = "libdep.so";
  dep.symbols = {
      SymbolDef{"hidden_fn", kFn2, 16, 1, 2, 0, 1, 1},
      SymbolDef{"protected_fn", kFn1, 16, 1, 2, 0, 1, 1},
      SymbolDef{"default_fn", kFn2, 16, 1, 2, 0, 1, 1},
  };
  ElfSpec app;
  app.soname = "libapp.so";
  app.needed = {"libdep.so"};
  app.symbols = {
      SymbolDef{"hidden_fn", kFn1, 16, 1, 2, 2, 1, 1},
      SymbolDef{"protected_fn", kFn2, 16, 1, 2, 3, 1, 1},
      SymbolDef{"default_fn", kFn1, 16, 1, 2, 0, 1, 1},
  };
  app.rela = {
      reloc(kDataGuest, 1025, "hidden_fn", 0),
      reloc(kDataGuest + 8, 1025, "protected_fn", 0),
      reloc(kDataGuest + 16, 1025, "default_fn", 0),
  };
  ElfContainer dc = make_elf_container(dep);
  ElfContainer ac = make_elf_container(app);
  LoadOptions options;
  options.roots = {"libdep.so", "libapp.so"};
  LoadGroup group({input_for(dc, "libdep.so"), input_for(ac, "libapp.so")}, options);
  expect(read_guest_literal(ac, kDataGuest) == ac.storage->image.guest_base() + kFn1,
         "hidden definition binds locally inside its own object");
  expect(read_guest_literal(ac, kDataGuest + 8) == ac.storage->image.guest_base() + kFn2,
         "protected definition is not preempted by an earlier scope object");
  expect(read_guest_literal(ac, kDataGuest + 16) == dc.storage->image.guest_base() + kFn2,
         "default-visibility definition is still preempted by an earlier scope object");
}

void test_relocations_and_copy() {
  ElfSpec dep;
  dep.soname = "libdep.so";
  dep.symbols = {sym_func("dep_func", kFn1), sym_data("dep_data", kDataGuest + 0x100, 16),
                 sym_data("copy_src", kDataGuest + 0x200, 8)};
  dep.rw_writes.push_back({kDataGuest + 0x200, {'C', 'O', 'P', 'Y', 'D', 'A', 'T', 'A'}});

  ElfSpec app;
  app.soname = "libapp.so";
  app.needed = {"libdep.so"};
  app.symbols = {sym_undef("dep_func"), sym_undef("dep_data"), sym_undef("copy_src"),
                 sym_func("app_func", kFn2)};
  app.symbols[2].size = 8;
  app.rela = {
      reloc(kDataGuest + 0x00, 1027, "", 0x1234),
      reloc(kDataGuest + 0x08, 257, "app_func", -4),
      reloc(kDataGuest + 0x10, 1025, "dep_func", 0),
      reloc(kDataGuest + 0x18, 1026, "dep_data", 1),
      reloc(kDataGuest + 0x20, 1024, "copy_src", 0),
      reloc(kDataGuest + 0x28, 0, "", 0),
  };
  app.jmprel = {reloc(kDataGuest + 0x38, 1026, "dep_func", 2)};

  ElfContainer dc = make_elf_container(dep);
  ElfContainer ac = make_elf_container(app);
  const uint64_t app_base = ac.storage->image.guest_base();
  const uint64_t dep_base = dc.storage->image.guest_base();
  LoadGroup group({input_for(ac, "libapp.so"), input_for(dc, "libdep.so")});
  expect(read_guest_literal(ac, kDataGuest + 0x00) == app_base + 0x1234, "RELATIVE");
  expect(read_guest_literal(ac, kDataGuest + 0x08) == app_base + kFn2 - 4, "ABS64");
  expect(read_guest_literal(ac, kDataGuest + 0x10) == dep_base + kFn1, "GLOB_DAT");
  expect(read_guest_literal(ac, kDataGuest + 0x18) == dep_base + kDataGuest + 0x100 + 1,
         "JUMP_SLOT from DT_RELA");
  expect(read_guest_literal(ac, kDataGuest + 0x38) == dep_base + kFn1 + 2,
         "JUMP_SLOT from DT_JMPREL");
  expect(read_guest_string(ac, kDataGuest + 0x20, 8) == "COPYDATA", "COPY bytes");
  const RelocationStats& stats = group.relocation_stats();
  expect(stats.relative == 1, "relative stat");
  expect(stats.abs64 == 1, "abs64 stat");
  expect(stats.glob_dat == 1, "glob_dat stat");
  expect(stats.jump_slot == 2, "jump_slot stat");
  expect(stats.copy == 1, "copy stat");
  expect(stats.none == 1, "none stat");
  // Unknown relocation type report.
  ElfSpec bad;
  bad.soname = "libbadreloc.so";
  bad.symbols = {sym_func("f")};
  bad.rela = {reloc(kDataGuest, 9999, "f", 0)};
  ElfContainer bc = make_elf_container(bad);
  expect_loader_error(
      [&] {
        LoadGroup g({input_for(bc, "libbadreloc.so")});
        (void)g;
      },
      "unsupported relocation type 9999", "unknown relocation type");
}

void test_aps2_packed_relocations() {
  constexpr int64_t kRelative = 1027;
  constexpr int64_t kAbs64 = 257;
  constexpr int64_t kGlobDat = 1025;
  constexpr int64_t kSymF = int64_t(1) << 32;
  ElfSpec spec;
  spec.soname = "libaps2.so";
  spec.symbols = {sym_func("f", kFn1)};
  // Thirteen relocations in seven groups covering APS2 flag combinations,
  // including the common lld patterns 11 and 9:
  // group 1: grouped info/offset/addend; group 2: per-relocation addend
  // carried from group 1; group 3: no addend resets it to zero;
  // group 4: grouped offset/addend with per-relocation info;
  // group 5: negative offset delta; group 6: flags 11 (grouped info/offset,
  // per-relocation addend); group 7: flags 9 (grouped info, per-relocation
  // offset/addend).
  spec.aps2 = make_aps2({
      13, 0x5000,
      // group 1: 2 relocations, all fields grouped, addend 0x100.
      2, 15, 0x10, kRelative, 0x100,
      // group 2: per-relocation offset/info/addend delta; addend starts at 0x100.
      2, 8,
      0x20, kSymF | kAbs64, -0x40,
      0x08, kRelative, -0xC0,
      // group 3: no addend flag, addend resets to 0.
      2, 0,
      0x08, kSymF | kGlobDat,
      0x08, kRelative,
      // group 4: grouped offset delta 8, grouped addend +0x30, per-reloc info.
      2, 14, 0x08, 0x30,
      kRelative,
      kRelative,
      // group 5: negative offset delta back to 0x5060, no addend.
      1, 2, -8,
      kRelative,
      // group 6: flags 11, grouped info and offset delta, per-relocation addend.
      2, 11, 0x18, kRelative,
      0x10,
      0x20,
      // group 7: flags 9, grouped info, per-relocation offset and addend.
      2, 9, kRelative,
      0x08, -0x10,
      0x08, -0x20,
  });
  // Linkers may leave zero padding after the last relocation group.
  spec.aps2.push_back(0);
  spec.aps2.push_back(0);
  spec.aps2.push_back(0);

  ElfContainer container = make_elf_container(spec);
  const GuestImage parsed = GuestImage::parse(container.storage->image, "libaps2.so");
  expect(parsed.tables().android_rela_vaddr != 0, "APS2 table address parsed");
  expect(parsed.tables().android_rela_size == spec.aps2.size(), "APS2 table size parsed");
  LoadGroup group({input_for(container, "libaps2.so")});
  const uint64_t base = container.storage->image.guest_base();
  expect(read_guest_literal(container, 0x5010) == base + 0x100, "APS2 grouped relative 0");
  expect(read_guest_literal(container, 0x5020) == base + 0x100, "APS2 grouped relative 1");
  expect(read_guest_literal(container, 0x5040) == base + kFn1 + 0xC0,
         "APS2 per-reloc addend carried into ABS64");
  expect(read_guest_literal(container, 0x5048) == base, "APS2 per-reloc addend relative");
  expect(read_guest_literal(container, 0x5050) == base + kFn1,
         "APS2 GLOB_DAT after addend reset");
  expect(read_guest_literal(container, 0x5058) == base, "APS2 relative after addend reset");
  expect(read_guest_literal(container, 0x5068) == base + 0x30, "APS2 grouped addend");
  expect(read_guest_literal(container, 0x5060) == base, "APS2 negative offset delta overwrite");
  expect(read_guest_literal(container, 0x5078) == base + 0x10,
         "APS2 flags 11 grouped info/offset with per-reloc addend");
  expect(read_guest_literal(container, 0x5090) == base + 0x30,
         "APS2 flags 11 second addend delta");
  expect(read_guest_literal(container, 0x5098) == base + 0x20,
         "APS2 flags 9 grouped info with per-reloc offset/addend");
  expect(read_guest_literal(container, 0x50A0) == base, "APS2 flags 9 addend reset");
  const RelocationStats& stats = group.relocation_stats();
  expect(stats.aps2 == 13, "APS2 relocation stat");
  expect(stats.relative == 11, "APS2 relative stat");
  expect(stats.abs64 == 1, "APS2 abs64 stat");
  expect(stats.glob_dat == 1, "APS2 glob_dat stat");

  // Initial offset zero: the first relocation offset comes from the first delta.
  ElfSpec zero_offset;
  zero_offset.soname = "libaps2zero.so";
  zero_offset.symbols = {sym_func("f")};
  zero_offset.aps2 = make_aps2({1, 0, 1, 11, 0x5000, kRelative, 0x20});
  ElfContainer zero_container = make_elf_container(zero_offset);
  LoadGroup zero_group({input_for(zero_container, "libaps2zero.so")});
  expect(read_guest_literal(zero_container, 0x5000) ==
             zero_container.storage->image.guest_base() + 0x20,
         "APS2 initial offset zero");
  expect(zero_group.relocation_stats().aps2 == 1, "APS2 zero initial offset stat");

  // An APS2 table may validly contain zero relocations.
  ElfSpec empty;
  empty.soname = "libaps2empty.so";
  empty.symbols = {sym_func("f")};
  empty.aps2 = make_aps2({0, 0});
  ElfContainer empty_container = make_elf_container(empty);
  LoadGroup empty_group({input_for(empty_container, "libaps2empty.so")});
  expect(empty_group.relocation_stats().aps2 == 0, "empty APS2 stat");

  auto expect_bad = [](const std::vector<uint8_t>& table, const std::string& needle,
                       const std::string& label) {
    ElfSpec bad = base_spec("libbadaps2.so");
    bad.aps2 = table;
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error(
        [&] {
          LoadGroup g({input_for(bc, "libbadaps2.so")});
          (void)g;
        },
        needle, label);
  };
  expect_bad({'A', 'P', 'S', '1', 0}, "bad APS2 signature", "APS2 bad signature");
  expect_bad({'A', 'P', 'S', '2'}, "truncated SLEB128 value", "APS2 short table");
  expect_bad(make_aps2({3, 0x5000}), "truncated SLEB128 value", "APS2 truncated group");
  expect_bad(make_aps2({-1}), "negative relocation count", "APS2 negative count");
  expect_bad(make_aps2({16LL * 1024 * 1024 + 1}), "unreasonably large relocation count",
             "APS2 relocation count cap");
  expect_bad(make_aps2({1, 0x5000, 0, 0}), "invalid group size", "APS2 zero group size");
  expect_bad(make_aps2({1, 0x5000, 2, 0, 0, kRelative}), "group size exceeds relocation count",
             "APS2 oversized group");
  expect_bad(make_aps2({1, 0x5000, 1, 16}), "invalid group flags", "APS2 bad flags");
  expect_bad(make_aps2({1, 0x5000, 1, 4, 8}), "grouped addend without addend flag",
             "APS2 grouped addend without has-addend");
  expect_bad(make_aps2({1, 0, 1, 0, -1, kRelative}), "relocation offset overflows",
             "APS2 offset underflow");
  expect_bad(make_aps2({2, 0x5000, 1, 8, 0, kRelative, 9223372036854775807LL, 1, 8, 0,
                        kRelative, 1}),
             "relocation addend overflows", "APS2 addend overflow");
  expect_bad(make_aps2({1, 0x5000, 1, 0, 0, (99LL << 32) | kAbs64}),
             "outside the dynamic symbol table", "APS2 bad symbol index");
  expect_bad(make_aps2({1, 0x3000, 1, 2, 0, kRelative}), "RX pages are never patched",
             "APS2 RX target refused");
  {
    std::vector<uint8_t> too_long = {'A', 'P', 'S', '2'};
    for (int i = 0; i < 10; ++i) too_long.push_back(0x80);
    expect_bad(too_long, "SLEB128 value is too long", "APS2 SLEB128 too long");
  }
  {
    std::vector<uint8_t> overflow = {'A', 'P', 'S', '2'};
    for (int i = 0; i < 9; ++i) overflow.push_back(0x80);
    overflow.push_back(0x01);
    expect_bad(overflow, "SLEB128 value overflows 64 bits", "APS2 SLEB128 overflow");
  }
  {
    ElfSpec bad = base_spec("libaps2nosize.so");
    bad.extra_dynamic = {{0x60000012LL, 8}};
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "DT_ANDROID_RELASZ is set but DT_ANDROID_RELA is missing",
                        "APS2 size without table refused");
  }
  {
    ElfSpec bad = base_spec("libaps2short.so");
    bad.extra_dynamic = {{0x60000011LL, 0x5000}, {0x60000012LL, 3}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "too small for APS2", "APS2 size below header refused");
  }
  {
    ElfSpec bad = base_spec("libaps2zerosize.so");
    bad.extra_dynamic = {{0x60000011LL, 0x5000}, {0x60000012LL, 0}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error([&] { (void)GuestImage::parse(bc.storage->image, ""); },
                        "DT_ANDROID_RELA is set but DT_ANDROID_RELASZ is missing",
                        "APS2 zero size refused");
  }
  {
    ElfSpec bad = base_spec("libaps2outside.so");
    bad.extra_dynamic = {{0x60000011LL, 0x9000}, {0x60000012LL, 8}};
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error(
        [&] {
          LoadGroup g({input_for(bc, "libaps2outside.so")});
          (void)g;
        },
        "DT_ANDROID_RELA", "APS2 table outside guest segments");
  }
  {
    // A malformed later group is rejected by the validation pass before the
    // first relocation writes anything.
    ElfSpec bad = base_spec("libaps2late.so");
    bad.aps2 = make_aps2({2, 0x5000, 1, 8, 0, kRelative, 0x10, 1, 16});
    bad.rela.clear();
    ElfContainer bc = make_elf_container(bad);
    expect_loader_error(
        [&] {
          LoadGroup g({input_for(bc, "libaps2late.so")});
          (void)g;
        },
        "invalid group flags", "APS2 late malformed group refused");
    expect(read_guest_literal(bc, 0x5000) == 0,
           "APS2 malformed table writes nothing during validation");
  }
}

void test_relr_tls_and_ifunc() {
  ElfSpec relr;
  relr.soname = "librelr.so";
  relr.symbols = {sym_func("f")};
  relr.relr = {{kDataGuest, 0x10},
               {kDataGuest + 8, 0x20},
               {kDataGuest + 16, 0x30},
               {kDataGuest + 0x28, 0x40}};
  ElfContainer rc = make_elf_container(relr);
  LoadGroup rgroup({input_for(rc, "librelr.so")});
  const uint64_t rbase = rc.storage->image.guest_base();
  expect(read_guest_literal(rc, kDataGuest) == rbase + 0x10, "RELR standalone");
  expect(read_guest_literal(rc, kDataGuest + 8) == rbase + 0x20, "RELR bitmap 0");
  expect(read_guest_literal(rc, kDataGuest + 16) == rbase + 0x30, "RELR bitmap 1");
  expect(read_guest_literal(rc, kDataGuest + 0x28) == rbase + 0x40, "RELR second standalone");
  expect(rgroup.relocation_stats().relr == 4, "RELR stat");

  ElfSpec dep;
  dep.soname = "libdep.so";
  dep.has_tls = true;
  dep.tls_memsz = 24;
  dep.tls_align = 8;
  dep.symbols = {sym_tls("dep_tls", 8), sym_func("dep_fn")};
  ElfSpec app;
  app.soname = "libapp.so";
  app.needed = {"libdep.so"};
  app.has_tls = true;
  app.tls_memsz = 16;
  app.tls_align = 16;
  app.symbols = {sym_undef_tls("dep_tls"), sym_tls("app_tls", 4), sym_func("app_fn")};
  app.rela = {reloc(kDataGuest, 1030, "dep_tls", 0),
              reloc(kDataGuest + 8, 1031, "dep_tls", 0),
              reloc(kDataGuest + 16, 1031, "app_tls", 0)};
  ElfContainer dc = make_elf_container(dep);
  ElfContainer ac = make_elf_container(app);
  LoadGroup tgroup({input_for(ac, "libapp.so"), input_for(dc, "libdep.so")});
  expect(tgroup.tls_static_offset("libdep.so") == 0, "dep TLS offset");
  expect(tgroup.tls_static_offset("libapp.so") == 32, "app TLS offset aligned");
  expect(read_guest_literal(ac, kDataGuest) == 8, "TLS DTPREL64");
  expect(read_guest_literal(ac, kDataGuest + 8) == 8, "TLS TPREL64 dependency");
  expect(read_guest_literal(ac, kDataGuest + 16) == 4 + 32, "TLS TPREL64 self");
  expect(tgroup.relocation_stats().tls_dtprel == 1, "tls dtprel stat");
  expect(tgroup.relocation_stats().tls_tprel == 2, "tls tprel stat");

  ElfSpec ifunc;
  ifunc.soname = "libifunc.so";
  ifunc.symbols = {sym_func("f")};
  ifunc.rela = {reloc(kDataGuest, 1032, "", static_cast<int64_t>(kResolver))};
  ElfContainer ic = make_elf_container(ifunc);
  LoadGroup igroup({input_for(ic, "libifunc.so")});
  expect(igroup.pending_ifuncs().size() == 1, "one pending IFUNC");
  const PendingIfunc& pending = igroup.pending_ifuncs()[0];
  expect(pending.object == "libifunc.so", "IFUNC object");
  expect(pending.target_guest_vaddr == kDataGuest, "IFUNC target");
  expect(pending.target_runtime == ic.storage->image.guest_base() + kDataGuest,
         "IFUNC target runtime");
  expect(pending.resolver_runtime == ic.storage->image.guest_base() + kResolver,
         "IFUNC resolver runtime");
  expect(!pending.completed, "IFUNC pending before completion");
  expect(read_guest_literal(ic, kDataGuest) == 0, "IFUNC target untouched before completion");
  const uint64_t resolved = ic.storage->image.guest_base() + kFn2;
  igroup.complete_ifunc(0, resolved);
  expect(igroup.pending_ifuncs()[0].completed, "IFUNC completed flag");
  expect(read_guest_literal(ic, kDataGuest) == resolved, "IFUNC result written");
  expect_loader_error([&] { igroup.complete_ifunc(0, resolved); }, "already completed",
                      "double IFUNC completion refused");
  expect_loader_error([&] { igroup.complete_ifunc(5, resolved); }, "out of range",
                      "bad IFUNC index");
  expect(igroup.relocation_stats().ifunc == 1, "ifunc stat");
}

void test_errors_and_weak_symbols() {
  ElfSpec missing;
  missing.soname = "libmissinguser.so";
  missing.symbols = {sym_undef("missing_sym"), sym_func("f")};
  missing.rela = {reloc(kDataGuest, 1025, "missing_sym", 0)};
  ElfContainer mc = make_elf_container(missing);
  expect_loader_error(
      [&] {
        LoadGroup g({input_for(mc, "libmissinguser.so")});
        (void)g;
      },
      "unresolved symbol 'missing_sym'", "unresolved strong symbol");
  {
    ElfSpec weak;
    weak.soname = "libweak.so";
    weak.symbols = {sym_undef("weak_sym", 2), sym_func("f")};
    weak.rela = {reloc(kDataGuest, 1025, "weak_sym", 0)};
    ElfContainer wc = make_elf_container(weak);
    LoadGroup g({input_for(wc, "libweak.so")});
    expect(read_guest_literal(wc, kDataGuest) == 0, "weak undefined symbol resolves to zero");
  }
  {
    ElfSpec bad = base_spec("libcopyhost.so");
    bad.symbols = {sym_undef("host_copy"), sym_func("f")};
    bad.symbols[0].size = 8;
    bad.rela = {reloc(kDataGuest, 1024, "host_copy", 0)};
    ElfContainer bc = make_elf_container(bad);
    LoadOptions options;
    options.host_resolver = [](const std::string& name, const std::string&,
                               const std::string&) -> std::optional<uint64_t> {
      if (name == "host_copy") return 0x1000;
      return std::nullopt;
    };
    expect_loader_error(
        [&] {
          LoadGroup g({input_for(bc, "libcopyhost.so")}, options);
          (void)g;
        },
        "COPY from a host-provided symbol", "host COPY refused");
  }
}

void test_dependencies_init_and_scope() {
  ElfSpec base;
  base.soname = "libbase.so";
  base.symbols = {sym_func("base_fn", kFn1)};
  base.init_vaddr = kFn1;
  base.init_array = {kFn2};

  ElfSpec mid;
  mid.soname = "libmid.so";
  mid.needed = {"libbase.so"};
  mid.symbols = {sym_func("mid_fn", kFn2)};
  mid.init_array = {kFn1};

  ElfSpec app;
  app.soname = "libapp.so";
  app.needed = {"libmid.so"};
  app.symbols = {sym_func("app_fn", kFn1)};
  app.init_vaddr = kFn2;
  app.init_array = {kFn1, kFn2};

  ElfContainer bc = make_elf_container(base);
  ElfContainer mc = make_elf_container(mid);
  ElfContainer ac = make_elf_container(app);
  LoadOptions options;
  options.roots = {"libapp.so"};
  LoadGroup group({input_for(ac, "libapp.so"), input_for(mc, "libmid.so"),
                   input_for(bc, "libbase.so")},
                  options);
  const std::vector<std::string> expected_scope = {"libapp.so", "libmid.so", "libbase.so"};
  expect(group.symbol_scope() == expected_scope, "symbol scope BFS order");
  const std::vector<std::string> expected_init = {"libbase.so", "libmid.so", "libapp.so"};
  expect(group.init_order() == expected_init, "init order dependencies first");
  const uint64_t base_base = bc.storage->image.guest_base();
  const uint64_t mid_base = mc.storage->image.guest_base();
  const uint64_t app_base = ac.storage->image.guest_base();
  expect(group.init_functions().size() == 6, "init function count");
  expect(group.init_functions()[0].object == "libbase.so" &&
             group.init_functions()[0].runtime_address == base_base + kFn1 &&
             !group.init_functions()[0].from_init_array,
         "base DT_INIT first");
  expect(group.init_functions()[1].object == "libbase.so" &&
             group.init_functions()[1].runtime_address == base_base + kFn2 &&
             group.init_functions()[1].from_init_array,
         "base init_array second");
  expect(group.init_functions()[2].object == "libmid.so" &&
             group.init_functions()[2].runtime_address == mid_base + kFn1,
         "mid init_array");
  expect(group.init_functions()[3].object == "libapp.so" &&
             group.init_functions()[3].runtime_address == app_base + kFn2 &&
             !group.init_functions()[3].from_init_array,
         "app DT_INIT");
  expect(group.init_functions()[4].object == "libapp.so" &&
             group.init_functions()[4].runtime_address == app_base + kFn1 &&
             group.init_functions()[4].from_init_array,
         "app init_array first entry");
  expect(group.init_functions()[5].object == "libapp.so" &&
             group.init_functions()[5].runtime_address == app_base + kFn2,
         "app init_array second entry");

  expect(group.dlsym("libapp.so", "base_fn") == base_base + kFn1, "dlsym through dependencies");
  expect(group.dlsym("libmid.so", "base_fn") == base_base + kFn1, "dlsym direct dependency");
  expect(group.resolve_symbol("mid_fn") == mid_base + kFn2, "resolve_symbol global scope");
  expect(group.runtime_for_guest("libapp.so", kFn1) == app_base + kFn1, "runtime_for_guest");
  expect_loader_error([&] { (void)group.dlsym("libapp.so", "missing_fn"); }, "not found",
                      "dlsym missing symbol");
  expect_loader_error([&] { (void)group.dlsym("libnope.so", "base_fn"); }, "unknown library",
                      "dlsym unknown library");
  expect_loader_error([&] { (void)group.resolve_symbol("nope"); }, "unresolved symbol",
                      "resolve missing symbol");

  std::vector<std::string> visited;
  group.iterate_images([&](const ImageInfo& info) {
    visited.push_back(info.name);
    if (info.name == "libapp.so") {
      expect(info.image_base == reinterpret_cast<uint64_t>(ac.storage->bytes->data()),
             "iterate image base");
      expect(info.guest_base == app_base, "iterate guest base");
      expect(info.guest_segment_count == 2, "iterate guest segment count");
    }
  });
  expect(visited == expected_scope, "iterate_images order");

  // Interposition: global scope order picks root definition; dlsym handle picks local.
  ElfSpec root_spec;
  root_spec.soname = "libroot.so";
  root_spec.needed = {"libprovider.so"};
  root_spec.symbols = {sym_func("shared_fn", kFn2)};
  ElfSpec provider_spec;
  provider_spec.soname = "libprovider.so";
  provider_spec.symbols = {sym_func("shared_fn", kFn1)};
  ElfContainer rc = make_elf_container(root_spec);
  ElfContainer pc = make_elf_container(provider_spec);
  LoadGroup sgroup({input_for(rc, "libroot.so"), input_for(pc, "libprovider.so")});
  expect(sgroup.resolve_symbol("shared_fn", "libprovider.so") ==
             rc.storage->image.guest_base() + kFn2,
         "global interposition picks root definition");
  expect(sgroup.dlsym("libprovider.so", "shared_fn") ==
             pc.storage->image.guest_base() + kFn1,
         "dlsym on handle picks local definition");

  // Symbolic lookup starts with the requester.
  ElfSpec symbolic;
  symbolic.soname = "libself.so";
  symbolic.symbolic = true;
  symbolic.symbols = {sym_func("self_fn", kFn1)};
  ElfContainer selfc = make_elf_container(symbolic);
  LoadGroup selfgroup({input_for(selfc, "libself.so")});
  expect(selfgroup.lookup_symbol("self_fn", "libself.so").address ==
             selfc.storage->image.guest_base() + kFn1,
         "symbolic object lookup");

  // Dependency failures and host libraries.
  ElfSpec missing_dep;
  missing_dep.soname = "libneed.so";
  missing_dep.needed = {"libmissing.so"};
  missing_dep.symbols = {sym_func("f")};
  ElfContainer ndc = make_elf_container(missing_dep);
  expect_loader_error(
      [&] {
        LoadGroup g({input_for(ndc, "libneed.so")});
        (void)g;
      },
      "missing dependency 'libmissing.so' needed by 'libneed.so'", "missing dependency");

  LoadOptions host_options;
  host_options.host_libraries = {"libmissing.so"};
  host_options.host_resolver = [](const std::string& name, const std::string& version,
                                  const std::string& requester) -> std::optional<uint64_t> {
    if (name == "host_fn" && version == "V1" && requester == "libhostv.so") return 0xabc;
    return std::nullopt;
  };
  ElfSpec versioned_host;
  versioned_host.soname = "libhostv.so";
  versioned_host.symbols = {sym_undef("host_fn"), sym_func("f")};
  versioned_host.symbols[0].version_index = 2;
  versioned_host.version_needs = {{2, "V1", "libmissing.so"}};
  versioned_host.needed = {"libmissing.so"};
  versioned_host.rela = {reloc(kDataGuest, 1025, "host_fn", 0)};
  ElfContainer vhc = make_elf_container(versioned_host);
  LoadOptions hostv_options = host_options;
  LoadGroup hostgroup({input_for(vhc, "libhostv.so")}, hostv_options);
  expect(read_guest_literal(vhc, kDataGuest) == 0xabc, "host resolver receives version");
  expect(hostgroup.resolve_symbol("host_fn", "libhostv.so", "V1") == 0xabc,
         "host symbol lookup");

  // Dependency cycle.
  ElfSpec a;
  a.soname = "liba.so";
  a.needed = {"libb.so"};
  a.symbols = {sym_func("a_fn")};
  ElfSpec b;
  b.soname = "libb.so";
  b.needed = {"liba.so"};
  b.symbols = {sym_func("b_fn")};
  ElfContainer ac2 = make_elf_container(a);
  ElfContainer bc2 = make_elf_container(b);
  expect_loader_error(
      [&] {
        LoadGroup g({input_for(ac2, "liba.so"), input_for(bc2, "libb.so")});
        (void)g;
      },
      "dependency cycle", "dependency cycle");

  // Unreachable input with explicit roots.
  ElfSpec extra;
  extra.soname = "libextra.so";
  extra.symbols = {sym_func("extra_fn")};
  ElfContainer ec = make_elf_container(extra);
  LoadOptions root_options;
  root_options.roots = {"liblone.so"};
  ElfSpec lone;
  lone.soname = "liblone.so";
  lone.symbols = {sym_func("lone_fn")};
  ElfContainer lc = make_elf_container(lone);
  expect_loader_error(
      [&] {
        LoadGroup g({input_for(lc, "liblone.so"), input_for(ec, "libextra.so")}, root_options);
        (void)g;
      },
      "not reachable", "unreachable input with roots");
}

}  // namespace

int main() {
  test_container_parse_and_validation();
  test_container_rejections();
  test_syscall_slot_and_thread_block();
  test_elf_hashes_and_symbols();
  test_elf_versioning_and_errors();
  test_non_default_visibility_and_protected_binding();
  test_relocations_and_copy();
  test_aps2_packed_relocations();
  test_relr_tls_and_ifunc();
  test_errors_and_weak_symbols();
  test_dependencies_init_and_scope();
  std::cout << (g_failures == 0 ? "PASS" : "FAIL") << ": " << (g_checks - g_failures) << "/"
            << g_checks << " checks passed\n";
  return g_failures == 0 ? 0 : 1;
}
