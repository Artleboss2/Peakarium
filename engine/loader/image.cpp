// SPDX-License-Identifier: GPL-2.0-or-later
#include "loader.hpp"

#include <bit>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace peakarium::loader {
namespace {

static_assert(std::endian::native == std::endian::little,
              "Peakarium loader expects a little-endian host");

constexpr uint16_t kEtDyn = 3;
constexpr uint16_t kEmAarch64 = 183;
constexpr uint32_t kPtLoad = 1;
constexpr uint32_t kPtDynamic = 2;
constexpr uint32_t kPtTls = 7;
constexpr uint64_t kShnUndef = 0;
constexpr uint64_t kMaxSymbols = 1'000'000;
constexpr uint32_t kMaxBloomWords = 1024;

struct Elf64Ehdr {
  uint8_t e_ident[16];
  uint16_t e_type;
  uint16_t e_machine;
  uint32_t e_version;
  uint64_t e_entry;
  uint64_t e_phoff;
  uint64_t e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize;
  uint16_t e_phentsize;
  uint16_t e_phnum;
  uint16_t e_shentsize;
  uint16_t e_shnum;
  uint16_t e_shstrndx;
};
struct Elf64Phdr {
  uint32_t p_type;
  uint32_t p_flags;
  uint64_t p_offset;
  uint64_t p_vaddr;
  uint64_t p_paddr;
  uint64_t p_filesz;
  uint64_t p_memsz;
  uint64_t p_align;
};
struct Elf64Dyn {
  int64_t d_tag;
  uint64_t d_val;
};
struct Elf64Sym {
  uint32_t st_name;
  uint8_t st_info;
  uint8_t st_other;
  uint16_t st_shndx;
  uint64_t st_value;
  uint64_t st_size;
};
struct Elf64Verdef {
  uint16_t vd_version;
  uint16_t vd_flags;
  uint16_t vd_ndx;
  uint16_t vd_cnt;
  uint32_t vd_hash;
  uint32_t vd_aux;
  uint32_t vd_next;
};
struct Elf64Verdaux {
  uint32_t vna_hash;
  uint16_t vna_flags;
  uint16_t vna_other;
  uint32_t vna_name;
  uint32_t vna_next;
};
struct Elf64Verneed {
  uint16_t vn_version;
  uint16_t vn_cnt;
  uint32_t vn_file;
  uint32_t vn_aux;
  uint32_t vn_next;
};
struct Elf64Vernaux {
  uint32_t vna_hash;
  uint16_t vna_flags;
  uint16_t vna_other;
  uint32_t vna_name;
  uint32_t vna_next;
};

static_assert(sizeof(Elf64Ehdr) == 64);
static_assert(sizeof(Elf64Phdr) == 56);
static_assert(sizeof(Elf64Dyn) == 16);
static_assert(sizeof(Elf64Sym) == 24);
static_assert(sizeof(Elf64Verdef) == 20);
static_assert(sizeof(Elf64Verdaux) == 16);
static_assert(sizeof(Elf64Verneed) == 16);
static_assert(sizeof(Elf64Vernaux) == 16);

constexpr int64_t kDtNull = 0;
constexpr int64_t kDtNeeded = 1;
constexpr int64_t kDtPltrelsz = 2;
constexpr int64_t kDtHash = 4;
constexpr int64_t kDtStrtab = 5;
constexpr int64_t kDtSymtab = 6;
constexpr int64_t kDtRela = 7;
constexpr int64_t kDtRelasz = 8;
constexpr int64_t kDtRelaent = 9;
constexpr int64_t kDtStrsz = 10;
constexpr int64_t kDtSyment = 11;
constexpr int64_t kDtInit = 12;
constexpr int64_t kDtSoname = 14;
constexpr int64_t kDtRel = 17;
constexpr int64_t kDtRelsz = 18;
constexpr int64_t kDtRelent = 19;
constexpr int64_t kDtPltrel = 20;
constexpr int64_t kDtTextrel = 22;
constexpr int64_t kDtJmprel = 23;
constexpr int64_t kDtInitArray = 25;
constexpr int64_t kDtInitArraysz = 27;
constexpr int64_t kDtFlags = 30;
constexpr int64_t kDtRelrsz = 35;
constexpr int64_t kDtRelr = 36;
constexpr int64_t kDtRelrent = 37;
constexpr int64_t kDtFlags1 = 0x6ffffffb;
constexpr int64_t kDtGnuHash = 0x6ffffef5;
constexpr int64_t kDtVersym = 0x6ffffff0;
constexpr int64_t kDtVerdef = 0x6ffffffc;
constexpr int64_t kDtVerdefnum = 0x6ffffffd;
constexpr int64_t kDtVerneed = 0x6ffffffe;
constexpr int64_t kDtVerneednum = 0x6fffffff;
constexpr int64_t kDtAndroidRel = 0x6000000f;
constexpr int64_t kDtAndroidRelsz = 0x60000010;
constexpr int64_t kDtAndroidRela = 0x60000011;
constexpr int64_t kDtAndroidRelasz = 0x60000012;
constexpr int64_t kDtAndroidRelr = 0x6fffe000;
constexpr int64_t kDtAndroidRelrsz = 0x6fffe001;
constexpr int64_t kDtAndroidRelrent = 0x6fffe003;

constexpr uint64_t kDfSymbolic = 0x2;
constexpr uint64_t kDfTextrel = 0x4;
constexpr uint64_t kDtRelaPltrel = 7;

template <typename T>
T read_guest(const ContainerImage& container, uint64_t vaddr) {
  const uint8_t* pointer = container.guest_pointer(vaddr, sizeof(T));
  T value{};
  std::memcpy(&value, pointer, sizeof(T));
  return value;
}

uint32_t read_guest_u32(const ContainerImage& container, uint64_t vaddr) {
  return read_guest<uint32_t>(container, vaddr);
}

std::string read_guest_u64_hex(uint64_t value) {
  char buffer[32];
  std::snprintf(buffer, sizeof buffer, "0x%llx", static_cast<unsigned long long>(value));
  return buffer;
}

uint32_t gnu_hash(const std::string& name) {
  uint32_t hash = 5381;
  for (unsigned char c : name) hash = hash * 33 + c;
  return hash;
}

uint32_t sysv_hash(const std::string& name) {
  uint32_t hash = 0;
  for (unsigned char c : name) {
    hash = (hash << 4) + c;
    const uint32_t high = hash & 0xf0000000U;
    if (high != 0) hash ^= high >> 24;
    hash &= ~high;
  }
  return hash;
}

bool is_power_of_two(uint64_t value) { return value != 0 && (value & (value - 1)) == 0; }

}  // namespace

GuestImage GuestImage::parse(const ContainerImage& container, const std::string& fallback_name) {
  auto fail = [](const std::string& message) -> void {
    throw LoaderError("guest ELF: " + message);
  };

  const Elf64Ehdr ehdr = read_guest<Elf64Ehdr>(container, 0);
  if (std::memcmp(ehdr.e_ident, "\x7f" "ELF", 4) != 0) fail("missing ELF magic");
  if (ehdr.e_ident[4] != 2) fail("not a 64-bit ELF file");
  if (ehdr.e_ident[5] != 1) fail("not a little-endian ELF file");
  if (ehdr.e_ident[6] != 1) fail("unsupported ELF identification version");
  if (ehdr.e_type != kEtDyn) fail("not an ET_DYN shared object");
  if (ehdr.e_machine != kEmAarch64) fail("not an AArch64 ELF file");
  if (ehdr.e_phentsize != sizeof(Elf64Phdr) || ehdr.e_phnum == 0) {
    fail("invalid program header table");
  }

  std::vector<Elf64Phdr> phdrs;
  phdrs.reserve(ehdr.e_phnum);
  bool has_dynamic = false;
  uint64_t dynamic_vaddr = 0;
  uint64_t dynamic_memsz = 0;
  uint64_t tls_vaddr = 0;
  uint64_t tls_filesz = 0;
  uint64_t tls_memsz = 0;
  uint64_t tls_align = 1;
  bool has_tls = false;
  for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
    const uint64_t phdr_vaddr = ehdr.e_phoff + static_cast<uint64_t>(i) * sizeof(Elf64Phdr);
    const Elf64Phdr phdr = read_guest<Elf64Phdr>(container, phdr_vaddr);
    phdrs.push_back(phdr);
    if (phdr.p_type == kPtDynamic) {
      if (has_dynamic) fail("multiple PT_DYNAMIC segments");
      has_dynamic = true;
      dynamic_vaddr = phdr.p_vaddr;
      dynamic_memsz = phdr.p_memsz;
    } else if (phdr.p_type == kPtTls) {
      if (has_tls) fail("multiple PT_TLS segments");
      has_tls = true;
      tls_vaddr = phdr.p_vaddr;
      tls_filesz = phdr.p_filesz;
      tls_memsz = phdr.p_memsz;
      tls_align = phdr.p_align == 0 ? 1 : phdr.p_align;
      if (tls_filesz > tls_memsz) fail("PT_TLS filesz exceeds memsz");
      if (!is_power_of_two(tls_align)) fail("PT_TLS alignment is not a power of two");
    }
  }
  if (!has_dynamic) fail("missing PT_DYNAMIC segment");
  if (dynamic_memsz < sizeof(Elf64Dyn)) fail("PT_DYNAMIC is empty");

  // Guest PT_LOAD segments must match the container descriptors one-to-one.
  std::vector<Elf64Phdr> loads;
  for (const Elf64Phdr& phdr : phdrs) {
    if (phdr.p_type == kPtLoad) loads.push_back(phdr);
  }
  const std::vector<GuestSegmentInfo>& descriptors = container.guest_segments();
  if (loads.size() != descriptors.size()) {
    fail("PT_LOAD count does not match the container guest descriptors");
  }
  for (size_t i = 0; i < loads.size(); ++i) {
    const Elf64Phdr& load = loads[i];
    const GuestSegmentInfo& descriptor = descriptors[i];
    if (load.p_vaddr != descriptor.guest_vaddr || load.p_memsz != descriptor.guest_memsz ||
        load.p_flags != descriptor.elf_flags) {
      fail("PT_LOAD " + std::to_string(i) + " does not match its guest descriptor");
    }
    if (load.p_filesz > load.p_memsz) fail("PT_LOAD " + std::to_string(i) + " has filesz > memsz");
  }

  // Read the dynamic array up to DT_NULL.
  const uint64_t max_dynamic = dynamic_memsz / sizeof(Elf64Dyn);
  std::vector<Elf64Dyn> dynamic;
  bool terminated = false;
  for (uint64_t i = 0; i < max_dynamic && i < 4096; ++i) {
    const Elf64Dyn entry = read_guest<Elf64Dyn>(container, dynamic_vaddr + i * sizeof(Elf64Dyn));
    dynamic.push_back(entry);
    if (entry.d_tag == kDtNull) {
      terminated = true;
      break;
    }
  }
  if (!terminated) fail("PT_DYNAMIC is not terminated by DT_NULL");

  struct TagValues {
    bool has_hash = false;
    uint64_t hash = 0;
    bool has_gnu_hash = false;
    uint64_t gnu_hash = 0;
    bool has_strtab = false;
    uint64_t strtab = 0;
    bool has_strsz = false;
    uint64_t strsz = 0;
    bool has_symtab = false;
    uint64_t symtab = 0;
    bool has_syment = false;
    uint64_t syment = 24;
    bool has_rela = false;
    uint64_t rela = 0;
    bool has_relasz = false;
    uint64_t relasz = 0;
    uint64_t relaent = 24;
    bool has_jmprel = false;
    uint64_t jmprel = 0;
    bool has_jmprelsz = false;
    uint64_t jmprelsz = 0;
    bool has_pltrel = false;
    uint64_t pltrel = 0;
    bool has_relr = false;
    uint64_t relr = 0;
    bool has_relrsz = false;
    uint64_t relrsz = 0;
    bool has_relrent = false;
    uint64_t relrent = 8;
    bool has_android_rela = false;
    uint64_t android_rela = 0;
    bool has_android_relasz = false;
    uint64_t android_relasz = 0;
    uint64_t init = 0;
    bool has_init_array = false;
    uint64_t init_array = 0;
    uint64_t init_array_sz = 0;
    bool has_versym = false;
    uint64_t versym = 0;
    bool has_verdef = false;
    uint64_t verdef = 0;
    uint64_t verdefnum = 0;
    bool has_verneed = false;
    uint64_t verneed = 0;
    uint64_t verneednum = 0;
    bool symbolic = false;
    uint64_t flags = 0;
    uint64_t flags1 = 0;
    std::vector<uint64_t> needed_offsets;
    std::vector<uint64_t> soname_offsets;
  } tags;

  for (const Elf64Dyn& entry : dynamic) {
    const int64_t tag = entry.d_tag;
    const uint64_t value = entry.d_val;
    switch (tag) {
      case kDtNull:
        break;
      case kDtNeeded:
        tags.needed_offsets.push_back(value);
        break;
      case kDtSoname:
        tags.soname_offsets.push_back(value);
        break;
      case kDtHash:
        tags.has_hash = true;
        tags.hash = value;
        break;
      case kDtGnuHash:
        tags.has_gnu_hash = true;
        tags.gnu_hash = value;
        break;
      case kDtStrtab:
        tags.has_strtab = true;
        tags.strtab = value;
        break;
      case kDtStrsz:
        tags.has_strsz = true;
        tags.strsz = value;
        break;
      case kDtSymtab:
        tags.has_symtab = true;
        tags.symtab = value;
        break;
      case kDtSyment:
        tags.has_syment = true;
        tags.syment = value;
        break;
      case kDtRela:
        tags.has_rela = true;
        tags.rela = value;
        break;
      case kDtRelasz:
        tags.has_relasz = true;
        tags.relasz = value;
        break;
      case kDtRelaent:
        tags.relaent = value;
        break;
      case kDtJmprel:
        tags.has_jmprel = true;
        tags.jmprel = value;
        break;
      case kDtPltrelsz:
        tags.has_jmprelsz = true;
        tags.jmprelsz = value;
        break;
      case kDtPltrel:
        tags.has_pltrel = true;
        tags.pltrel = value;
        break;
      case kDtRelr:
        tags.has_relr = true;
        tags.relr = value;
        break;
      case kDtRelrsz:
        tags.has_relrsz = true;
        tags.relrsz = value;
        break;
      case kDtRelrent:
        tags.has_relrent = true;
        tags.relrent = value;
        break;
      case kDtInit:
        tags.init = value;
        break;
      case kDtInitArray:
        tags.has_init_array = true;
        tags.init_array = value;
        break;
      case kDtInitArraysz:
        tags.init_array_sz = value;
        break;
      case kDtVersym:
        tags.has_versym = true;
        tags.versym = value;
        break;
      case kDtVerdef:
        tags.has_verdef = true;
        tags.verdef = value;
        break;
      case kDtVerdefnum:
        tags.verdefnum = value;
        break;
      case kDtVerneed:
        tags.has_verneed = true;
        tags.verneed = value;
        break;
      case kDtVerneednum:
        tags.verneednum = value;
        break;
      case kDtFlags:
        tags.flags = value;
        break;
      case kDtFlags1:
        tags.flags1 = value;
        break;
      case 16:  // DT_SYMBOLIC
        tags.symbolic = true;
        break;
      case kDtTextrel:
        fail("text relocations (DT_TEXTREL) are refused");
        break;
      case kDtRel:
      case kDtRelsz:
      case kDtRelent:
        if (value != 0) fail("DT_REL relocations are not supported (arm64 uses RELA)");
        break;
      case kDtAndroidRela:
        tags.has_android_rela = true;
        tags.android_rela = value;
        break;
      case kDtAndroidRelasz:
        tags.has_android_relasz = true;
        tags.android_relasz = value;
        break;
      case kDtAndroidRel:
      case kDtAndroidRelsz:
        if (value != 0) {
          fail("Android REL packed relocations are not supported (arm64 uses RELA)");
        }
        break;
      case kDtAndroidRelr:
      case kDtAndroidRelrsz:
      case kDtAndroidRelrent:
        if (value != 0) {
          fail("Android RELR tags are not supported (DT_ANDROID tag " +
               read_guest_u64_hex(static_cast<uint64_t>(tag)) + "); use standard DT_RELR");
        }
        break;
      default:
        break;
    }
  }
  if ((tags.flags & kDfTextrel) != 0) fail("text relocations (DF_TEXTREL) are refused");
  if ((tags.flags & kDfSymbolic) != 0) tags.symbolic = true;
  (void)tags.flags1;
  if (!tags.has_strtab || !tags.has_strsz || tags.strsz == 0) {
    fail("missing DT_STRTAB or DT_STRSZ");
  }
  if (!tags.has_symtab) fail("missing DT_SYMTAB");
  if (tags.has_syment && tags.syment != sizeof(Elf64Sym)) {
    fail("unexpected DT_SYMENT (expected 24)");
  }
  if (tags.has_relasz && tags.relasz != 0 && (!tags.has_rela || tags.rela == 0)) {
    fail("DT_RELASZ is set but DT_RELA is missing");
  }
  if (tags.has_relasz && tags.relaent != sizeof(uint64_t) * 3) {
    fail("unexpected DT_RELAENT (expected 24)");
  }
  if (tags.has_relasz && (tags.relasz % 24) != 0) {
    fail("DT_RELASZ is not a multiple of 24");
  }
  if (tags.has_jmprelsz && tags.jmprelsz != 0) {
    if (!tags.has_jmprel || tags.jmprel == 0) fail("DT_PLTRELSZ is set but DT_JMPREL is missing");
    if (!tags.has_pltrel) fail("DT_JMPREL is set but DT_PLTREL is missing");
    if (tags.pltrel != kDtRelaPltrel) fail("only RELA PLT relocations are supported");
    if ((tags.jmprelsz % 24) != 0) fail("DT_PLTRELSZ is not a multiple of 24");
  }
  if (tags.has_relrsz && tags.relrsz != 0) {
    if (!tags.has_relr || tags.relr == 0) fail("DT_RELRSZ is set but DT_RELR is missing");
    if (tags.relrent != 8) fail("unexpected DT_RELRENT (expected 8)");
    if ((tags.relrsz % 8) != 0) fail("DT_RELRSZ is not a multiple of 8");
  }
  if (tags.has_android_relasz && tags.android_relasz != 0) {
    if (!tags.has_android_rela || tags.android_rela == 0) {
      fail("DT_ANDROID_RELASZ is set but DT_ANDROID_RELA is missing");
    }
    if (tags.android_relasz < 4) fail("DT_ANDROID_RELASZ is too small for APS2");
  }
  if (tags.has_android_rela && tags.android_rela != 0 &&
      (!tags.has_android_relasz || tags.android_relasz == 0)) {
    fail("DT_ANDROID_RELA is set but DT_ANDROID_RELASZ is missing");
  }
  if (tags.has_init_array && tags.init_array != 0 && (tags.init_array_sz % 8) != 0) {
    fail("DT_INIT_ARRAYSZ is not a multiple of 8");
  }

  // Load the dynamic string table.
  if (tags.strsz > (1u << 24)) fail("dynamic string table is unreasonably large");
  const uint8_t* strtab_pointer = container.guest_pointer(tags.strtab, tags.strsz);
  std::string strtab(reinterpret_cast<const char*>(strtab_pointer),
                     static_cast<size_t>(tags.strsz));
  auto string_at = [&strtab, &fail](uint64_t offset, const char* what) -> std::string {
    if (offset >= strtab.size()) {
      fail(std::string(what) + " string offset lies outside DT_STRTAB");
    }
    const size_t end = strtab.find('\0', static_cast<size_t>(offset));
    if (end == std::string::npos) fail(std::string(what) + " string is not NUL-terminated");
    return strtab.substr(static_cast<size_t>(offset), end - static_cast<size_t>(offset));
  };

  GuestImage image;
  image.container_ = container;
  image.tables_.has_symbolic = tags.symbolic;
  image.tables_.symbolic = tags.symbolic;
  image.tables_.rela_vaddr = tags.rela;
  image.tables_.rela_size = tags.relasz;
  image.tables_.rela_ent = tags.relaent;
  image.tables_.jmprel_vaddr = tags.jmprel;
  image.tables_.jmprel_size = tags.jmprelsz;
  image.tables_.pltrel = tags.pltrel;
  image.tables_.relr_vaddr = tags.relr;
  image.tables_.relr_size = tags.relrsz;
  image.tables_.relr_ent = tags.relrent;
  image.tables_.android_rela_vaddr = tags.android_rela;
  image.tables_.android_rela_size = tags.android_relasz;
  image.tables_.init_vaddr = tags.init;
  image.tables_.init_array_vaddr = tags.init_array;
  image.tables_.init_array_size = tags.init_array_sz;
  image.tables_.dynsym_vaddr = tags.symtab;
  image.tables_.dynstr_vaddr = tags.strtab;
  image.tables_.dynstr_size = tags.strsz;
  image.tables_.has_tls = has_tls;
  image.tables_.tls_vaddr = tls_vaddr;
  image.tables_.tls_filesz = tls_filesz;
  image.tables_.tls_memsz = tls_memsz;
  image.tables_.tls_align = tls_align;

  for (uint64_t offset : tags.needed_offsets) image.needed_.push_back(string_at(offset, "DT_NEEDED"));
  if (!tags.soname_offsets.empty()) {
    image.soname_ = string_at(tags.soname_offsets.back(), "DT_SONAME");
  }
  if (!image.soname_.empty()) {
    image.name_ = image.soname_;
  } else if (!fallback_name.empty()) {
    image.name_ = fallback_name;
  } else {
    fail("shared object has no DT_SONAME and no fallback name was given");
  }

  // Parse DT_HASH (SysV) and DT_GNU_HASH to determine the symbol count.
  uint64_t symbol_count = 0;
  bool have_count = false;
  if (tags.has_hash && tags.hash != 0) {
    const uint32_t nbucket = read_guest_u32(container, tags.hash);
    const uint32_t nchain = read_guest_u32(container, tags.hash + 4);
    if (nbucket == 0 || nchain == 0) fail("malformed DT_HASH header");
    if (nchain > kMaxSymbols) fail("DT_HASH symbol count is unreasonably large");
    const uint64_t table_size = 8 + static_cast<uint64_t>(nbucket) * 4 +
                                static_cast<uint64_t>(nchain) * 4;
    (void)container.guest_pointer(tags.hash, table_size);
    image.has_sysv_hash_ = true;
    image.tables_.sysv_nbucket = nbucket;
    image.tables_.sysv_nchain = nchain;
    image.sysv_buckets_vaddr_ = tags.hash + 8;
    image.sysv_chains_vaddr_ = tags.hash + 8 + static_cast<uint64_t>(nbucket) * 4;
    symbol_count = nchain;
    have_count = true;
  }
  uint64_t gnu_count = 0;
  bool have_gnu_count = false;
  if (tags.has_gnu_hash && tags.gnu_hash != 0) {
    const uint64_t addr = tags.gnu_hash;
    const uint32_t nbuckets = read_guest_u32(container, addr);
    const uint32_t symoffset = read_guest_u32(container, addr + 4);
    const uint32_t bloom_size = read_guest_u32(container, addr + 8);
    const uint32_t bloom_shift = read_guest_u32(container, addr + 12);
    if (nbuckets == 0) fail("malformed DT_GNU_HASH: zero buckets");
    if (symoffset == 0) fail("malformed DT_GNU_HASH: zero symoffset");
    if (bloom_size == 0 || bloom_size > kMaxBloomWords) {
      fail("malformed DT_GNU_HASH bloom filter");
    }
    if (symoffset > kMaxSymbols) fail("DT_GNU_HASH symoffset is unreasonably large");
    const uint64_t bloom_vaddr = addr + 16;
    const uint64_t buckets_vaddr = bloom_vaddr + static_cast<uint64_t>(bloom_size) * 8;
    const uint64_t chains_vaddr = buckets_vaddr + static_cast<uint64_t>(nbuckets) * 4;
    (void)container.guest_pointer(bloom_vaddr, static_cast<uint64_t>(bloom_size) * 8);
    (void)container.guest_pointer(buckets_vaddr, static_cast<uint64_t>(nbuckets) * 4);
    image.has_gnu_hash_ = true;
    image.gnu_nbuckets_ = nbuckets;
    image.gnu_symoffset_ = symoffset;
    image.gnu_bloom_vaddr_ = bloom_vaddr;
    image.gnu_bloom_size_ = bloom_size;
    image.gnu_bloom_shift_ = bloom_shift;
    image.gnu_buckets_vaddr_ = buckets_vaddr;
    image.gnu_chains_vaddr_ = chains_vaddr;
    image.tables_.gnu_hash_vaddr = addr;
    uint64_t max_index = 0;
    bool any_bucket = false;
    for (uint32_t b = 0; b < nbuckets; ++b) {
      const uint32_t bucket = read_guest_u32(container, buckets_vaddr + static_cast<uint64_t>(b) * 4);
      if (bucket == 0) continue;
      if (bucket < symoffset) fail("malformed DT_GNU_HASH: bucket below symoffset");
      if (bucket >= kMaxSymbols) fail("DT_GNU_HASH symbol index is unreasonably large");
      uint64_t index = bucket;
      for (uint64_t guard = 0; guard < kMaxSymbols; ++guard) {
        if (index >= kMaxSymbols) fail("DT_GNU_HASH chain is unreasonably long");
        const uint32_t chain = read_guest_u32(
            container, chains_vaddr + (index - symoffset) * 4);
        any_bucket = true;
        if (index + 1 > max_index) max_index = index + 1;
        if ((chain & 1U) != 0) break;
        ++index;
        if (guard + 1 == kMaxSymbols) fail("unterminated DT_GNU_HASH chain");
      }
    }
    gnu_count = std::max<uint64_t>(symoffset, any_bucket ? max_index : symoffset);
    if (!any_bucket) gnu_count = symoffset;
    have_gnu_count = true;
  }
  if (have_count && have_gnu_count && symbol_count != gnu_count) {
    fail("DT_HASH and DT_GNU_HASH disagree on the symbol count");
  }
  if (!have_count && have_gnu_count) {
    symbol_count = gnu_count;
    have_count = true;
  }
  if (!have_count) fail("no DT_HASH or DT_GNU_HASH table");
  if (symbol_count == 0 || symbol_count > kMaxSymbols) {
    fail("invalid dynamic symbol count " + std::to_string(symbol_count));
  }
  const uint64_t symtab_bytes = symbol_count * sizeof(Elf64Sym);
  (void)container.guest_pointer(tags.symtab, symtab_bytes);

  // Dynamic version tables (raw DT_VERSYM entries).
  if (tags.has_versym && tags.versym != 0) {
    const uint64_t versym_bytes = symbol_count * sizeof(uint16_t);
    (void)container.guest_pointer(tags.versym, versym_bytes);
    image.versym_.resize(static_cast<size_t>(symbol_count));
    for (uint64_t i = 0; i < symbol_count; ++i) {
      image.versym_[static_cast<size_t>(i)] = read_guest<uint16_t>(container, tags.versym + i * 2);
    }
  } else {
    image.versym_.assign(static_cast<size_t>(symbol_count), 0);
  }

  // Symbols.
  image.symbols_.reserve(static_cast<size_t>(symbol_count));
  for (uint64_t i = 0; i < symbol_count; ++i) {
    const Elf64Sym raw = read_guest<Elf64Sym>(container, tags.symtab + i * sizeof(Elf64Sym));
    DynamicSymbol symbol;
    if (raw.st_name != 0) symbol.name = string_at(raw.st_name, "symbol");
    symbol.value = raw.st_value;
    symbol.size = raw.st_size;
    symbol.bind = static_cast<uint8_t>(raw.st_info >> 4);
    symbol.type = static_cast<uint8_t>(raw.st_info & 0x0f);
    symbol.visibility = static_cast<uint8_t>(raw.st_other & 0x03);
    symbol.shndx = raw.st_shndx;
    symbol.version_index = image.versym_[static_cast<size_t>(i)];
    symbol.version_hidden = (symbol.version_index & 0x8000U) != 0;
    image.symbols_.push_back(std::move(symbol));
  }

  // Version definitions (DT_VERDEF).
  if (tags.has_verdef && tags.verdef != 0) {
    const uint64_t count = tags.verdefnum == 0 ? 1 : tags.verdefnum;
    if (count > 65536) fail("unreasonable DT_VERDEFNUM");
    uint64_t cursor = tags.verdef;
    for (uint64_t entry = 0; entry < count; ++entry) {
      const Elf64Verdef verdef = read_guest<Elf64Verdef>(container, cursor);
      if (verdef.vd_version != 1) fail("unsupported DT_VERDEF version");
      if (verdef.vd_cnt != 0) {
        const uint64_t aux_addr = cursor + verdef.vd_aux;
        const Elf64Verdaux aux = read_guest<Elf64Verdaux>(container, aux_addr);
        const uint16_t index = static_cast<uint16_t>(verdef.vd_ndx & 0x7fffU);
        image.version_defs_.emplace_back(index, string_at(aux.vna_name, "DT_VERDEF"));
      }
      if (verdef.vd_next == 0) break;
      uint64_t next = 0;
      if (cursor > std::numeric_limits<uint64_t>::max() - verdef.vd_next) fail("DT_VERDEF chain overflows");
      next = cursor + verdef.vd_next;
      cursor = next;
    }
  }

  // Version requirements (DT_VERNEED).
  if (tags.has_verneed && tags.verneed != 0) {
    const uint64_t count = tags.verneednum == 0 ? 1 : tags.verneednum;
    if (count > 65536) fail("unreasonable DT_VERNEEDNUM");
    uint64_t cursor = tags.verneed;
    for (uint64_t entry = 0; entry < count; ++entry) {
      const Elf64Verneed verneed = read_guest<Elf64Verneed>(container, cursor);
      if (verneed.vn_version != 1) fail("unsupported DT_VERNEED version");
      uint64_t aux_cursor = cursor + verneed.vn_aux;
      for (uint16_t aux_index = 0; aux_index < verneed.vn_cnt; ++aux_index) {
        const Elf64Vernaux aux = read_guest<Elf64Vernaux>(container, aux_cursor);
        const uint16_t index = static_cast<uint16_t>(aux.vna_other & 0x7fffU);
        image.version_needs_.emplace_back(index, string_at(aux.vna_name, "DT_VERNEED"));
        if (aux.vna_next == 0) break;
        if (aux_cursor > std::numeric_limits<uint64_t>::max() - aux.vna_next) {
          fail("DT_VERNEED aux chain overflows");
        }
        aux_cursor += aux.vna_next;
      }
      if (verneed.vn_next == 0) break;
      if (cursor > std::numeric_limits<uint64_t>::max() - verneed.vn_next) {
        fail("DT_VERNEED chain overflows");
      }
      cursor += verneed.vn_next;
    }
  }

  return image;
}

std::vector<size_t> GuestImage::find_symbol_indices(const std::string& name) const {
  std::vector<size_t> result;
  const ContainerImage& c = container_;
  if (has_gnu_hash_) {
    const uint32_t hash = gnu_hash(name);
    const uint64_t bloom_ptr_vaddr = gnu_bloom_vaddr_;
    auto bloom_word = [&](uint32_t index) -> uint64_t {
      const uint8_t* p = c.guest_pointer(bloom_ptr_vaddr + static_cast<uint64_t>(index) * 8, 8);
      uint64_t value = 0;
      for (unsigned i = 0; i < 8; ++i) value |= static_cast<uint64_t>(p[i]) << (8 * i);
      return value;
    };
    const uint64_t word0 = bloom_word((hash / 64) % gnu_bloom_size_);
    const uint64_t word1 = bloom_word((hash >> gnu_bloom_shift_) % gnu_bloom_size_);
    const uint64_t bit0 = uint64_t(1) << (hash % 64);
    const uint64_t bit1 = uint64_t(1) << ((hash >> gnu_bloom_shift_) % 64);
    if ((word0 & bit0) == 0 || (word1 & bit1) == 0) return result;
    const uint64_t buckets_vaddr = gnu_buckets_vaddr_;
    const uint32_t bucket =
        read_guest_u32(c, buckets_vaddr + static_cast<uint64_t>(hash % gnu_nbuckets_) * 4);
    if (bucket == 0 || bucket < gnu_symoffset_ || bucket >= symbol_count()) return result;
    uint64_t index = bucket;
    for (uint64_t guard = 0; guard <= symbol_count(); ++guard) {
      if (index >= symbol_count()) break;
      const uint32_t chain =
          read_guest_u32(c, gnu_chains_vaddr_ + (index - gnu_symoffset_) * 4);
      if (symbols_[static_cast<size_t>(index)].name == name) {
        result.push_back(static_cast<size_t>(index));
      }
      if ((chain & 1U) != 0) break;
      ++index;
    }
    return result;
  }
  if (has_sysv_hash_) {
    const uint32_t hash = sysv_hash(name);
    const uint32_t bucket = read_guest_u32(
        c, sysv_buckets_vaddr_ +
               static_cast<uint64_t>(hash % tables_.sysv_nbucket) * 4);
    uint64_t index = bucket;
    for (uint64_t guard = 0; guard <= tables_.sysv_nchain; ++guard) {
      if (index == 0 || index >= symbol_count()) break;
      if (symbols_[static_cast<size_t>(index)].name == name) {
        result.push_back(static_cast<size_t>(index));
      }
      index = read_guest_u32(c, sysv_chains_vaddr_ + index * 4);
    }
    return result;
  }
  for (size_t i = 0; i < symbols_.size(); ++i) {
    if (symbols_[i].name == name) result.push_back(i);
  }
  return result;
}

std::string GuestImage::definition_version(size_t index) const {
  if (index >= versym_.size() || index >= symbols_.size()) return {};
  const uint16_t value = static_cast<uint16_t>(versym_[index] & 0x7fffU);
  if (value <= 1) return {};
  for (const auto& entry : version_defs_) {
    if (entry.first == value) return entry.second;
  }
  return {};
}

std::string GuestImage::requirement_version(size_t index) const {
  if (index >= versym_.size() || index >= symbols_.size()) return {};
  const uint16_t value = static_cast<uint16_t>(versym_[index] & 0x7fffU);
  if (value <= 1) return {};
  for (const auto& entry : version_needs_) {
    if (entry.first == value) return entry.second;
  }
  return {};
}

}  // namespace peakarium::loader
