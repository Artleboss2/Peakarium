// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

// Portable loader v0 core for Peakarium Mach-O containers. The loader never
// maps executable memory, never writes code pages, and never executes guest
// code. On iOS, dyld maps each signed container; this core parses its
// metadata, links guest libraries and applies data relocations.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace peakarium::loader {

constexpr uint64_t kContainerPage = 0x4000;  // 16 KiB iOS page
constexpr uint64_t kGuestBias = 0x4000;      // guest vaddr V sits at V + 0x4000
constexpr size_t kThreadBlockSize = 1024;

constexpr uint32_t kElfPfX = 1;  // ELF p_flags
constexpr uint32_t kElfPfW = 2;
constexpr uint32_t kElfPfR = 4;

constexpr uint32_t kMachVmProtRead = 1;
constexpr uint32_t kMachVmProtWrite = 2;
constexpr uint32_t kMachVmProtExecute = 4;

class LoaderError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

struct SegmentInfo {
  std::string name;
  uint64_t vmaddr = 0;
  uint64_t vmsize = 0;
  uint64_t fileoff = 0;
  uint64_t filesize = 0;
  uint32_t maxprot = 0;
  uint32_t initprot = 0;
};

struct GuestSegmentInfo {
  uint64_t guest_vaddr = 0;
  uint64_t guest_memsz = 0;
  uint64_t container_vmaddr = 0;
  uint32_t elf_flags = 0;  // 1=X, 2=W, 4=R
  uint64_t container_vmsize = 0;
  uint64_t container_filesize = 0;
};

// A view over one mapped Mach-O dylib container. `mapping` must stay alive
// and writable for as long as the view or any GuestImage loaded from it is
// used. All vmaddr/fileoff values in a container are equal.
class ContainerImage {
 public:
  static ContainerImage parse(uint8_t* mapping, size_t size, uint64_t image_base);

  uint8_t* mapping() const { return mapping_; }
  size_t size() const { return size_; }
  uint64_t image_base() const { return image_base_; }
  // Runtime address of guest virtual address 0.
  uint64_t guest_base() const;

  const std::vector<SegmentInfo>& segments() const { return segments_; }
  const std::vector<GuestSegmentInfo>& guest_segments() const { return guests_; }
  const SegmentInfo* find_segment(const std::string& name) const;

  uint64_t syscall_slot_vmaddr() const { return syscall_slot_vmaddr_; }
  uint64_t syscall_slot_runtime() const;
  // Writes the absolute runtime address of the syscall helper into the
  // 8-byte syscall slot in __PEAKARIUM_DATA. Returns the slot runtime address.
  uint64_t fill_syscall_slot(uint64_t helper_runtime_address);
  uint64_t syscall_slot_value() const;

  // Returns a pointer into mapped container bytes for [guest_vaddr, +size).
  // The range must lie inside one guest segment's guest_memsz and inside the
  // mapped container file bytes.
  uint8_t* guest_pointer(uint64_t guest_vaddr, uint64_t size = 1) const;
  const GuestSegmentInfo* guest_segment_for(uint64_t guest_vaddr, uint64_t size) const;
  uint64_t guest_to_runtime(uint64_t guest_vaddr, uint64_t size = 0) const;
  bool guest_range_is_writable_data(uint64_t guest_vaddr, uint64_t size) const;
  uint64_t runtime_for_segment_vmaddr(uint64_t vmaddr, uint64_t size = 0) const;

 private:
  uint8_t* mapping_ = nullptr;
  size_t size_ = 0;
  uint64_t image_base_ = 0;
  std::vector<SegmentInfo> segments_;
  std::vector<GuestSegmentInfo> guests_;
  uint64_t guest_bias_ = kGuestBias;
  uint64_t syscall_slot_vmaddr_ = 0;
  SegmentInfo data_segment_;
  bool has_data_segment_ = false;
};

// Per-thread block (1024 bytes) whose pointer the iOS integration layer stores
// in Darwin TSD slot 6. This helper owns only the block layout; it does not
// touch TSD slot 6.
class ThreadBlock {
 public:
  static constexpr size_t kSize = kThreadBlockSize;
  static constexpr size_t kTpOffset = 0;
  static constexpr size_t kX18Offset = 8;
  static constexpr size_t kSaveTopOffset = 16;
  static constexpr size_t kSaveAreaOffset = 24;
  static constexpr size_t kSaveAreaSize = kSize - kSaveAreaOffset;
  static constexpr size_t kSaveChunkSize = 32;

  // Clears the block, sets guest TP and x18 to 0, and sets the save stack top
  // to block + 1024. The block must be 16-byte aligned and at least 1024 B.
  static void initialize(uint8_t* block, size_t size);
  static uint64_t guest_tp(const uint8_t* block);
  static void set_guest_tp(uint8_t* block, uint64_t value);
  static uint64_t guest_x18(const uint8_t* block);
  static void set_guest_x18(uint8_t* block, uint64_t value);
  static uint64_t save_stack_top(const uint8_t* block);
  static void set_save_stack_top(uint8_t* block, uint64_t value);
};

// One dynamic symbol from the guest ELF image.
struct DynamicSymbol {
  std::string name;
  uint64_t value = 0;
  uint64_t size = 0;
  uint8_t bind = 0;
  uint8_t type = 0;
  uint8_t visibility = 0;
  uint16_t shndx = 0;
  uint16_t version_index = 0;  // raw DT_VERSYM entry (0 when absent)
  bool version_hidden = false;
};

struct DynamicTables {
  bool has_symbolic = false;
  uint64_t rela_vaddr = 0;
  uint64_t rela_size = 0;
  uint64_t rela_ent = 24;
  uint64_t jmprel_vaddr = 0;
  uint64_t jmprel_size = 0;
  uint64_t pltrel = 0;
  uint64_t relr_vaddr = 0;
  uint64_t relr_size = 0;
  uint64_t relr_ent = 0;
  // DT_ANDROID_RELA / DT_ANDROID_RELASZ: APS2 packed RELA table.
  uint64_t android_rela_vaddr = 0;
  uint64_t android_rela_size = 0;
  uint64_t init_vaddr = 0;
  uint64_t init_array_vaddr = 0;
  uint64_t init_array_size = 0;
  bool symbolic = false;
  bool has_tls = false;
  uint64_t tls_vaddr = 0;
  uint64_t tls_filesz = 0;
  uint64_t tls_memsz = 0;
  uint64_t tls_align = 1;
  uint64_t sysv_nbucket = 0;
  uint64_t sysv_nchain = 0;
  uint64_t gnu_hash_vaddr = 0;
  uint64_t dynsym_vaddr = 0;
  uint64_t dynstr_vaddr = 0;
  uint64_t dynstr_size = 0;
};

// Guest ELF64 AArch64 shared object parsed from the guest memory of one
// container.
class GuestImage {
 public:
  static GuestImage parse(const ContainerImage& container, const std::string& fallback_name);

  const ContainerImage& container() const { return container_; }
  ContainerImage& container() { return container_; }
  const std::string& name() const { return name_; }
  const std::string& soname() const { return soname_; }
  const std::vector<std::string>& needed() const { return needed_; }
  const std::vector<DynamicSymbol>& symbols() const { return symbols_; }
  const DynamicTables& tables() const { return tables_; }
  uint64_t guest_base() const { return container_.guest_base(); }
  bool symbolic() const { return tables_.has_symbolic; }
  size_t symbol_count() const { return symbols_.size(); }

  // Finds candidate symbol indices by exact name using DT_GNU_HASH,
  // DT_HASH, or a linear scan when no hash table is present.
  std::vector<size_t> find_symbol_indices(const std::string& name) const;
  // Version name defined by this image for symbol `index` (empty if none or
  // if the index is not a version definition in this image).
  std::string definition_version(size_t index) const;
  // Version name required by this image for imported symbol `index` from
  // DT_VERNEED (empty if unversioned or not a requirement).
  std::string requirement_version(size_t index) const;

 private:
  ContainerImage container_;
  std::string name_;
  std::string soname_;
  std::vector<std::string> needed_;
  std::vector<DynamicSymbol> symbols_;
  std::vector<uint16_t> versym_;
  std::vector<std::pair<uint16_t, std::string>> version_defs_;
  std::vector<std::pair<uint16_t, std::string>> version_needs_;
  DynamicTables tables_;
  uint64_t gnu_buckets_vaddr_ = 0;
  uint64_t gnu_chains_vaddr_ = 0;
  uint64_t gnu_symoffset_ = 0;
  uint32_t gnu_nbuckets_ = 0;
  uint64_t gnu_bloom_vaddr_ = 0;
  uint32_t gnu_bloom_size_ = 0;
  uint32_t gnu_bloom_shift_ = 0;
  uint64_t sysv_buckets_vaddr_ = 0;
  uint64_t sysv_chains_vaddr_ = 0;
  bool has_gnu_hash_ = false;
  bool has_sysv_hash_ = false;
};

struct ContainerInput {
  ContainerImage container;
  std::string fallback_name;
};

struct LookupResult {
  bool found = false;
  bool host = false;
  uint64_t address = 0;       // runtime address (non-TLS symbols)
  uint64_t st_value = 0;      // raw symbol value (TLS offset for STT_TLS)
  uint64_t size = 0;
  uint8_t bind = 0;
  uint8_t type = 0;
  uint8_t visibility = 0;
  uint16_t shndx = 0;
  size_t object_index = 0;
  size_t symbol_index = 0;
  std::string object;
};

// Called for symbols not defined by any loaded guest image.
// Arguments: name, requested version, requester object name.
using HostSymbolResolver =
    std::function<std::optional<uint64_t>(const std::string&, const std::string&,
                                          const std::string&)>;

struct LoadOptions {
  // When non-zero, written into every container's 8-byte syscall slot before
  // relocations. Zero leaves the slot untouched (useful for inspection).
  uint64_t syscall_helper = 0;
  HostSymbolResolver host_resolver;
  // NEEDED names provided by the runtime/guest system rather than by a
  // container in this group (for example libc.so or liblog.so).
  std::vector<std::string> host_libraries;
  // Root object names for symbol scope and load order. Empty means every
  // input object is a root, in input order.
  std::vector<std::string> roots;
};

struct PendingIfunc {
  std::string object;
  uint64_t target_guest_vaddr = 0;
  uint64_t target_runtime = 0;
  uint64_t resolver_runtime = 0;
  bool completed = false;
};

struct InitFunction {
  std::string object;
  uint64_t runtime_address = 0;
  bool from_init_array = false;
};

struct ImageInfo {
  std::string name;
  uint64_t image_base = 0;
  uint64_t guest_base = 0;
  uint64_t syscall_slot_runtime = 0;
  size_t guest_segment_count = 0;
};

struct RelocationStats {
  size_t relative = 0;
  size_t abs64 = 0;
  size_t glob_dat = 0;
  size_t jump_slot = 0;
  size_t copy = 0;
  size_t relr = 0;
  size_t aps2 = 0;
  size_t tls_dtprel = 0;
  size_t tls_tprel = 0;
  size_t ifunc = 0;
  size_t none = 0;
};

// One loaded library group (one application process). Dependencies are
// resolved from DT_NEEDED. Construction parses images, orders the group,
// fills syscall slots when requested, assigns TLS offsets, applies data
// relocations (dependencies first) and collects init functions.
class LoadGroup {
 public:
  LoadGroup(std::vector<ContainerInput> inputs, LoadOptions options = {});

  LoadGroup(const LoadGroup&) = delete;
  LoadGroup& operator=(const LoadGroup&) = delete;
  LoadGroup(LoadGroup&&) = default;
  LoadGroup& operator=(LoadGroup&&) = default;

  const std::vector<GuestImage>& images() const { return images_; }
  // Breadth-first symbol lookup order: roots first, then dependencies in
  // DT_NEEDED order.
  const std::vector<std::string>& symbol_scope() const { return scope_names_; }
  // Initialization order: dependencies before dependents.
  const std::vector<std::string>& init_order() const { return init_order_names_; }
  const std::vector<InitFunction>& init_functions() const { return init_functions_; }
  const std::vector<PendingIfunc>& pending_ifuncs() const { return pending_ifuncs_; }
  const RelocationStats& relocation_stats() const { return relocation_stats_; }

  LookupResult lookup_symbol(const std::string& name, const std::string& requester = {},
                             const std::string& version = {}) const;
  uint64_t resolve_symbol(const std::string& name, const std::string& requester = {},
                          const std::string& version = {}) const;
  uint64_t dlsym(const std::string& library, const std::string& symbol,
                 const std::string& version = {}) const;
  void iterate_images(const std::function<void(const ImageInfo&)>& callback) const;

  uint64_t tls_static_offset(const std::string& library) const;
  uint64_t runtime_for_guest(const std::string& library, uint64_t guest_vaddr) const;
  // Writes the resolved result of a pending IRELATIVE relocation into its
  // data target (never into RX pages) and marks it completed.
  void complete_ifunc(size_t pending_index, uint64_t resolved_runtime_address);

 private:
  size_t index_of(const std::string& name) const;
  bool lookup_in_image(size_t image_index, const std::string& name,
                       const std::string& requested_version, LookupResult& out) const;
  LookupResult resolve_import(size_t importer, size_t symbol_index, const std::string& context,
                              bool& weak_unresolved) const;
  void apply_relocations(size_t image_index);
  void apply_rela_table(size_t image_index, uint64_t table_vaddr, uint64_t table_size,
                        uint64_t entry_size, const char* table_name);
  void apply_rela_entry(size_t image_index, uint64_t offset, uint64_t info, int64_t addend,
                        const char* table_name, uint64_t index);
  void apply_relr(size_t image_index);
  void apply_android_rela(size_t image_index);
  uint64_t read_guest_u64(size_t image_index, uint64_t guest_vaddr,
                          const std::string& context) const;
  void write_guest_u64(size_t image_index, uint64_t guest_vaddr, uint64_t value,
                       const std::string& context);
  void check_writable_target(size_t image_index, uint64_t guest_vaddr, uint64_t size,
                             const std::string& context) const;
  void collect_init_functions();

  std::vector<ContainerImage> containers_;
  std::vector<GuestImage> images_;
  std::vector<std::string> scope_names_;
  std::vector<size_t> scope_order_;
  std::vector<std::string> init_order_names_;
  std::vector<size_t> init_order_;
  std::vector<uint64_t> tls_offsets_;
  std::vector<InitFunction> init_functions_;
  std::vector<PendingIfunc> pending_ifuncs_;
  RelocationStats relocation_stats_;
  HostSymbolResolver host_resolver_;
  std::vector<std::string> host_libraries_;
  std::vector<std::vector<size_t>> dependencies_;
};

}  // namespace peakarium::loader
