// SPDX-License-Identifier: GPL-2.0-or-later
#include "loader.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace peakarium::loader {
namespace {

constexpr uint64_t kShnUndef = 0;
constexpr uint64_t kShnAbs = 0xfff1;
constexpr uint8_t kStbLocal = 0;
constexpr uint8_t kStbGlobal = 1;
constexpr uint8_t kStbWeak = 2;
constexpr uint8_t kSttTls = 6;
constexpr uint8_t kStvDefault = 0;
constexpr uint8_t kStvInternal = 1;
constexpr uint8_t kStvHidden = 2;
constexpr uint8_t kStvProtected = 3;

constexpr uint32_t kRAarch64None = 0;
constexpr uint32_t kRAarch64Abs64 = 257;
constexpr uint32_t kRAarch64Copy = 1024;
constexpr uint32_t kRAarch64GlobDat = 1025;
constexpr uint32_t kRAarch64JumpSlot = 1026;
constexpr uint32_t kRAarch64Relative = 1027;
constexpr uint32_t kRAarch64TlsDtprel64 = 1030;
constexpr uint32_t kRAarch64TlsTprel64 = 1031;
constexpr uint32_t kRAarch64Irelative = 1032;

struct Elf64Rela {
  uint64_t r_offset;
  uint64_t r_info;
  int64_t r_addend;
};
static_assert(sizeof(Elf64Rela) == 24);

std::string hex(uint64_t value) {
  char buffer[32];
  std::snprintf(buffer, sizeof buffer, "0x%llx", static_cast<unsigned long long>(value));
  return buffer;
}

uint64_t load_u64_le(const uint8_t* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value |= static_cast<uint64_t>(p[i]) << (8 * i);
  return value;
}
void store_u64_le(uint8_t* p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(value >> (8 * i));
}

bool checked_align_up(uint64_t value, uint64_t alignment, uint64_t& out) {
  if (alignment == 0 || value > std::numeric_limits<uint64_t>::max() - (alignment - 1)) {
    return false;
  }
  out = (value + alignment - 1) & ~(alignment - 1);
  return (out & (alignment - 1)) == 0;
}

constexpr uint64_t kAps2GroupedByInfo = 1;
constexpr uint64_t kAps2GroupedByOffsetDelta = 2;
constexpr uint64_t kAps2GroupedByAddend = 4;
constexpr uint64_t kAps2GroupHasAddend = 8;
// Bound tables that expand many grouped entries from a few bytes; real
// Android libraries are far below this cap.
constexpr uint64_t kAps2MaxRelocations = 16ULL * 1024ULL * 1024ULL;

// Decodes one signed LEB128 value as a 64-bit two's-complement bit pattern.
uint64_t decode_sleb128(const uint8_t* data, size_t size, size_t& cursor,
                        const std::string& context) {
  uint64_t result = 0;
  unsigned shift = 0;
  for (unsigned index = 0; index < 10; ++index) {
    if (cursor >= size) throw LoaderError(context + ": truncated SLEB128 value");
    const uint8_t byte = data[cursor++];
    const uint64_t payload = byte & 0x7fU;
    if (index == 9) {
      // The 10th byte holds bit 63 and the sign extension bits 64..69.
      if (payload != 0 && payload != 0x7f) {
        throw LoaderError(context + ": SLEB128 value overflows 64 bits");
      }
      result |= (payload & 1U) << 63;
    } else {
      result |= payload << shift;
    }
    if ((byte & 0x80U) == 0) {
      if (index < 9) {
        shift += 7;
        if ((byte & 0x40U) != 0) result |= ~uint64_t(0) << shift;
      }
      return result;
    }
    shift += 7;
  }
  throw LoaderError(context + ": SLEB128 value is too long");
}

bool checked_add_i64(int64_t left, int64_t right, int64_t& out) {
  if ((right > 0 && left > std::numeric_limits<int64_t>::max() - right) ||
      (right < 0 && left < std::numeric_limits<int64_t>::min() - right)) {
    return false;
  }
  out = left + right;
  return true;
}

bool checked_add_offset(uint64_t offset, int64_t delta, uint64_t& out) {
  if (delta < 0) {
    const uint64_t magnitude = static_cast<uint64_t>(-(delta + 1)) + 1;
    if (offset < magnitude) return false;
    out = offset - magnitude;
  } else {
    const uint64_t magnitude = static_cast<uint64_t>(delta);
    if (offset > std::numeric_limits<uint64_t>::max() - magnitude) return false;
    out = offset + magnitude;
  }
  return true;
}

// Decodes one APS2 table and emits (offset, info, addend, index) for every
// relocation. The whole stream is validated as it is decoded, so callers can
// run one validation pass with a no-op callback before applying anything.
template <typename Emit>
void decode_aps2_relocations(const uint8_t* table, size_t table_size,
                             const std::string& context, Emit&& emit) {
  if (table_size < 4 || std::memcmp(table, "APS2", 4) != 0) {
    throw LoaderError(context + ": bad APS2 signature");
  }
  size_t cursor = 4;
  auto decode = [&]() { return decode_sleb128(table, table_size, cursor, context); };
  const uint64_t count_bits = decode();
  if (static_cast<int64_t>(count_bits) < 0) {
    throw LoaderError(context + ": negative relocation count");
  }
  if (count_bits > kAps2MaxRelocations) {
    throw LoaderError(context + ": unreasonably large relocation count");
  }
  const uint64_t count = count_bits;
  uint64_t offset = decode();
  if (count == 0) return;

  uint64_t processed = 0;
  uint64_t info = 0;
  int64_t addend = 0;
  while (processed < count) {
    const uint64_t group_size_bits = decode();
    if (static_cast<int64_t>(group_size_bits) <= 0) {
      throw LoaderError(context + ": invalid group size");
    }
    const uint64_t group_size = group_size_bits;
    if (group_size > count - processed) {
      throw LoaderError(context + ": group size exceeds relocation count");
    }
    const uint64_t flags_bits = decode();
    if (static_cast<int64_t>(flags_bits) < 0 ||
        (flags_bits & ~(kAps2GroupedByInfo | kAps2GroupedByOffsetDelta |
                        kAps2GroupedByAddend | kAps2GroupHasAddend)) != 0) {
      throw LoaderError(context + ": invalid group flags");
    }
    const uint64_t flags = flags_bits;
    if ((flags & kAps2GroupedByAddend) != 0 && (flags & kAps2GroupHasAddend) == 0) {
      throw LoaderError(context + ": grouped addend without addend flag");
    }
    int64_t group_offset_delta = 0;
    if ((flags & kAps2GroupedByOffsetDelta) != 0) {
      group_offset_delta = static_cast<int64_t>(decode());
    }
    if ((flags & kAps2GroupedByInfo) != 0) info = decode();
    if ((flags & kAps2GroupHasAddend) == 0) {
      addend = 0;
    } else if ((flags & kAps2GroupedByAddend) != 0) {
      const int64_t delta = static_cast<int64_t>(decode());
      if (!checked_add_i64(addend, delta, addend)) {
        throw LoaderError(context + ": relocation addend overflows");
      }
    }
    for (uint64_t i = 0; i < group_size; ++i) {
      int64_t offset_delta = group_offset_delta;
      if ((flags & kAps2GroupedByOffsetDelta) == 0) {
        offset_delta = static_cast<int64_t>(decode());
      }
      uint64_t next_offset = 0;
      if (!checked_add_offset(offset, offset_delta, next_offset)) {
        throw LoaderError(context + ": relocation offset overflows");
      }
      offset = next_offset;
      if ((flags & kAps2GroupedByInfo) == 0) info = decode();
      if ((flags & kAps2GroupHasAddend) != 0 && (flags & kAps2GroupedByAddend) == 0) {
        const int64_t delta = static_cast<int64_t>(decode());
        if (!checked_add_i64(addend, delta, addend)) {
          throw LoaderError(context + ": relocation addend overflows");
        }
      }
      emit(offset, info, addend, processed);
      ++processed;
    }
  }
}

}  // namespace

LoadGroup::LoadGroup(std::vector<ContainerInput> inputs, LoadOptions options)
    : host_resolver_(std::move(options.host_resolver)),
      host_libraries_(std::move(options.host_libraries)) {
  if (inputs.empty()) throw LoaderError("loader: no container images to load");
  containers_.reserve(inputs.size());
  images_.reserve(inputs.size());
  for (ContainerInput& input : inputs) {
    containers_.push_back(input.container);
    images_.push_back(GuestImage::parse(containers_.back(), input.fallback_name));
  }
  const size_t count = images_.size();

  std::unordered_map<std::string, size_t> by_name;
  for (size_t i = 0; i < count; ++i) {
    const auto [it, inserted] = by_name.emplace(images_[i].name(), i);
    if (!inserted) {
      throw LoaderError("loader: duplicate library name '" + images_[i].name() + "'");
    }
  }
  auto index_of = [&by_name](const std::string& name) -> size_t {
    const auto it = by_name.find(name);
    return it == by_name.end() ? std::numeric_limits<size_t>::max() : it->second;
  };
  const std::unordered_set<std::string> host_libraries(host_libraries_.begin(),
                                                       host_libraries_.end());

  dependencies_.assign(count, {});
  for (size_t i = 0; i < count; ++i) {
    for (const std::string& needed : images_[i].needed()) {
      const size_t target = index_of(needed);
      if (target != std::numeric_limits<size_t>::max()) {
        if (std::find(dependencies_[i].begin(), dependencies_[i].end(), target) ==
            dependencies_[i].end()) {
          dependencies_[i].push_back(target);
        }
      } else if (host_libraries.count(needed) == 0) {
        throw LoaderError("loader: missing dependency '" + needed + "' needed by '" +
                          images_[i].name() + "'");
      }
    }
  }

  std::vector<size_t> roots;
  if (options.roots.empty()) {
    roots.resize(count);
    for (size_t i = 0; i < count; ++i) roots[i] = i;
  } else {
    for (const std::string& root : options.roots) {
      const size_t index = index_of(root);
      if (index == std::numeric_limits<size_t>::max()) {
        throw LoaderError("loader: root library '" + root + "' is not among the inputs");
      }
      if (std::find(roots.begin(), roots.end(), index) == roots.end()) roots.push_back(index);
    }
  }

  // Symbol scope order: breadth-first from roots, dependencies in DT_NEEDED order.
  std::vector<bool> visited(count, false);
  std::vector<size_t> queue;
  queue.reserve(count);
  for (size_t root : roots) {
    if (!visited[root]) {
      visited[root] = true;
      queue.push_back(root);
    }
  }
  for (size_t pos = 0; pos < queue.size(); ++pos) {
    const size_t current = queue[pos];
    scope_order_.push_back(current);
    for (size_t dependency : dependencies_[current]) {
      if (!visited[dependency]) {
        visited[dependency] = true;
        queue.push_back(dependency);
      }
    }
  }
  for (size_t i = 0; i < count; ++i) {
    if (!visited[i]) {
      throw LoaderError("loader: image '" + images_[i].name() +
                        "' is not reachable from the requested roots");
    }
  }
  for (size_t index : scope_order_) scope_names_.push_back(images_[index].name());

  // Initialization order: dependencies before dependents (depth-first).
  std::vector<uint8_t> state(count, 0);
  std::vector<size_t> path;
  std::function<void(size_t)> visit = [&](size_t current) {
    if (state[current] == 2) return;
    if (state[current] == 1) {
      std::string message = "loader: dependency cycle: ";
      bool started = false;
      for (size_t node : path) {
        if (node == current) started = true;
        if (started) message += images_[node].name() + " -> ";
      }
      message += images_[current].name();
      throw LoaderError(message);
    }
    state[current] = 1;
    path.push_back(current);
    for (size_t dependency : dependencies_[current]) visit(dependency);
    path.pop_back();
    state[current] = 2;
    init_order_.push_back(current);
  };
  for (size_t root : roots) visit(root);
  for (size_t i = 0; i < count; ++i) {
    if (state[i] == 0) visit(i);
  }
  for (size_t index : init_order_) init_order_names_.push_back(images_[index].name());

  // Static TLS module offsets (loader v0 model).
  tls_offsets_.assign(count, 0);
  uint64_t tls_cursor = 0;
  for (size_t index : init_order_) {
    const DynamicTables& tables = images_[index].tables();
    if (!tables.has_tls) continue;
    uint64_t alignment = tables.tls_align == 0 ? 1 : tables.tls_align;
    uint64_t aligned = 0;
    if (!checked_align_up(tls_cursor, alignment, aligned)) {
      throw LoaderError("loader: TLS layout overflows");
    }
    tls_offsets_[index] = aligned;
    if (aligned > std::numeric_limits<uint64_t>::max() - tables.tls_memsz) {
      throw LoaderError("loader: TLS layout overflows");
    }
    tls_cursor = aligned + tables.tls_memsz;
  }

  if (options.syscall_helper != 0) {
    for (size_t i = 0; i < count; ++i) {
      containers_[i].fill_syscall_slot(options.syscall_helper);
    }
  }

  for (size_t index : init_order_) apply_relocations(index);
  collect_init_functions();
}

size_t LoadGroup::index_of(const std::string& name) const {
  for (size_t i = 0; i < images_.size(); ++i) {
    if (images_[i].name() == name) return i;
  }
  return std::numeric_limits<size_t>::max();
}

bool LoadGroup::lookup_in_image(size_t image_index, const std::string& name,
                                const std::string& requested_version,
                                LookupResult& out) const {
  const GuestImage& image = images_[image_index];
  const std::vector<size_t> candidates = image.find_symbol_indices(name);
  for (size_t index : candidates) {
    if (index >= image.symbols().size()) continue;
    const DynamicSymbol& symbol = image.symbols()[index];
    if (symbol.name != name) continue;
    if (symbol.shndx == kShnUndef) continue;
    if (symbol.bind == kStbLocal) continue;
    if (symbol.visibility == kStvHidden || symbol.visibility == kStvInternal) continue;
    const std::string actual_version = image.definition_version(index);
    if (requested_version.empty()) {
      if (symbol.version_hidden) continue;
    } else if (actual_version != requested_version) {
      continue;
    }
    out.found = true;
    out.host = false;
    out.st_value = symbol.value;
    out.address = symbol.shndx == kShnAbs ? symbol.value
                                          : image.guest_base() + symbol.value;
    out.size = symbol.size;
    out.bind = symbol.bind;
    out.type = symbol.type;
    out.visibility = symbol.visibility;
    out.shndx = symbol.shndx;
    out.object_index = image_index;
    out.symbol_index = index;
    out.object = image.name();
    return true;
  }
  return false;
}

LookupResult LoadGroup::lookup_symbol(const std::string& name, const std::string& requester,
                                      const std::string& version) const {
  size_t requester_index = std::numeric_limits<size_t>::max();
  if (!requester.empty()) {
    requester_index = index_of(requester);
    if (requester_index == std::numeric_limits<size_t>::max()) {
      throw LoaderError("loader: unknown requester library '" + requester + "'");
    }
  }
  LookupResult result;
  if (requester_index != std::numeric_limits<size_t>::max() && images_[requester_index].symbolic()) {
    if (lookup_in_image(requester_index, name, version, result)) return result;
  }
  for (size_t index : scope_order_) {
    if (lookup_in_image(index, name, version, result)) return result;
  }
  if (host_resolver_) {
    const std::optional<uint64_t> host_address = host_resolver_(name, version, requester);
    if (host_address.has_value()) {
      result = LookupResult{};
      result.found = true;
      result.host = true;
      result.address = *host_address;
      result.st_value = *host_address;
      result.size = 0;
      result.bind = kStbGlobal;
      result.type = 2;
      result.visibility = kStvDefault;
      result.shndx = kShnAbs;
      result.object = requester.empty() ? "<host>" : requester;
      return result;
    }
  }
  return result;
}

uint64_t LoadGroup::resolve_symbol(const std::string& name, const std::string& requester,
                                   const std::string& version) const {
  const LookupResult result = lookup_symbol(name, requester, version);
  if (!result.found) {
    std::string message = "loader: unresolved symbol '" + name + "'";
    if (!version.empty()) message += " (version " + version + ")";
    if (!requester.empty()) message += " required by " + requester;
    throw LoaderError(message);
  }
  return result.address;
}

uint64_t LoadGroup::dlsym(const std::string& library, const std::string& symbol,
                          const std::string& version) const {
  const size_t start = index_of(library);
  if (start == std::numeric_limits<size_t>::max()) {
    throw LoaderError("loader: dlsym: unknown library '" + library + "'");
  }
  std::vector<size_t> order;
  std::vector<bool> visited(images_.size(), false);
  order.push_back(start);
  visited[start] = true;
  for (size_t pos = 0; pos < order.size(); ++pos) {
    for (size_t dependency : dependencies_[order[pos]]) {
      if (!visited[dependency]) {
        visited[dependency] = true;
        order.push_back(dependency);
      }
    }
  }
  for (size_t index : scope_order_) {
    if (!visited[index]) {
      visited[index] = true;
      order.push_back(index);
    }
  }
  LookupResult result;
  for (size_t index : order) {
    if (lookup_in_image(index, symbol, version, result)) return result.address;
  }
  if (host_resolver_) {
    const std::optional<uint64_t> host_address = host_resolver_(symbol, version, library);
    if (host_address.has_value()) return *host_address;
  }
  throw LoaderError("loader: dlsym: symbol '" + symbol + "' not found in '" + library +
                    "' or its dependencies");
}

void LoadGroup::iterate_images(const std::function<void(const ImageInfo&)>& callback) const {
  for (size_t index : scope_order_) {
    ImageInfo info;
    info.name = images_[index].name();
    info.image_base = containers_[index].image_base();
    info.guest_base = containers_[index].guest_base();
    info.syscall_slot_runtime = containers_[index].syscall_slot_runtime();
    info.guest_segment_count = containers_[index].guest_segments().size();
    callback(info);
  }
}

uint64_t LoadGroup::tls_static_offset(const std::string& library) const {
  const size_t index = index_of(library);
  if (index == std::numeric_limits<size_t>::max()) {
    throw LoaderError("loader: unknown library '" + library + "'");
  }
  return tls_offsets_[index];
}

uint64_t LoadGroup::runtime_for_guest(const std::string& library, uint64_t guest_vaddr) const {
  const size_t index = index_of(library);
  if (index == std::numeric_limits<size_t>::max()) {
    throw LoaderError("loader: unknown library '" + library + "'");
  }
  return containers_[index].guest_to_runtime(guest_vaddr, 1);
}

uint64_t LoadGroup::read_guest_u64(size_t image_index, uint64_t guest_vaddr,
                                   const std::string& context) const {
  (void)context;
  const uint8_t* pointer = containers_[image_index].guest_pointer(guest_vaddr, 8);
  return load_u64_le(pointer);
}

void LoadGroup::check_writable_target(size_t image_index, uint64_t guest_vaddr, uint64_t size,
                                      const std::string& context) const {
  if ((guest_vaddr % 8) != 0 && size >= 8) {
    throw LoaderError(context + ": relocation target " + hex(guest_vaddr) +
                      " is not 8-byte aligned");
  }
  if (!containers_[image_index].guest_range_is_writable_data(guest_vaddr, size)) {
    throw LoaderError(context + ": refusing to write relocation at " + hex(guest_vaddr) +
                      " outside writable guest data (RX pages are never patched)");
  }
  (void)containers_[image_index].guest_pointer(guest_vaddr, size);
}

void LoadGroup::write_guest_u64(size_t image_index, uint64_t guest_vaddr, uint64_t value,
                                const std::string& context) {
  check_writable_target(image_index, guest_vaddr, 8, context);
  uint8_t* pointer = containers_[image_index].guest_pointer(guest_vaddr, 8);
  store_u64_le(pointer, value);
}

LookupResult LoadGroup::resolve_import(size_t importer, size_t symbol_index,
                                       const std::string& context, bool& weak_unresolved) const {
  weak_unresolved = false;
  const GuestImage& image = images_[importer];
  if (symbol_index >= image.symbols().size()) {
    throw LoaderError(context + ": symbol index " + std::to_string(symbol_index) +
                      " is outside the dynamic symbol table of " + image.name());
  }
  LookupResult result;
  if (symbol_index == 0) {
    result.found = true;
    return result;
  }
  const DynamicSymbol& symbol = image.symbols()[symbol_index];
  const bool binds_locally =
      symbol.bind == kStbLocal || symbol.visibility == kStvInternal ||
      symbol.visibility == kStvHidden || symbol.visibility == kStvProtected;
  if (symbol.shndx != kShnUndef && binds_locally) {
    result.found = true;
    result.st_value = symbol.value;
    result.address = symbol.shndx == kShnAbs ? symbol.value : image.guest_base() + symbol.value;
    result.size = symbol.size;
    result.bind = symbol.bind;
    result.type = symbol.type;
    result.visibility = symbol.visibility;
    result.shndx = symbol.shndx;
    result.object_index = importer;
    result.symbol_index = symbol_index;
    result.object = image.name();
    return result;
  }
  const std::string version =
      symbol.shndx == kShnUndef ? image.requirement_version(symbol_index) : std::string();
  result = lookup_symbol(symbol.name, image.name(), version);
  if (!result.found) {
    if (symbol.bind == kStbWeak) {
      weak_unresolved = true;
      result.found = true;
      result.address = 0;
      result.st_value = 0;
      return result;
    }
    std::string message = context + ": unresolved symbol '" + symbol.name + "'";
    if (!version.empty()) message += " (version " + version + ")";
    message += " required by " + image.name();
    throw LoaderError(message);
  }
  return result;
}

void LoadGroup::apply_rela_entry(size_t image_index, uint64_t offset, uint64_t info, int64_t addend,
                                 const char* table_name, uint64_t index) {
  const uint32_t type = static_cast<uint32_t>(info & 0xffffffffU);
  const uint64_t symbol_index = info >> 32;
  const GuestImage& image = images_[image_index];
  const uint64_t base = image.guest_base();
  const std::string context = image.name() + " " + table_name + "[" + std::to_string(index) +
                              "] at guest " + hex(offset) + " (type " + std::to_string(type) + ")";
  const uint64_t add = static_cast<uint64_t>(addend);

  switch (type) {
    case kRAarch64None:
      relocation_stats_.none++;
      return;
    case kRAarch64Relative: {
      write_guest_u64(image_index, offset, base + add, context);
      relocation_stats_.relative++;
      return;
    }
    case kRAarch64Abs64: {
      bool weak = false;
      const LookupResult target = resolve_import(image_index, symbol_index, context, weak);
      (void)weak;
      write_guest_u64(image_index, offset, target.address + add, context);
      relocation_stats_.abs64++;
      return;
    }
    case kRAarch64GlobDat:
    case kRAarch64JumpSlot: {
      bool weak = false;
      const LookupResult target = resolve_import(image_index, symbol_index, context, weak);
      (void)weak;
      write_guest_u64(image_index, offset, target.address + add, context);
      if (type == kRAarch64GlobDat) {
        relocation_stats_.glob_dat++;
      } else {
        relocation_stats_.jump_slot++;
      }
      return;
    }
    case kRAarch64Irelative: {
      check_writable_target(image_index, offset, 8, context);
      PendingIfunc pending;
      pending.object = image.name();
      pending.target_guest_vaddr = offset;
      pending.target_runtime = containers_[image_index].guest_to_runtime(offset, 8);
      pending.resolver_runtime = base + add;
      pending_ifuncs_.push_back(pending);
      relocation_stats_.ifunc++;
      return;
    }
    case kRAarch64Copy: {
      bool weak = false;
      const LookupResult provider = resolve_import(image_index, symbol_index, context, weak);
      if (weak) {
        relocation_stats_.copy++;
        return;
      }
      if (provider.host) {
        throw LoaderError(context + ": COPY from a host-provided symbol '" +
                          image.symbols()[symbol_index].name + "' is not supported in loader v0");
      }
      if (provider.shndx == kShnAbs) {
        throw LoaderError(context + ": COPY from an absolute symbol is not supported");
      }
      const GuestImage& provider_image = images_[provider.object_index];
      const DynamicSymbol& provider_symbol = provider_image.symbols()[provider.symbol_index];
      uint64_t copy_size = provider_symbol.size;
      if (copy_size == 0) copy_size = image.symbols()[symbol_index].size;
      if (copy_size == 0) {
        throw LoaderError(context + ": COPY symbol '" + provider_symbol.name +
                          "' has unknown size");
      }
      check_writable_target(image_index, offset, copy_size, context);
      if (provider_symbol.shndx < kShnAbs) {
        const uint64_t source_guest = provider_symbol.value;
        if (source_guest > std::numeric_limits<uint64_t>::max() - copy_size) {
          throw LoaderError(context + ": COPY source range overflows");
        }
        (void)provider_image.container().guest_pointer(source_guest, copy_size);
        uint8_t* source = provider_image.container().guest_pointer(source_guest, copy_size);
        uint8_t* destination = containers_[image_index].guest_pointer(offset, copy_size);
        std::memmove(destination, source, static_cast<size_t>(copy_size));
      } else {
        throw LoaderError(context + ": COPY source must be a guest definition");
      }
      relocation_stats_.copy++;
      return;
    }
    case kRAarch64TlsDtprel64:
    case kRAarch64TlsTprel64: {
      bool weak = false;
      const LookupResult target = resolve_import(image_index, symbol_index, context, weak);
      uint64_t value = 0;
      if (!weak) {
        if (target.host) {
          throw LoaderError(context + ": TLS symbol '" + image.symbols()[symbol_index].name +
                            "' cannot be provided by the host in loader v0");
        }
        if (target.type != kSttTls) {
          throw LoaderError(context + ": TLS relocation references non-TLS symbol '" +
                            image.symbols()[symbol_index].name + "'");
        }
        value = target.st_value + add;
        if (type == kRAarch64TlsTprel64) {
          value += tls_offsets_[target.object_index];
        }
      } else {
        value = add;
      }
      write_guest_u64(image_index, offset, value, context);
      if (type == kRAarch64TlsDtprel64) {
        relocation_stats_.tls_dtprel++;
      } else {
        relocation_stats_.tls_tprel++;
      }
      return;
    }
    default:
      throw LoaderError(context + ": unsupported relocation type " + std::to_string(type));
  }
}

void LoadGroup::apply_rela_table(size_t image_index, uint64_t table_vaddr, uint64_t table_size,
                                 uint64_t entry_size, const char* table_name) {
  if (table_size == 0) return;
  if (entry_size != sizeof(Elf64Rela) || (table_size % entry_size) != 0) {
    throw LoaderError(images_[image_index].name() + " " + table_name +
                      ": invalid relocation table size or entry size");
  }
  const uint64_t entries = table_size / entry_size;
  for (uint64_t i = 0; i < entries; ++i) {
    const uint64_t address = table_vaddr + i * sizeof(Elf64Rela);
    const uint8_t* pointer = containers_[image_index].guest_pointer(address, sizeof(Elf64Rela));
    Elf64Rela entry{};
    std::memcpy(&entry, pointer, sizeof(entry));
    apply_rela_entry(image_index, entry.r_offset, entry.r_info, entry.r_addend, table_name, i);
  }
}

void LoadGroup::apply_relr(size_t image_index) {
  const DynamicTables& tables = images_[image_index].tables();
  if (tables.relr_size == 0) return;
  if (tables.relr_vaddr == 0 || tables.relr_size % 8 != 0) {
    throw LoaderError(images_[image_index].name() + " DT_RELR: invalid table");
  }
  const uint64_t count = tables.relr_size / 8;
  const GuestImage& image = images_[image_index];
  const uint64_t base = image.guest_base();
  auto relocate = [&](uint64_t guest_vaddr, uint64_t entry_index) {
    const std::string context = image.name() + " DT_RELR[" + std::to_string(entry_index) +
                                "] at guest " + hex(guest_vaddr);
    check_writable_target(image_index, guest_vaddr, 8, context);
    const uint64_t current = read_guest_u64(image_index, guest_vaddr, context);
    write_guest_u64(image_index, guest_vaddr, base + current, context);
    relocation_stats_.relr++;
  };
  uint64_t where = 0;
  for (uint64_t i = 0; i < count; ++i) {
    const uint8_t* pointer =
        containers_[image_index].guest_pointer(tables.relr_vaddr + i * 8, 8);
    const uint64_t entry = load_u64_le(pointer);
    if ((entry & 1U) == 0) {
      relocate(entry, i);
      if (entry > std::numeric_limits<uint64_t>::max() - 8) {
        throw LoaderError(image.name() + " DT_RELR: address overflows");
      }
      where = entry + 8;
    } else {
      if (where > std::numeric_limits<uint64_t>::max() - 63 * 8) {
        throw LoaderError(image.name() + " DT_RELR: bitmap range overflows");
      }
      for (unsigned bit = 0; bit < 63; ++bit) {
        if ((entry & (uint64_t(2) << bit)) != 0) {
          relocate(where + static_cast<uint64_t>(bit) * 8, i);
        }
      }
      where += 63 * 8;
    }
  }
}

void LoadGroup::apply_android_rela(size_t image_index) {
  const DynamicTables& tables = images_[image_index].tables();
  if (tables.android_rela_size == 0) return;
  const GuestImage& image = images_[image_index];
  const std::string context = image.name() + " DT_ANDROID_RELA";
  if (tables.android_rela_vaddr == 0 || tables.android_rela_size < 4) {
    throw LoaderError(context + ": invalid APS2 table");
  }
  if constexpr (sizeof(size_t) < sizeof(uint64_t)) {
    if (tables.android_rela_size > std::numeric_limits<size_t>::max()) {
      throw LoaderError(context + ": APS2 table is unreasonably large");
    }
  }
  const size_t table_size = static_cast<size_t>(tables.android_rela_size);
  const uint8_t* table = nullptr;
  try {
    table = containers_[image_index].guest_pointer(tables.android_rela_vaddr,
                                                   tables.android_rela_size);
  } catch (const LoaderError& error) {
    throw LoaderError(context + ": " + error.what());
  }
  // Validate the full stream before the first write.
  decode_aps2_relocations(table, table_size, context,
                          [](uint64_t, uint64_t, int64_t, uint64_t) {});
  decode_aps2_relocations(table, table_size, context,
                          [&](uint64_t offset, uint64_t info, int64_t addend,
                              uint64_t index) {
                            apply_rela_entry(image_index, offset, info, addend,
                                             "DT_ANDROID_RELA", index);
                            relocation_stats_.aps2++;
                          });
}

void LoadGroup::apply_relocations(size_t image_index) {
  const DynamicTables& tables = images_[image_index].tables();
  if ((tables.rela_size % sizeof(Elf64Rela)) != 0 ||
      (tables.jmprel_size % sizeof(Elf64Rela)) != 0) {
    throw LoaderError(images_[image_index].name() + ": relocation table is not a multiple of 24");
  }
  apply_rela_table(image_index, tables.rela_vaddr, tables.rela_size, sizeof(Elf64Rela),
                   "DT_RELA");
  apply_rela_table(image_index, tables.jmprel_vaddr, tables.jmprel_size, sizeof(Elf64Rela),
                   "DT_JMPREL");
  apply_relr(image_index);
  apply_android_rela(image_index);
}

void LoadGroup::collect_init_functions() {
  for (size_t image_index : init_order_) {
    const GuestImage& image = images_[image_index];
    const DynamicTables& tables = image.tables();
    if (tables.init_vaddr != 0) {
      uint64_t runtime = 0;
      try {
        runtime = containers_[image_index].guest_to_runtime(tables.init_vaddr, 1);
      } catch (const LoaderError&) {
        throw LoaderError(image.name() + ": DT_INIT address " +
                          hex(tables.init_vaddr) + " is outside the guest segments");
      }
      init_functions_.push_back(InitFunction{image.name(), runtime, false});
    }
    if (tables.init_array_vaddr != 0 && tables.init_array_size != 0) {
      if ((tables.init_array_size % 8) != 0) {
        throw LoaderError(image.name() + ": DT_INIT_ARRAYSZ is not a multiple of 8");
      }
      const uint64_t count = tables.init_array_size / 8;
      for (uint64_t i = 0; i < count; ++i) {
        const uint64_t guest_vaddr = tables.init_array_vaddr + i * 8;
        const uint64_t value = read_guest_u64(image_index, guest_vaddr,
                                              image.name() + " DT_INIT_ARRAY");
        if (value == 0 || value == std::numeric_limits<uint64_t>::max()) continue;
        // After relocations, init_array slots hold final runtime addresses.
        init_functions_.push_back(InitFunction{image.name(), value, true});
      }
    }
  }
}

void LoadGroup::complete_ifunc(size_t pending_index, uint64_t resolved_runtime_address) {
  if (pending_index >= pending_ifuncs_.size()) {
    throw LoaderError("loader: IFUNC index " + std::to_string(pending_index) +
                      " is out of range");
  }
  PendingIfunc& pending = pending_ifuncs_[pending_index];
  if (pending.completed) {
    throw LoaderError("loader: IFUNC at " + pending.object + " " +
                      hex(pending.target_guest_vaddr) + " is already completed");
  }
  const size_t image_index = index_of(pending.object);
  if (image_index == std::numeric_limits<size_t>::max()) {
    throw LoaderError("loader: IFUNC object '" + pending.object + "' is no longer loaded");
  }
  const std::string context = pending.object + " IRELATIVE at guest " +
                              hex(pending.target_guest_vaddr);
  write_guest_u64(image_index, pending.target_guest_vaddr, resolved_runtime_address, context);
  pending.completed = true;
}

}  // namespace peakarium::loader
