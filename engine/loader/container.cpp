// SPDX-License-Identifier: GPL-2.0-or-later
#include "loader.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>

namespace peakarium::loader {
namespace {

constexpr uint32_t kMhMagic64 = 0xFEEDFACF;
constexpr uint32_t kCpuTypeArm64 = 0x0100000C;
constexpr uint32_t kMhDylib = 6;
constexpr uint32_t kLcSegment64 = 0x19;
constexpr uint32_t kLcBuildVersion = 0x32;
constexpr uint32_t kPlatformIos = 2;
constexpr size_t kContainerHeaderSize = 32;
constexpr size_t kGuestDescriptorSize = 32;
constexpr char kContainerMagic[8] = {'P', 'K', 'R', 'M', 'A', 'C', 'H', '1'};

std::string hex(uint64_t value) {
  char buffer[32];
  std::snprintf(buffer, sizeof buffer, "0x%llx", static_cast<unsigned long long>(value));
  return buffer;
}

uint32_t load_u32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t load_u64(const uint8_t* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) value |= static_cast<uint64_t>(p[i]) << (8 * i);
  return value;
}
void store_u64(uint8_t* p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(value >> (8 * i));
}

bool checked_add(uint64_t a, uint64_t b, uint64_t& out) {
  if (a > std::numeric_limits<uint64_t>::max() - b) return false;
  out = a + b;
  return true;
}

bool checked_align_up(uint64_t value, uint64_t alignment, uint64_t& out) {
  if (alignment == 0 || (value > std::numeric_limits<uint64_t>::max() - (alignment - 1))) {
    return false;
  }
  out = (value + alignment - 1) & ~(alignment - 1);
  return (out & (alignment - 1)) == 0;
}

uint32_t elf_flags_to_mach_prot(uint32_t flags) {
  uint32_t prot = 0;
  if ((flags & kElfPfR) != 0) prot |= kMachVmProtRead;
  if ((flags & kElfPfW) != 0) prot |= kMachVmProtWrite;
  if ((flags & kElfPfX) != 0) prot |= kMachVmProtExecute;
  return prot;
}

bool is_guest_name(const std::string& name, uint32_t& index) {
  constexpr const char* kPrefix = "__GUEST_";
  const size_t prefix_len = std::strlen(kPrefix);
  if (name.size() <= prefix_len || name.compare(0, prefix_len, kPrefix) != 0) return false;
  uint64_t value = 0;
  for (size_t i = prefix_len; i < name.size(); ++i) {
    const char c = name[i];
    if (c < '0' || c > '9') return false;
    value = value * 10 + static_cast<uint64_t>(c - '0');
    if (value > std::numeric_limits<uint32_t>::max()) return false;
  }
  index = static_cast<uint32_t>(value);
  return true;
}

std::string read_segname(const uint8_t* p) {
  size_t length = 0;
  while (length < 16 && p[length] != 0) ++length;
  return std::string(reinterpret_cast<const char*>(p), length);
}

}  // namespace

uint64_t ContainerImage::guest_base() const { return image_base_ + guest_bias_; }

uint64_t ContainerImage::syscall_slot_runtime() const {
  return image_base_ + syscall_slot_vmaddr_;
}

const SegmentInfo* ContainerImage::find_segment(const std::string& name) const {
  for (const SegmentInfo& segment : segments_) {
    if (segment.name == name) return &segment;
  }
  return nullptr;
}

uint64_t ContainerImage::syscall_slot_value() const {
  if (mapping_ == nullptr || !has_data_segment_) {
    throw LoaderError("container: syscall slot is not mapped");
  }
  const uint64_t offset = syscall_slot_vmaddr_;
  if (offset > size_ || size_ - offset < 8) {
    throw LoaderError("container: syscall slot lies outside the mapping");
  }
  return load_u64(mapping_ + offset);
}

uint64_t ContainerImage::fill_syscall_slot(uint64_t helper_runtime_address) {
  if (mapping_ == nullptr) throw LoaderError("container: no mapping");
  if (!has_data_segment_ ||
      syscall_slot_vmaddr_ < data_segment_.vmaddr ||
      syscall_slot_vmaddr_ > data_segment_.vmaddr + data_segment_.vmsize ||
      data_segment_.vmaddr + data_segment_.vmsize - syscall_slot_vmaddr_ < 8) {
    throw LoaderError("container: syscall slot is outside __PEAKARIUM_DATA");
  }
  if (syscall_slot_vmaddr_ > size_ || size_ - syscall_slot_vmaddr_ < 8) {
    throw LoaderError("container: syscall slot lies outside the mapping");
  }
  if ((data_segment_.initprot & kMachVmProtWrite) == 0 ||
      (data_segment_.maxprot & kMachVmProtWrite) == 0) {
    throw LoaderError("container: __PEAKARIUM_DATA is not writable");
  }
  store_u64(mapping_ + syscall_slot_vmaddr_, helper_runtime_address);
  return syscall_slot_runtime();
}

const GuestSegmentInfo* ContainerImage::guest_segment_for(uint64_t guest_vaddr,
                                                          uint64_t size) const {
  uint64_t end = 0;
  if (!checked_add(guest_vaddr, size, end)) return nullptr;
  for (const GuestSegmentInfo& guest : guests_) {
    const uint64_t seg_start = guest.guest_vaddr;
    const uint64_t seg_end = guest.guest_vaddr + guest.guest_memsz;
    if (guest_vaddr >= seg_start && end <= seg_end) return &guest;
  }
  return nullptr;
}

uint8_t* ContainerImage::guest_pointer(uint64_t guest_vaddr, uint64_t size) const {
  const GuestSegmentInfo* guest = guest_segment_for(guest_vaddr, size);
  if (guest == nullptr) {
    throw LoaderError("container: guest address " + hex(guest_vaddr) + " (+" + hex(size) +
                      ") is outside the guest segments");
  }
  uint64_t mapped_offset = 0;
  uint64_t end_offset = 0;
  if (!checked_add(kGuestBias, guest_vaddr, mapped_offset) ||
      !checked_add(mapped_offset, size, end_offset) || end_offset > size_) {
    throw LoaderError("container: guest address " + hex(guest_vaddr) +
                      " is not backed by the mapped container");
  }
  return mapping_ + mapped_offset;
}

uint64_t ContainerImage::guest_to_runtime(uint64_t guest_vaddr, uint64_t size) const {
  if (guest_segment_for(guest_vaddr, size) == nullptr) {
    throw LoaderError("container: guest address " + hex(guest_vaddr) + " (+" + hex(size) +
                      ") is outside the guest segments");
  }
  return guest_base() + guest_vaddr;
}

bool ContainerImage::guest_range_is_writable_data(uint64_t guest_vaddr, uint64_t size) const {
  const GuestSegmentInfo* guest = guest_segment_for(guest_vaddr, size);
  if (guest == nullptr) return false;
  // A relocation target must be writable and must never be executable.
  return (guest->elf_flags & kElfPfW) != 0 && (guest->elf_flags & kElfPfX) == 0;
}

uint64_t ContainerImage::runtime_for_segment_vmaddr(uint64_t vmaddr, uint64_t size) const {
  for (const SegmentInfo& segment : segments_) {
    if (vmaddr >= segment.vmaddr && vmaddr <= segment.vmaddr + segment.vmsize &&
        segment.vmaddr + segment.vmsize - vmaddr >= size) {
      return image_base_ + vmaddr;
    }
  }
  throw LoaderError("container: container address " + hex(vmaddr) + " (+" + hex(size) +
                    ") is outside the mapped segments");
}

ContainerImage ContainerImage::parse(uint8_t* mapping, size_t size, uint64_t image_base) {
  if (mapping == nullptr) throw LoaderError("container: null mapping");
  if (size < 32) throw LoaderError("container: truncated Mach-O header");
  auto fail = [](const std::string& message) -> void {
    throw LoaderError("container: " + message);
  };

  const uint32_t magic = load_u32(mapping);
  const uint32_t cputype = load_u32(mapping + 4);
  const uint32_t filetype = load_u32(mapping + 12);
  const uint32_t ncmds = load_u32(mapping + 16);
  const uint32_t sizeofcmds = load_u32(mapping + 20);
  if (magic != kMhMagic64) fail("not a 64-bit Mach-O file");
  if (cputype != kCpuTypeArm64) fail("not an arm64 Mach-O file");
  if (filetype != kMhDylib) fail("Mach-O file is not a dylib");
  if (ncmds == 0 || ncmds > 4096) fail("invalid load command count");
  uint64_t commands_end = 0;
  if (!checked_add(32, sizeofcmds, commands_end) || commands_end > size) {
    fail("load commands exceed the container mapping");
  }

  ContainerImage image;
  image.mapping_ = mapping;
  image.size_ = size;
  image.image_base_ = image_base;

  bool has_build_version = false;
  uint64_t offset = 32;
  for (uint32_t i = 0; i < ncmds; ++i) {
    if (offset + 8 > commands_end) fail("load command exceeds the header");
    const uint32_t cmd = load_u32(mapping + offset);
    const uint32_t cmdsize = load_u32(mapping + offset + 4);
    if (cmdsize < 8 || cmdsize % 8 != 0 || offset + cmdsize > commands_end) {
      fail("malformed load command size");
    }
    if (cmd == kLcSegment64) {
      if (cmdsize < 72) fail("truncated LC_SEGMENT_64");
      SegmentInfo segment;
      segment.name = read_segname(mapping + offset + 8);
      segment.vmaddr = load_u64(mapping + offset + 24);
      segment.vmsize = load_u64(mapping + offset + 32);
      segment.fileoff = load_u64(mapping + offset + 40);
      segment.filesize = load_u64(mapping + offset + 48);
      segment.maxprot = load_u32(mapping + offset + 56);
      segment.initprot = load_u32(mapping + offset + 60);
      if (segment.name.empty()) fail("segment without a name");
      if (segment.maxprot > 7 || segment.initprot > 7) fail("invalid segment protection");
      if ((segment.maxprot & (kMachVmProtWrite | kMachVmProtExecute)) ==
              (kMachVmProtWrite | kMachVmProtExecute) ||
          (segment.initprot & (kMachVmProtWrite | kMachVmProtExecute)) ==
              (kMachVmProtWrite | kMachVmProtExecute)) {
        fail("segment " + segment.name + " is writable and executable");
      }
      if ((segment.initprot & ~segment.maxprot) != 0) {
        fail("segment " + segment.name + " initprot exceeds maxprot");
      }
      if (segment.vmaddr != segment.fileoff) {
        fail("segment " + segment.name + " has vmaddr != fileoff");
      }
      if ((segment.vmaddr % kContainerPage) != 0 || (segment.vmsize % kContainerPage) != 0 ||
          (segment.fileoff % kContainerPage) != 0 ||
          (segment.filesize % kContainerPage) != 0) {
        fail("segment " + segment.name + " is not aligned to 16 KiB pages");
      }
      if (segment.filesize == 0 || segment.vmsize < segment.filesize) {
        fail("segment " + segment.name + " has an invalid size");
      }
      uint64_t seg_end = 0;
      if (!checked_add(segment.fileoff, segment.filesize, seg_end) || seg_end > size) {
        fail("segment " + segment.name + " lies outside the mapping");
      }
      for (const SegmentInfo& other : image.segments_) {
        if (other.name == segment.name) fail("duplicate segment " + segment.name);
        const uint64_t other_end = other.fileoff + other.filesize;
        if (segment.fileoff < other_end && other.fileoff < seg_end) {
          fail("segment " + segment.name + " overlaps segment " + other.name);
        }
      }
      uint32_t guest_index = 0;
      const bool guest = is_guest_name(segment.name, guest_index);
      const bool known = guest || segment.name == "__TEXT" ||
                         segment.name == "__PEAKARIUM_TEXT" ||
                         segment.name == "__PEAKARIUM_DATA" || segment.name == "__LINKEDIT";
      if (!known) fail("unknown segment " + segment.name);
      if (guest) {
        const uint64_t expected_index = image.guests_.size();
        if (guest_index != expected_index) {
          fail("guest segments must be named __GUEST_0..__GUEST_n in order");
        }
        GuestSegmentInfo placeholder;
        placeholder.container_vmsize = segment.vmsize;
        placeholder.container_filesize = segment.filesize;
        image.guests_.push_back(placeholder);
      }
      if (segment.name == "__PEAKARIUM_DATA") {
        image.data_segment_ = segment;
        image.has_data_segment_ = true;
      }
      image.segments_.push_back(segment);
    } else if (cmd == kLcBuildVersion) {
      if (cmdsize < 24) fail("truncated LC_BUILD_VERSION");
      const uint32_t platform = load_u32(mapping + offset + 8);
      if (platform != kPlatformIos) fail("Mach-O file is not built for iOS");
      has_build_version = true;
    }
    offset += cmdsize;
  }
  if (offset != commands_end) fail("load command sizes do not match sizeofcmds");
  if (!has_build_version) fail("missing LC_BUILD_VERSION");
  if (image.find_segment("__TEXT") == nullptr) fail("missing __TEXT");
  if (!image.has_data_segment_) fail("missing __PEAKARIUM_DATA");
  if (image.find_segment("__LINKEDIT") == nullptr) fail("missing __LINKEDIT");
  if (image.guests_.empty()) fail("container has no __GUEST_n segments");
  const SegmentInfo* text = image.find_segment("__TEXT");
  if ((text->initprot & (kMachVmProtRead | kMachVmProtExecute)) !=
          (kMachVmProtRead | kMachVmProtExecute) ||
      (text->initprot & kMachVmProtWrite) != 0) {
    fail("__TEXT must be r-x");
  }
  const SegmentInfo& data = image.data_segment_;
  if ((data.initprot & (kMachVmProtRead | kMachVmProtWrite)) !=
          (kMachVmProtRead | kMachVmProtWrite) ||
      (data.maxprot & (kMachVmProtRead | kMachVmProtWrite)) !=
          (kMachVmProtRead | kMachVmProtWrite)) {
    fail("__PEAKARIUM_DATA must be rw");
  }
  if (const SegmentInfo* peak_text = image.find_segment("__PEAKARIUM_TEXT")) {
    if ((peak_text->initprot & (kMachVmProtRead | kMachVmProtExecute)) !=
            (kMachVmProtRead | kMachVmProtExecute) ||
        (peak_text->initprot & kMachVmProtWrite) != 0) {
      fail("__PEAKARIUM_TEXT must be r-x");
    }
  }
  const SegmentInfo* linkedit = image.find_segment("__LINKEDIT");
  if ((linkedit->initprot & kMachVmProtWrite) != 0) fail("__LINKEDIT must not be writable");

  const uint64_t guest_count = image.guests_.size();
  const uint64_t metadata_capacity = data.filesize;
  uint64_t minimum_metadata = 0;
  if (!checked_add(kContainerHeaderSize, guest_count * kGuestDescriptorSize,
                   minimum_metadata) ||
      !checked_align_up(minimum_metadata, 8, minimum_metadata) ||
      !checked_add(minimum_metadata, 8, minimum_metadata)) {
    fail("container metadata size overflows");
  }
  if (minimum_metadata > metadata_capacity || minimum_metadata > data.vmsize) {
    fail("__PEAKARIUM_DATA is too small for its metadata");
  }
  const uint8_t* meta = mapping + data.vmaddr;
  if (std::memcmp(meta, kContainerMagic, 8) != 0) fail("PKRMACH1 metadata magic is missing");
  const uint32_t version = load_u32(meta + 8);
  const uint32_t count = load_u32(meta + 12);
  const uint64_t bias = load_u64(meta + 16);
  const uint64_t slot = load_u64(meta + 24);
  if (version != 1) fail("unsupported container metadata version " + std::to_string(version));
  if (count != guest_count) fail("guest descriptor count does not match __GUEST_n segments");
  if (bias != kGuestBias) fail("unexpected guest bias " + hex(bias));
  uint64_t expected_slot_offset = 0;
  if (!checked_align_up(kContainerHeaderSize + guest_count * kGuestDescriptorSize, 8,
                        expected_slot_offset)) {
    fail("syscall slot offset overflows");
  }
  const uint64_t expected_slot = data.vmaddr + expected_slot_offset;
  if (slot != expected_slot) {
    fail("syscall slot address " + hex(slot) + " does not match expected " +
         hex(expected_slot));
  }
  if ((slot % 8) != 0) fail("syscall slot is not 8-byte aligned");
  if (slot < data.vmaddr || slot > data.vmaddr + data.vmsize ||
      data.vmaddr + data.vmsize - slot < 8) {
    fail("syscall slot lies outside __PEAKARIUM_DATA");
  }
  image.guest_bias_ = bias;
  image.syscall_slot_vmaddr_ = slot;

  uint64_t previous_guest_end = 0;
  uint64_t previous_container_end = 0;
  for (uint64_t i = 0; i < guest_count; ++i) {
    const uint8_t* descriptor = meta + kContainerHeaderSize + i * kGuestDescriptorSize;
    const uint64_t guest_vaddr = load_u64(descriptor);
    const uint64_t guest_memsz = load_u64(descriptor + 8);
    const uint32_t elf_flags = load_u32(descriptor + 16);
    const uint32_t reserved = load_u32(descriptor + 20);
    const uint64_t container_vmaddr = load_u64(descriptor + 24);
    if (reserved != 0) fail("guest descriptor " + std::to_string(i) + " has a non-zero reserved field");
    if (guest_memsz == 0) fail("guest descriptor " + std::to_string(i) + " has zero memory size");
    if ((elf_flags & ~(kElfPfX | kElfPfW | kElfPfR)) != 0 || elf_flags == 0) {
      fail("guest descriptor " + std::to_string(i) + " has invalid ELF flags");
    }
    uint64_t guest_end = 0;
    if (!checked_add(guest_vaddr, guest_memsz, guest_end)) {
      fail("guest descriptor " + std::to_string(i) + " overflows");
    }
    const uint64_t expected_base = kGuestBias + (guest_vaddr & ~(kContainerPage - 1));
    if (container_vmaddr != expected_base) {
      fail("guest descriptor " + std::to_string(i) + " has an unexpected container address");
    }
    if (i != 0 && guest_vaddr < previous_guest_end) {
      fail("guest descriptors are not ascending and non-overlapping");
    }
    if (i != 0 && container_vmaddr < previous_container_end) {
      fail("guest container segments overlap after 16 KiB alignment");
    }
    const std::string segment_name = "__GUEST_" + std::to_string(i);
    const SegmentInfo* segment = image.find_segment(segment_name);
    if (segment == nullptr) fail("missing segment " + segment_name);
    if (segment->vmaddr != container_vmaddr) {
      fail(segment_name + " vmaddr does not match its descriptor");
    }
    const uint64_t page_offset = guest_vaddr & (kContainerPage - 1);
    uint64_t needed_span = 0;
    if (!checked_add(page_offset, guest_memsz, needed_span) ||
        !checked_align_up(needed_span, kContainerPage, needed_span)) {
      fail(segment_name + " size overflows");
    }
    if (needed_span > segment->vmsize) {
      fail(segment_name + " vmsize is smaller than its guest descriptor requires");
    }
    uint64_t mapped_end = 0;
    if (!checked_add(kGuestBias, guest_end, mapped_end) || mapped_end > size) {
      fail(segment_name + " guest memory is not backed by the mapping");
    }
    const uint32_t expected_prot = elf_flags_to_mach_prot(elf_flags);
    if (segment->initprot != expected_prot || segment->maxprot != expected_prot) {
      fail(segment_name + " protections do not match its ELF flags");
    }
    GuestSegmentInfo& info = image.guests_[static_cast<size_t>(i)];
    info.guest_vaddr = guest_vaddr;
    info.guest_memsz = guest_memsz;
    info.container_vmaddr = container_vmaddr;
    info.elf_flags = elf_flags;
    previous_guest_end = guest_end;
    previous_container_end = container_vmaddr + segment->vmsize;
  }
  return image;
}

void ThreadBlock::initialize(uint8_t* block, size_t size) {
  if (block == nullptr) throw LoaderError("thread block: null storage");
  if (size < kSize) throw LoaderError("thread block: storage is smaller than 1024 bytes");
  if ((reinterpret_cast<uintptr_t>(block) % 16) != 0) {
    throw LoaderError("thread block: storage is not 16-byte aligned");
  }
  std::memset(block, 0, kSize);
  const uint64_t top = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(block)) + kSize;
  store_u64(block + kSaveTopOffset, top);
}

uint64_t ThreadBlock::guest_tp(const uint8_t* block) { return load_u64(block + kTpOffset); }
void ThreadBlock::set_guest_tp(uint8_t* block, uint64_t value) {
  store_u64(block + kTpOffset, value);
}
uint64_t ThreadBlock::guest_x18(const uint8_t* block) { return load_u64(block + kX18Offset); }
void ThreadBlock::set_guest_x18(uint8_t* block, uint64_t value) {
  store_u64(block + kX18Offset, value);
}
uint64_t ThreadBlock::save_stack_top(const uint8_t* block) {
  return load_u64(block + kSaveTopOffset);
}
void ThreadBlock::set_save_stack_top(uint8_t* block, uint64_t value) {
  store_u64(block + kSaveTopOffset, value);
}

}  // namespace peakarium::loader
