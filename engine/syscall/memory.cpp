// SPDX-License-Identifier: GPL-2.0-or-later
// Guest memory syscalls: mmap, munmap, mprotect, mremap and brk.
//
// Guest allocations are ordinary host mappings managed by this layer. The
// layer never creates or returns executable memory: PROT_EXEC is refused and
// code pages stay in the signed containers mapped by dyld.

#include "internal.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <memory>
#include <sys/mman.h>
#include <utility>
#include <vector>

namespace peakarium::syscall {
namespace {

int host_anon_flag() {
#ifdef MAP_ANONYMOUS
    return MAP_ANONYMOUS;
#else
    return MAP_ANON;
#endif
}

int host_protection(std::uint64_t prot) {
    int value = PROT_NONE;
    if ((prot & linux_abi::kProtRead) != 0) value |= PROT_READ;
    if ((prot & linux_abi::kProtWrite) != 0) value |= PROT_WRITE;
    return value;
}

bool valid_guest_protection(std::uint64_t prot, std::int64_t& error) {
    if ((prot & linux_abi::kProtExec) != 0) {
        error = -linux_abi::kEperm;
        return false;
    }
    if ((prot & (linux_abi::kProtGrowsdown | linux_abi::kProtGrowsup)) != 0) {
        error = -linux_abi::kEinval;
        return false;
    }
    const std::uint64_t allowed = linux_abi::kProtNone | linux_abi::kProtRead |
                                  linux_abi::kProtWrite | linux_abi::kProtSem;
    if ((prot & ~allowed) != 0) {
        error = -linux_abi::kEinval;
        return false;
    }
    error = 0;
    return true;
}

// mprotect splits records at range edges. Merge adjacent records that became
// identical again so later whole-mapping calls (mremap, mprotect) see one
// contiguous mapping.
void merge_compatible_mappings(std::map<std::uint64_t, Mapping>& mappings) {
    auto iterator = mappings.begin();
    while (iterator != mappings.end()) {
        const auto next = std::next(iterator);
        if (next == mappings.end()) break;
        const Mapping& left = iterator->second;
        const Mapping& right = next->second;
        if (left.base + left.length == right.base && left.prot == right.prot &&
            left.shared == right.shared && left.anonymous == right.anonymous) {
            iterator->second.length += right.length;
            mappings.erase(next);
            continue;
        }
        ++iterator;
    }
}

}  // namespace

std::int64_t Impl::handle_memory(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysBrk) {
        const std::uint64_t requested = args[0];
        std::lock_guard<std::mutex> lock(mutex);
        if (brk_base == 0) {
            void* region = ::mmap(nullptr, static_cast<std::size_t>(kBrkSize),
                                  PROT_READ | PROT_WRITE, MAP_PRIVATE | host_anon_flag(), -1, 0);
            if (region == MAP_FAILED) return fail_host_errno(errno);
            brk_base = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(region));
            brk_limit = brk_base + kBrkSize;
            brk_current = brk_base;
        }
        if (requested == 0) return static_cast<std::int64_t>(brk_current);
        if (requested < brk_base || requested > brk_limit) {
            // Linux brk(2) returns the current break on failure, not -errno.
            return static_cast<std::int64_t>(brk_current);
        }
        brk_current = requested;
        return static_cast<std::int64_t>(brk_current);
    }

    if (number == linux_abi::kSysMmap) {
        const std::uint64_t length = args[1];
        const std::uint64_t prot = args[2];
        const std::uint64_t flags = args[3];
        const int fd = static_cast<int>(static_cast<std::int32_t>(args[4]));
        const std::uint64_t offset = args[5];

        if (length == 0) return -linux_abi::kEinval;
        std::int64_t prot_error = 0;
        if (!valid_guest_protection(prot, prot_error)) return prot_error;

        const std::uint64_t known_flags =
            linux_abi::kMapShared | linux_abi::kMapPrivate | linux_abi::kMapFixed |
            linux_abi::kMapAnonymous | linux_abi::kMapPopulate | linux_abi::kMapNonblock |
            linux_abi::kMapStack | linux_abi::kMapHugeTLB | linux_abi::kMapLocked |
            linux_abi::kMapNoreserve | linux_abi::kMapFixedNoreplace;
        if ((flags & ~known_flags) != 0) return -linux_abi::kEinval;
        if ((flags & (linux_abi::kMapFixed | linux_abi::kMapFixedNoreplace)) != 0) {
            // v0 never maps at a guest-chosen host address.
            return -linux_abi::kEnosys;
        }
        if ((flags & linux_abi::kMapHugeTLB) != 0) return -linux_abi::kEnosys;
        if ((flags & linux_abi::kMapShared) != 0 &&
            (flags & linux_abi::kMapPrivate) != 0) {
            return -linux_abi::kEinval;
        }
        if ((flags & (linux_abi::kMapShared | linux_abi::kMapPrivate)) == 0) {
            return -linux_abi::kEinval;
        }
        if (offset % page_size != 0) return -linux_abi::kEinval;
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            return -linux_abi::kEoverflow;
        }

        std::uint64_t rounded = 0;
        const std::int64_t aligned = align_up(length, page_size, rounded);
        if (aligned != 0) return aligned;

        const bool anonymous = (flags & linux_abi::kMapAnonymous) != 0;
        const bool shared = (flags & linux_abi::kMapShared) != 0;
        const int host_prot = host_protection(prot);
        std::shared_ptr<OpenFile> file;
        void* mapping = MAP_FAILED;

        if (anonymous) {
            const int host_flags = (shared ? MAP_SHARED : MAP_PRIVATE) | host_anon_flag();
            mapping = ::mmap(nullptr, static_cast<std::size_t>(rounded), host_prot,
                             host_flags, -1, 0);
        } else {
            {
                std::lock_guard<std::mutex> lock(mutex);
                const auto iterator = fds.find(fd);
                if (iterator == fds.end()) return -linux_abi::kEbadf;
                file = iterator->second;
            }
            if (!file) return -linux_abi::kEbadf;
            if (file->kind == OpenFile::Kind::Directory ||
                file->kind == OpenFile::Kind::Epoll) {
                return -linux_abi::kEnodev;
            }
            if (file->kind == OpenFile::Kind::Socket) return -linux_abi::kEperm;
            if (file->kind == OpenFile::Kind::HostFile) {
                if (file->host_fd < 0) return -linux_abi::kEbadf;
                const int host_flags = shared ? MAP_SHARED : MAP_PRIVATE;
                mapping = ::mmap(nullptr, static_cast<std::size_t>(rounded), host_prot,
                                 host_flags, file->host_fd,
                                 static_cast<off_t>(offset));
            } else {
                // Memfd: readable private mappings are served as a snapshot;
                // shared memfd mappings are not coherent with read/write yet.
                if (shared) return -linux_abi::kEnosys;
                mapping = ::mmap(nullptr, static_cast<std::size_t>(rounded),
                                 PROT_READ | PROT_WRITE, MAP_PRIVATE | host_anon_flag(),
                                 -1, 0);
                if (mapping != MAP_FAILED) {
                    std::lock_guard<std::mutex> lock(mutex);
                    const std::uint64_t start = offset;
                    if (start < file->mem_data.size()) {
                        const std::size_t available =
                            file->mem_data.size() - static_cast<std::size_t>(start);
                        const std::size_t take =
                            std::min<std::size_t>(available, static_cast<std::size_t>(rounded));
                        std::memcpy(mapping,
                                    file->mem_data.data() + static_cast<std::size_t>(start),
                                    take);
                    }
                }
                if (mapping != MAP_FAILED && host_prot != (PROT_READ | PROT_WRITE)) {
                    if (::mprotect(mapping, static_cast<std::size_t>(rounded), host_prot) != 0) {
                        const int error = errno;
                        ::munmap(mapping, static_cast<std::size_t>(rounded));
                        return fail_host_errno(error);
                    }
                }
            }
        }
        if (mapping == MAP_FAILED) return fail_host_errno(errno);
        const std::uint64_t base =
            static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(mapping));

        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& existing : mappings) {
            const std::uint64_t existing_end = existing.first + existing.second.length;
            const std::uint64_t new_end = base + rounded;
            if (base < existing_end && existing.first < new_end) {
                ::munmap(mapping, static_cast<std::size_t>(rounded));
                return -linux_abi::kEnomem;
            }
        }
        Mapping record;
        record.base = base;
        record.length = rounded;
        record.prot = prot & (linux_abi::kProtRead | linux_abi::kProtWrite);
        record.shared = shared;
        record.anonymous = anonymous;
        mappings[base] = record;
        return static_cast<std::int64_t>(base);
    }

    if (number == linux_abi::kSysMunmap) {
        const std::uint64_t address = args[0];
        const std::uint64_t length = args[1];
        if (length == 0) return -linux_abi::kEinval;
        if (address % page_size != 0) return -linux_abi::kEinval;
        std::uint64_t rounded = 0;
        const std::int64_t aligned = align_up(length, page_size, rounded);
        if (aligned != 0) return aligned;
        if (address + rounded < address) return -linux_abi::kEinval;
        const std::uint64_t start = address;
        const std::uint64_t end = address + rounded;

        std::lock_guard<std::mutex> lock(mutex);
        auto iterator = mappings.begin();
        while (iterator != mappings.end()) {
            const std::uint64_t base = iterator->first;
            const Mapping mapping = iterator->second;
            const std::uint64_t mapping_end = base + mapping.length;
            if (mapping_end <= start || base >= end) {
                ++iterator;
                continue;
            }
            const std::uint64_t overlap_start = std::max(base, start);
            const std::uint64_t overlap_end = std::min(mapping_end, end);
            if (::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(overlap_start)),
                         static_cast<std::size_t>(overlap_end - overlap_start)) != 0) {
                return fail_host_errno(errno);
            }
            iterator = mappings.erase(iterator);
            if (base < overlap_start) {
                Mapping left = mapping;
                left.length = overlap_start - base;
                mappings.emplace(base, left);
            }
            if (overlap_end < mapping_end) {
                Mapping right = mapping;
                right.base = overlap_end;
                right.length = mapping_end - overlap_end;
                mappings.emplace(overlap_end, right);
            }
        }
        return 0;
    }

    if (number == linux_abi::kSysMremap) {
        const std::uint64_t old_address = args[0];
        const std::uint64_t old_size = args[1];
        const std::uint64_t new_size = args[2];
        const std::uint64_t flags = args[3];
        if ((flags & ~(linux_abi::kMremapMaymove | linux_abi::kMremapFixed |
                       linux_abi::kMremapDontunmap)) != 0) {
            return -linux_abi::kEinval;
        }
        if ((flags & (linux_abi::kMremapFixed | linux_abi::kMremapDontunmap)) != 0) {
            return -linux_abi::kEnosys;
        }
        if (old_size == 0 || new_size == 0) return -linux_abi::kEinval;
        if (old_address % page_size != 0) return -linux_abi::kEinval;
        std::uint64_t old_rounded = 0;
        std::uint64_t new_rounded = 0;
        std::int64_t aligned = align_up(old_size, page_size, old_rounded);
        if (aligned != 0) return aligned;
        aligned = align_up(new_size, page_size, new_rounded);
        if (aligned != 0) return aligned;
        if (old_address + old_rounded < old_address) return -linux_abi::kEfault;

        std::lock_guard<std::mutex> lock(mutex);
        const auto iterator = mappings.find(old_address);
        if (iterator == mappings.end() || old_rounded > iterator->second.length) {
            return -linux_abi::kEfault;
        }
        const Mapping mapping = iterator->second;
        // v0 remaps only private anonymous mappings. Shared and file-backed
        // mappings keep their host backing semantics and are refused.
        if (!mapping.anonymous || mapping.shared) return -linux_abi::kEnosys;
        if (new_rounded == old_rounded) return static_cast<std::int64_t>(old_address);

        if (new_rounded < old_rounded) {
            const std::uint64_t tail_address = old_address + new_rounded;
            const std::uint64_t tail_length = old_rounded - new_rounded;
            if (::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(tail_address)),
                         static_cast<std::size_t>(tail_length)) != 0) {
                return fail_host_errno(errno);
            }
            mappings.erase(old_address);
            Mapping shrunk = mapping;
            shrunk.length = new_rounded;
            mappings[old_address] = shrunk;
            if (old_rounded < mapping.length) {
                Mapping tail = mapping;
                tail.base = old_address + old_rounded;
                tail.length = mapping.length - old_rounded;
                mappings[tail.base] = tail;
            }
            return static_cast<std::int64_t>(old_address);
        }

        if ((flags & linux_abi::kMremapMaymove) == 0) return -linux_abi::kEnomem;
        void* moved = ::mmap(nullptr, static_cast<std::size_t>(new_rounded),
                             PROT_READ | PROT_WRITE, MAP_PRIVATE | host_anon_flag(), -1, 0);
        if (moved == MAP_FAILED) return fail_host_errno(errno);
        const int target_prot = host_protection(mapping.prot);
        const bool old_readable = (mapping.prot & linux_abi::kProtRead) != 0;
        if (!old_readable &&
            ::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(old_address)),
                       static_cast<std::size_t>(old_rounded), PROT_READ) != 0) {
            const int error = errno;
            ::munmap(moved, static_cast<std::size_t>(new_rounded));
            return fail_host_errno(error);
        }
        std::memcpy(moved, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(old_address)),
                    static_cast<std::size_t>(old_rounded));
        if (::mprotect(moved, static_cast<std::size_t>(new_rounded), target_prot) != 0) {
            const int error = errno;
            if (!old_readable) {
                ::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(old_address)),
                           static_cast<std::size_t>(old_rounded), host_protection(mapping.prot));
            }
            ::munmap(moved, static_cast<std::size_t>(new_rounded));
            return fail_host_errno(error);
        }
        if (::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(old_address)),
                     static_cast<std::size_t>(old_rounded)) != 0) {
            const int error = errno;
            if (!old_readable) {
                ::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(old_address)),
                           static_cast<std::size_t>(old_rounded), host_protection(mapping.prot));
            }
            ::munmap(moved, static_cast<std::size_t>(new_rounded));
            return fail_host_errno(error);
        }
        mappings.erase(old_address);
        Mapping grown = mapping;
        grown.base = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(moved));
        grown.length = new_rounded;
        mappings[grown.base] = grown;
        if (old_rounded < mapping.length) {
            Mapping tail = mapping;
            tail.base = old_address + old_rounded;
            tail.length = mapping.length - old_rounded;
            mappings[tail.base] = tail;
        }
        return static_cast<std::int64_t>(grown.base);
    }

    if (number == linux_abi::kSysMprotect) {
        const std::uint64_t address = args[0];
        const std::uint64_t length = args[1];
        const std::uint64_t prot = args[2];
        if (length == 0) return -linux_abi::kEinval;
        if (address % page_size != 0) return -linux_abi::kEinval;
        std::int64_t prot_error = 0;
        if (!valid_guest_protection(prot, prot_error)) return prot_error;
        std::uint64_t rounded = 0;
        const std::int64_t aligned = align_up(length, page_size, rounded);
        if (aligned != 0) return aligned;
        if (address + rounded < address) return -linux_abi::kEnomem;
        const std::uint64_t start = address;
        const std::uint64_t end = address + rounded;
        const int new_host_prot = host_protection(prot);
        const std::uint64_t new_guest_prot = prot & (linux_abi::kProtRead | linux_abi::kProtWrite);

        std::lock_guard<std::mutex> lock(mutex);

        // Verify the whole range is covered before changing the host mappings.
        std::uint64_t cursor = start;
        while (cursor < end) {
            bool found = false;
            for (const auto& entry : mappings) {
                const std::uint64_t base = entry.first;
                const std::uint64_t mapping_end = base + entry.second.length;
                if (base <= cursor && cursor < mapping_end) {
                    cursor = std::min(end, mapping_end);
                    found = true;
                    break;
                }
            }
            if (!found) return -linux_abi::kEnomem;
        }

        std::vector<std::pair<std::uint64_t, Mapping>> overlap;
        for (const auto& entry : mappings) {
            const std::uint64_t base = entry.first;
            const std::uint64_t mapping_end = base + entry.second.length;
            if (mapping_end > start && base < end) overlap.emplace_back(base, entry.second);
        }
        for (const auto& item : overlap) {
            const std::uint64_t base = item.first;
            const Mapping mapping = item.second;
            const std::uint64_t mapping_end = base + mapping.length;
            const std::uint64_t overlap_start = std::max(base, start);
            const std::uint64_t overlap_end = std::min(mapping_end, end);
            if (::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(overlap_start)),
                           static_cast<std::size_t>(overlap_end - overlap_start),
                           new_host_prot) != 0) {
                const int error = errno;
                merge_compatible_mappings(mappings);
                return fail_host_errno(error);
            }
            mappings.erase(base);
            if (base < overlap_start) {
                Mapping left = mapping;
                left.length = overlap_start - base;
                mappings.emplace(base, left);
            }
            Mapping middle = mapping;
            middle.base = overlap_start;
            middle.length = overlap_end - overlap_start;
            middle.prot = new_guest_prot;
            mappings.emplace(overlap_start, middle);
            if (overlap_end < mapping_end) {
                Mapping right = mapping;
                right.base = overlap_end;
                right.length = mapping_end - overlap_end;
                mappings.emplace(overlap_end, right);
            }
        }
        merge_compatible_mappings(mappings);
        return 0;
    }

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
