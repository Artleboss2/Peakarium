// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>

namespace peakarium::syscall {

struct SyscallImpl;

/// Configuration for the Linux-personality syscall layer.
///
/// `app_data_dir` is mounted at `/data/data/<package_name>` (writable) and
/// `guest_system_dir` at `/system` (read-only). Both host directories must
/// exist when the layer is constructed.
struct SyscallConfig {
    std::string package_name;
    std::string app_data_dir;
    std::string guest_system_dir;
};

/// Linux AArch64 syscall layer v0.
///
/// `handle()` takes the Linux syscall number (guest x8) and arguments
/// (guest x0..x5) and returns the result or `-errno` in guest x0, following
/// the Linux ABI. It never returns executable memory (no JIT) and never
/// fakes success: unsupported syscalls return `-ENOSYS` and are counted in
/// `unsupported_syscalls()`.
///
/// v0 limits (documented for the runtime integration):
/// - one guest thread of process state (signals, robust list, tid = pid);
///   futex wait queues and fd/memory tables are thread-safe;
/// - directory reads use a snapshot taken at openat(2) time;
/// - symlinks in guest mounts are never followed (EACCES/ELOOP);
/// - file-backed mmap maps host files (MAP_PRIVATE/MAP_SHARED) directly and
///   serves memfd as a private snapshot; shared memfd, MAP_FIXED,
///   MAP_FIXED_NOREPLACE and MAP_HUGETLB return -ENOSYS directly;
/// - mremap supports private anonymous mappings only (grow with
///   MREMAP_MAYMOVE, shrink in place); shared, file-backed, MREMAP_FIXED and
///   MREMAP_DONTUNMAP forms return -ENOSYS directly;
/// - readlinkat resolves only synthetic /proc/self/cwd and /proc/self/fd/<n>
///   links (open descriptors return their virtual paths); host symlinks
///   return -ENOSYS and existing non-symlinks return -EINVAL;
/// - sockets and real signal delivery are not implemented and return -ENOSYS
///   (counted when they reach the default dispatcher);
/// - guest pointers are host addresses in the runtime model; null and
///   overflow are rejected with -EFAULT, arbitrary bad pointers are not
///   probed.
class SyscallLayer {
public:
    explicit SyscallLayer(SyscallConfig config);
    ~SyscallLayer();

    SyscallLayer(SyscallLayer&&) noexcept;
    SyscallLayer& operator=(SyscallLayer&&) noexcept;
    SyscallLayer(const SyscallLayer&) = delete;
    SyscallLayer& operator=(const SyscallLayer&) = delete;

    std::int64_t handle(std::uint64_t number, const std::uint64_t args[6]);

    /// Number of calls per unsupported syscall number, in ascending order.
    std::map<std::uint64_t, std::uint64_t> unsupported_syscalls() const;
    std::uint64_t unsupported_total() const;

    /// Number of threads currently waiting in futex(2). Test/diagnostic hook.
    std::size_t futex_waiter_count() const;

private:
    std::unique_ptr<SyscallImpl> impl_;
};

}  // namespace peakarium::syscall
