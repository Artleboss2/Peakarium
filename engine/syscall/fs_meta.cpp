// SPDX-License-Identifier: GPL-2.0-or-later
// Filesystem metadata and lifecycle syscalls: pipes, working directory,
// links and nodes, statfs, truncation/fallocate, ownership/mode/time
// metadata, flock, umask and sync operations.

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/vfs.h>
#elif defined(__APPLE__)
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif
#include <time.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace peakarium::syscall {
namespace {

constexpr std::uint32_t kPermissionBits = 07777U;
constexpr std::uint32_t kUidUnchanged = 0xffffffffU;

bool is_uid_unchanged(std::uint32_t value) { return value == kUidUnchanged; }

mode_t permission_mode(std::uint64_t raw) {
    return static_cast<mode_t>(static_cast<std::uint32_t>(raw) & kPermissionBits);
}

std::int64_t read_path(std::uint64_t address, std::string& out) {
    return read_guest_cstring(address, out);
}

std::int64_t realtime_now(linux_abi::LinuxTimespec& out) {
    return current_timespec(linux_abi::kClockRealtime, out);
}

void clear_mem_special_bits_locked(OpenFile& file) {
    if (::geteuid() != 0) {
        file.mem_mode &= ~(linux_abi::kSIsuid | linux_abi::kSIsgid);
    }
}

void touch_mem_times_locked(OpenFile& file, bool atime, bool mtime, bool ctime) {
    linux_abi::LinuxTimespec now{};
    if (realtime_now(now) != 0) return;
    if (atime) {
        file.mem_atime_sec = now.tv_sec;
        file.mem_atime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
    }
    if (mtime) {
        file.mem_mtime_sec = now.tv_sec;
        file.mem_mtime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
    }
    if (ctime) {
        file.mem_ctime_sec = now.tv_sec;
        file.mem_ctime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
    }
}

// ---------------------------------------------------------------------------
// Host statfs translation.

std::int64_t map_statfs_flags(long host_flags) {
    (void)host_flags;
    std::int64_t flags = 0;
#if defined(__APPLE__)
    // Darwin exposes MNT_* mount flags; map the portable subset to the
    // Linux ST_* guest values (the numeric values differ between hosts).
#ifdef MNT_RDONLY
    if ((host_flags & MNT_RDONLY) != 0) flags |= linux_abi::kStRdonly;
#endif
#ifdef MNT_NOSUID
    if ((host_flags & MNT_NOSUID) != 0) flags |= linux_abi::kStNosuid;
#endif
#ifdef MNT_NODEV
    if ((host_flags & MNT_NODEV) != 0) flags |= linux_abi::kStNodev;
#endif
#ifdef MNT_NOEXEC
    if ((host_flags & MNT_NOEXEC) != 0) flags |= linux_abi::kStNoexec;
#endif
#ifdef MNT_SYNCHRONOUS
    if ((host_flags & MNT_SYNCHRONOUS) != 0) flags |= linux_abi::kStSynchronous;
#endif
#ifdef MNT_NOATIME
    if ((host_flags & MNT_NOATIME) != 0) flags |= linux_abi::kStNoatime;
#endif
#else
#ifdef ST_RDONLY
    if ((host_flags & ST_RDONLY) != 0) flags |= linux_abi::kStRdonly;
#endif
#ifdef ST_NOSUID
    if ((host_flags & ST_NOSUID) != 0) flags |= linux_abi::kStNosuid;
#endif
#ifdef ST_NODEV
    if ((host_flags & ST_NODEV) != 0) flags |= linux_abi::kStNodev;
#endif
#ifdef ST_NOEXEC
    if ((host_flags & ST_NOEXEC) != 0) flags |= linux_abi::kStNoexec;
#endif
#ifdef ST_SYNCHRONOUS
    if ((host_flags & ST_SYNCHRONOUS) != 0) flags |= linux_abi::kStSynchronous;
#endif
#ifdef ST_MANDLOCK
    if ((host_flags & ST_MANDLOCK) != 0) flags |= linux_abi::kStMandlock;
#endif
#ifdef ST_WRITE
    if ((host_flags & ST_WRITE) != 0) flags |= linux_abi::kStWrite;
#endif
#ifdef ST_APPEND
    if ((host_flags & ST_APPEND) != 0) flags |= linux_abi::kStAppend;
#endif
#ifdef ST_IMMUTABLE
    if ((host_flags & ST_IMMUTABLE) != 0) flags |= linux_abi::kStImmutable;
#endif
#ifdef ST_NOATIME
    if ((host_flags & ST_NOATIME) != 0) flags |= linux_abi::kStNoatime;
#endif
#ifdef ST_NODIRATIME
    if ((host_flags & ST_NODIRATIME) != 0) flags |= linux_abi::kStNodiratime;
#endif
#ifdef ST_RELATIME
    if ((host_flags & ST_RELATIME) != 0) flags |= linux_abi::kStRelatime;
#endif
#endif
    return flags;
}

#if defined(__linux__) || defined(__APPLE__)
std::int64_t fill_statfs_from_host(const struct statfs& host, linux_abi::LinuxStatfs& out) {
    static_assert(sizeof(host.f_fsid) == sizeof(out.f_fsid));
    std::memset(&out, 0, sizeof(out));
    out.f_type = static_cast<std::int64_t>(host.f_type);
    out.f_bsize = static_cast<std::int64_t>(host.f_bsize);
    out.f_blocks = static_cast<std::int64_t>(host.f_blocks);
    out.f_bfree = static_cast<std::int64_t>(host.f_bfree);
    out.f_bavail = static_cast<std::int64_t>(host.f_bavail);
    out.f_files = static_cast<std::int64_t>(host.f_files);
    out.f_ffree = static_cast<std::int64_t>(host.f_ffree);
    std::memcpy(&out.f_fsid, &host.f_fsid, sizeof(out.f_fsid));
#if defined(__linux__)
    out.f_namelen = static_cast<std::int64_t>(host.f_namelen);
    out.f_frsize = static_cast<std::int64_t>(host.f_frsize);
#else
    out.f_namelen = 255;
    out.f_frsize = static_cast<std::int64_t>(host.f_bsize);
#endif
    out.f_flags = map_statfs_flags(static_cast<long>(host.f_flags));
    return 0;
}

std::int64_t host_statfs_path(const std::filesystem::path& path,
                              linux_abi::LinuxStatfs& out) {
    struct statfs host {};
    if (::statfs(path.string().c_str(), &host) != 0) return fail_host_errno(errno);
    return fill_statfs_from_host(host, out);
}

std::int64_t host_fstatfs_fd(int fd, linux_abi::LinuxStatfs& out) {
    struct statfs host {};
    if (::fstatfs(fd, &host) != 0) return fail_host_errno(errno);
    return fill_statfs_from_host(host, out);
}
#endif

std::int64_t synthetic_statfs(Impl& impl, bool memfd_like, linux_abi::LinuxStatfs& out) {
#if defined(__linux__) || defined(__APPLE__)
    std::int64_t error = host_statfs_path(impl.app_data_root, out);
    if (error != 0) return error;
#else
    std::memset(&out, 0, sizeof(out));
    out.f_bsize = static_cast<std::int64_t>(impl.page_size);
    out.f_frsize = static_cast<std::int64_t>(impl.page_size);
    out.f_namelen = 255;
#endif
    if (memfd_like) {
        // Memfd storage is an anonymous tmpfs-like object. Capacity values
        // come from the app data backing filesystem; type and identity are
        // synthetic.
        out.f_type = linux_abi::kTmpfsMagic;
        out.f_fsid.val[0] = 0;
        out.f_fsid.val[1] = 0;
        out.f_namelen = 255;
        out.f_flags = 0;
    }
    return 0;
}

void epoll_statfs(Impl& impl, linux_abi::LinuxStatfs& out) {
    std::memset(&out, 0, sizeof(out));
    out.f_type = linux_abi::kAnonInodeMagic;
    out.f_bsize = static_cast<std::int64_t>(impl.page_size);
    out.f_frsize = static_cast<std::int64_t>(impl.page_size);
    out.f_namelen = 255;
}

// ---------------------------------------------------------------------------
// Mode, ownership and timestamp helpers.

std::int64_t chmod_open_file(Impl& impl, OpenFile& file, std::uint32_t raw_mode) {
    const mode_t mode = permission_mode(raw_mode);
    switch (file.kind) {
        case OpenFile::Kind::HostFile:
            if (file.read_only || file.device_node) return -linux_abi::kErofs;
            if (::fchmod(file.host_fd, mode) != 0) return fail_host_errno(errno);
            return 0;
        case OpenFile::Kind::Socket:
            if (::fchmod(file.host_fd, mode) != 0) return fail_host_errno(errno);
            return 0;
        case OpenFile::Kind::Directory:
            if (file.read_only || file.host_path.empty()) return -linux_abi::kErofs;
            if (::chmod(file.host_path.string().c_str(), mode) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        case OpenFile::Kind::Memfd: {
            std::lock_guard<std::mutex> lock(impl.mutex);
            file.mem_mode = (file.mem_mode & linux_abi::kSIfmt) |
                            static_cast<std::uint32_t>(mode);
            touch_mem_times_locked(file, false, false, true);
            return 0;
        }
        case OpenFile::Kind::Epoll:
            return -linux_abi::kEopnotsupp;
    }
    return -linux_abi::kEinval;
}

std::int64_t chown_open_file(Impl& impl, OpenFile& file, std::uint32_t owner,
                             std::uint32_t group) {
    const bool change_uid = !is_uid_unchanged(owner);
    const bool change_gid = !is_uid_unchanged(group);
    const uid_t host_uid = change_uid ? static_cast<uid_t>(owner) : static_cast<uid_t>(-1);
    const gid_t host_gid = change_gid ? static_cast<gid_t>(group) : static_cast<gid_t>(-1);
    switch (file.kind) {
        case OpenFile::Kind::HostFile:
            if (file.read_only || file.device_node) return -linux_abi::kErofs;
            if (::fchown(file.host_fd, host_uid, host_gid) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        case OpenFile::Kind::Socket:
            if (::fchown(file.host_fd, host_uid, host_gid) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        case OpenFile::Kind::Directory:
            if (file.read_only || file.host_path.empty()) return -linux_abi::kErofs;
            if (::chown(file.host_path.string().c_str(), host_uid, host_gid) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        case OpenFile::Kind::Memfd: {
            std::lock_guard<std::mutex> lock(impl.mutex);
            if (::geteuid() != 0) {
                if (change_uid && owner != static_cast<std::uint32_t>(::geteuid())) {
                    return -linux_abi::kEperm;
                }
                if (change_gid && group != static_cast<std::uint32_t>(::getegid())) {
                    return -linux_abi::kEperm;
                }
            }
            if (change_uid) file.mem_uid = owner;
            if (change_gid) file.mem_gid = group;
            if (change_uid || change_gid) clear_mem_special_bits_locked(file);
            touch_mem_times_locked(file, false, false, true);
            return 0;
        }
        case OpenFile::Kind::Epoll:
            return -linux_abi::kEopnotsupp;
    }
    return -linux_abi::kEinval;
}

void times_from_stat(const struct stat& host, linux_abi::LinuxTimespec& atime,
                     linux_abi::LinuxTimespec& mtime) {
#if defined(__APPLE__)
    atime.tv_sec = static_cast<std::int64_t>(host.st_atimespec.tv_sec);
    atime.tv_nsec = static_cast<std::int64_t>(host.st_atimespec.tv_nsec);
    mtime.tv_sec = static_cast<std::int64_t>(host.st_mtimespec.tv_sec);
    mtime.tv_nsec = static_cast<std::int64_t>(host.st_mtimespec.tv_nsec);
#else
    atime.tv_sec = static_cast<std::int64_t>(host.st_atim.tv_sec);
    atime.tv_nsec = static_cast<std::int64_t>(host.st_atim.tv_nsec);
    mtime.tv_sec = static_cast<std::int64_t>(host.st_mtim.tv_sec);
    mtime.tv_nsec = static_cast<std::int64_t>(host.st_mtim.tv_nsec);
#endif
}

struct UtimeRequest {
    bool now = true;
    linux_abi::LinuxTimespec times[2]{};
};

bool valid_utime_nsec(std::int64_t nsec) {
    return (nsec >= 0 && nsec < 1000000000LL) || nsec == linux_abi::kUtimeNow ||
           nsec == linux_abi::kUtimeOmit;
}

std::int64_t read_utime_request(std::uint64_t address, UtimeRequest& out) {
    if (address == 0) {
        out.now = true;
        return 0;
    }
    out.now = false;
    std::int64_t error =
        read_guest_bytes(address, out.times,
                         sizeof(linux_abi::LinuxTimespec) * 2);
    if (error != 0) return error;
    for (const auto& time : out.times) {
        if (!valid_utime_nsec(time.tv_nsec)) return -linux_abi::kEinval;
    }
    return 0;
}

struct ResolvedUtime {
    linux_abi::LinuxTimespec atime{};
    linux_abi::LinuxTimespec mtime{};
    bool changed = false;
};

std::int64_t resolve_utime_request(const UtimeRequest& request,
                                   const linux_abi::LinuxTimespec& existing_atime,
                                   const linux_abi::LinuxTimespec& existing_mtime,
                                   ResolvedUtime& out) {
    out.atime = existing_atime;
    out.mtime = existing_mtime;
    out.changed = false;
    linux_abi::LinuxTimespec now{};
    bool have_now = false;
    const auto get_now = [&]() -> std::int64_t {
        if (have_now) return 0;
        const std::int64_t error = realtime_now(now);
        if (error != 0) return error;
        have_now = true;
        return 0;
    };
    auto resolve_one = [&](const linux_abi::LinuxTimespec& requested,
                           linux_abi::LinuxTimespec& result) -> std::int64_t {
        if (requested.tv_nsec == linux_abi::kUtimeOmit) return 0;
        if (requested.tv_nsec == linux_abi::kUtimeNow) {
            const std::int64_t error = get_now();
            if (error != 0) return error;
            result = now;
            out.changed = true;
            return 0;
        }
        result = requested;
        out.changed = true;
        return 0;
    };
    if (request.now) {
        const std::int64_t error = get_now();
        if (error != 0) return error;
        out.atime = now;
        out.mtime = now;
        out.changed = true;
        return 0;
    }
    std::int64_t error = resolve_one(request.times[0], out.atime);
    if (error != 0) return error;
    error = resolve_one(request.times[1], out.mtime);
    if (error != 0) return error;
    return 0;
}

void host_timespec(const linux_abi::LinuxTimespec& time, struct timespec& out) {
    out.tv_sec = static_cast<time_t>(time.tv_sec);
    out.tv_nsec = static_cast<long>(time.tv_nsec);
}

std::int64_t utimens_open_file(Impl& impl, OpenFile& file, const UtimeRequest& request) {
    switch (file.kind) {
        case OpenFile::Kind::HostFile: {
            if (file.read_only || file.device_node) return -linux_abi::kErofs;
            if (file.host_fd < 0) return -linux_abi::kEbadf;
            struct stat host {};
            if (::fstat(file.host_fd, &host) != 0) return fail_host_errno(errno);
            linux_abi::LinuxTimespec existing_atime{};
            linux_abi::LinuxTimespec existing_mtime{};
            times_from_stat(host, existing_atime, existing_mtime);
            ResolvedUtime resolved{};
            const std::int64_t error =
                resolve_utime_request(request, existing_atime, existing_mtime, resolved);
            if (error != 0) return error;
            if (!resolved.changed) return 0;
            struct timespec host_times[2] {};
            host_timespec(resolved.atime, host_times[0]);
            host_timespec(resolved.mtime, host_times[1]);
            if (::futimens(file.host_fd, host_times) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        }
        case OpenFile::Kind::Socket:
            // Linux accepts futimens on a socket and leaves no observable
            // guest timestamp fields; match that without touching host data.
            return 0;
        case OpenFile::Kind::Directory: {
            if (file.read_only || file.host_path.empty()) return -linux_abi::kErofs;
            struct stat host {};
            const std::string native = file.host_path.string();
            if (::stat(native.c_str(), &host) != 0) return fail_host_errno(errno);
            linux_abi::LinuxTimespec existing_atime{};
            linux_abi::LinuxTimespec existing_mtime{};
            times_from_stat(host, existing_atime, existing_mtime);
            ResolvedUtime resolved{};
            const std::int64_t error =
                resolve_utime_request(request, existing_atime, existing_mtime, resolved);
            if (error != 0) return error;
            if (!resolved.changed) return 0;
            struct timespec host_times[2] {};
            host_timespec(resolved.atime, host_times[0]);
            host_timespec(resolved.mtime, host_times[1]);
            if (::utimensat(AT_FDCWD, native.c_str(), host_times, 0) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        }
        case OpenFile::Kind::Memfd: {
            std::lock_guard<std::mutex> lock(impl.mutex);
            linux_abi::LinuxTimespec existing_atime{file.mem_atime_sec,
                                                    static_cast<std::int64_t>(file.mem_atime_nsec)};
            linux_abi::LinuxTimespec existing_mtime{file.mem_mtime_sec,
                                                    static_cast<std::int64_t>(file.mem_mtime_nsec)};
            ResolvedUtime resolved{};
            const std::int64_t error =
                resolve_utime_request(request, existing_atime, existing_mtime, resolved);
            if (error != 0) return error;
            if (!resolved.changed) return 0;
            file.mem_atime_sec = resolved.atime.tv_sec;
            file.mem_atime_nsec = static_cast<std::uint64_t>(resolved.atime.tv_nsec);
            file.mem_mtime_sec = resolved.mtime.tv_sec;
            file.mem_mtime_nsec = static_cast<std::uint64_t>(resolved.mtime.tv_nsec);
            touch_mem_times_locked(file, false, false, true);
            return 0;
        }
        case OpenFile::Kind::Epoll:
            return -linux_abi::kEopnotsupp;
    }
    return -linux_abi::kEinval;
}

std::int64_t truncate_open_file(Impl& impl, OpenFile& file, std::int64_t length) {
    switch (file.kind) {
        case OpenFile::Kind::HostFile:
            if (file.read_only) return -linux_abi::kErofs;
            if (file.device_node) return -linux_abi::kEinval;
            if (::ftruncate(file.host_fd, static_cast<off_t>(length)) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        case OpenFile::Kind::Memfd: {
            std::lock_guard<std::mutex> lock(impl.mutex);
            const std::size_t target = static_cast<std::size_t>(length);
            try {
                file.mem_data.resize(target, 0);
            } catch (const std::bad_alloc&) {
                return -linux_abi::kEnomem;
            } catch (const std::length_error&) {
                return -linux_abi::kEfbig;
            }
            clear_mem_special_bits_locked(file);
            touch_mem_times_locked(file, false, true, true);
            return 0;
        }
        case OpenFile::Kind::Directory:
        case OpenFile::Kind::Socket:
        case OpenFile::Kind::Epoll:
            return -linux_abi::kEinval;
    }
    return -linux_abi::kEinval;
}

std::int64_t fallocate_memfd(Impl& impl, OpenFile& file, std::uint32_t mode,
                             std::int64_t offset, std::int64_t length) {
    if (mode != 0 && mode != linux_abi::kFallacKeepSize &&
        mode != (linux_abi::kFallacKeepSize | linux_abi::kFallacPunchHole)) {
        return -linux_abi::kEopnotsupp;
    }
    const std::uint64_t end =
        static_cast<std::uint64_t>(offset) + static_cast<std::uint64_t>(length);
    std::lock_guard<std::mutex> lock(impl.mutex);
    try {
        if (mode == 0) {
            if (end > file.mem_data.size()) {
                file.mem_data.resize(static_cast<std::size_t>(end), 0);
            }
        } else if (mode == linux_abi::kFallacKeepSize) {
            // Memory-backed allocation needs no reserved blocks; the logical
            // size and contents stay unchanged.
        } else if (mode == (linux_abi::kFallacKeepSize | linux_abi::kFallacPunchHole)) {
            if (static_cast<std::uint64_t>(offset) < file.mem_data.size()) {
                const std::uint64_t stop =
                    std::min<std::uint64_t>(end, file.mem_data.size());
                const std::size_t start_index = static_cast<std::size_t>(offset);
                const std::size_t stop_index = static_cast<std::size_t>(stop);
                std::memset(file.mem_data.data() + start_index, 0,
                            stop_index - start_index);
            }
        }
    } catch (const std::bad_alloc&) {
        return -linux_abi::kEnomem;
    } catch (const std::length_error&) {
        return -linux_abi::kEfbig;
    }
    clear_mem_special_bits_locked(file);
    touch_mem_times_locked(file, false, true, true);
    return 0;
}

#if !defined(__linux__)
std::int64_t fallback_host_fallocate(OpenFile& file, std::uint32_t mode,
                                     std::int64_t offset, std::int64_t length) {
    if ((file.linux_flags & linux_abi::kOAccmode) == linux_abi::kORdonly) {
        return -linux_abi::kEbadf;
    }
    struct stat host {};
    if (::fstat(file.host_fd, &host) != 0) return fail_host_errno(errno);
    if (!S_ISREG(host.st_mode)) {
        return S_ISFIFO(host.st_mode) ? -linux_abi::kEspipe : -linux_abi::kEnodev;
    }
    const std::uint64_t end =
        static_cast<std::uint64_t>(offset) + static_cast<std::uint64_t>(length);
    if (mode == 0) {
        if (end > static_cast<std::uint64_t>(host.st_size) &&
            ::ftruncate(file.host_fd, static_cast<off_t>(end)) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }
    if (mode == linux_abi::kFallacKeepSize) {
        // No portable way to preallocate blocks without growing the file.
        return -linux_abi::kEnosys;
    }
    if (mode == (linux_abi::kFallacKeepSize | linux_abi::kFallacPunchHole)) {
        if (static_cast<std::uint64_t>(offset) >= static_cast<std::uint64_t>(host.st_size)) {
            return 0;
        }
        const std::uint64_t stop =
            std::min<std::uint64_t>(end, static_cast<std::uint64_t>(host.st_size));
        std::vector<char> zeros(4096, 0);
        std::uint64_t cursor = static_cast<std::uint64_t>(offset);
        while (cursor < stop) {
            const std::size_t chunk =
                static_cast<std::size_t>(std::min<std::uint64_t>(stop - cursor, zeros.size()));
            const ssize_t written =
                ::pwrite(file.host_fd, zeros.data(), chunk, static_cast<off_t>(cursor));
            if (written < 0) return fail_host_errno(errno);
            if (written == 0) return -linux_abi::kEio;
            cursor += static_cast<std::uint64_t>(written);
        }
        return 0;
    }
    return -linux_abi::kEopnotsupp;
}
#endif

// ---------------------------------------------------------------------------
// flock(2).

std::int64_t validate_flock_operation(std::int32_t operation) {
    const std::int32_t allowed = linux_abi::kFlockSh | linux_abi::kFlockEx |
                                 linux_abi::kFlockNb | linux_abi::kFlockUn;
    if ((operation & ~allowed) != 0) return -linux_abi::kEinval;
    if ((operation & linux_abi::kFlockUn) != 0) {
        if ((operation & (linux_abi::kFlockSh | linux_abi::kFlockEx)) != 0) {
            return -linux_abi::kEinval;
        }
        return 0;
    }
    const bool shared = (operation & linux_abi::kFlockSh) != 0;
    const bool exclusive = (operation & linux_abi::kFlockEx) != 0;
    if (shared == exclusive) return -linux_abi::kEinval;
    return 0;
}

int host_flock_operation(std::int32_t operation) {
    if ((operation & linux_abi::kFlockUn) != 0) return LOCK_UN;
    int host = (operation & linux_abi::kFlockSh) != 0 ? LOCK_SH : LOCK_EX;
    if ((operation & linux_abi::kFlockNb) != 0) host |= LOCK_NB;
    return host;
}

std::int64_t handle_flock(Impl& impl, const std::uint64_t* args) {
    const int fd = static_cast<std::int32_t>(args[0]);
    const std::int32_t operation = static_cast<std::int32_t>(args[1]);
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    const std::int64_t valid = validate_flock_operation(operation);
    if (valid != 0) return valid;

    if (file->kind == OpenFile::Kind::HostFile || file->kind == OpenFile::Kind::Socket) {
        if (file->host_fd < 0) return -linux_abi::kEbadf;
        if (::flock(file->host_fd, host_flock_operation(operation)) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }
    if (file->kind == OpenFile::Kind::Directory && !file->host_path.empty()) {
        int host_fd = -1;
        {
            std::lock_guard<std::mutex> lock(impl.mutex);
            if (file->host_fd < 0) {
                int flags = O_RDONLY | O_DIRECTORY;
#ifdef O_CLOEXEC
                flags |= O_CLOEXEC;
#endif
                const int opened = ::open(file->host_path.string().c_str(), flags, 0);
                if (opened < 0) return fail_host_errno(errno);
                file->host_fd = opened;
                file->owns_host_fd = true;
            }
            host_fd = file->host_fd;
        }
        if (::flock(host_fd, host_flock_operation(operation)) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    // Memfd, epoll and synthetic directories have no host inode to lock.
    // Lock state is per open file description (dup shares it); such objects
    // cannot be independently reopened by path in v0.
    std::lock_guard<std::mutex> lock(impl.mutex);
    if ((operation & linux_abi::kFlockUn) != 0) {
        file->flock_mode = 0;
    } else {
        file->flock_mode = (operation & linux_abi::kFlockSh) != 0 ? 1 : 2;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// fsync/fdatasync helpers.

std::int64_t create_host_node(const std::string& native, mode_t host_type,
                              mode_t create_mode) {
#if defined(__APPLE__)
    // Darwin mknod(2) does not create regular-file or socket nodes. Emulate
    // them with O_CREAT|O_EXCL open and AF_UNIX bind, then normalize the mode.
    if (host_type == S_IFREG) {
        int flags = O_CREAT | O_EXCL | O_WRONLY;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        const int fd = ::open(native.c_str(), flags, create_mode);
        if (fd < 0) return fail_host_errno(errno);
        if (::fchmod(fd, create_mode) != 0) {
            const int error = errno;
            ::close(fd);
            ::unlink(native.c_str());
            return fail_host_errno(error);
        }
        ::close(fd);
        return 0;
    }
    if (host_type == S_IFSOCK) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return fail_host_errno(errno);
        struct sockaddr_un address {};
        if (native.size() >= sizeof(address.sun_path)) {
            ::close(fd);
            return -linux_abi::kEnametoolong;
        }
        address.sun_len = static_cast<std::uint8_t>(sizeof(address));
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, native.c_str(), native.size() + 1);
        if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address),
                   static_cast<socklen_t>(sizeof(address))) != 0) {
            const int error = errno;
            ::close(fd);
            return fail_host_errno(error);
        }
        ::close(fd);
        if (::chmod(native.c_str(), create_mode) != 0) {
            const int error = errno;
            ::unlink(native.c_str());
            return fail_host_errno(error);
        }
        return 0;
    }
#endif
    if (::mknod(native.c_str(), host_type | create_mode, 0) != 0) {
        return fail_host_errno(errno);
    }
    if (::chmod(native.c_str(), create_mode) != 0) {
        const int error = errno;
        ::unlink(native.c_str());
        return fail_host_errno(error);
    }
    return 0;
}

std::int64_t sync_directory(OpenFile& file, bool data_only) {
    if (file.host_path.empty()) return 0;  // synthetic snapshot has no backing store
    int flags = O_RDONLY | O_DIRECTORY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(file.host_path.string().c_str(), flags, 0);
    if (fd < 0) return fail_host_errno(errno);
    int result = 0;
#if defined(__linux__)
    result = data_only ? ::fdatasync(fd) : ::fsync(fd);
#else
    (void)data_only;
    result = ::fsync(fd);
#endif
    const int error = result == 0 ? 0 : errno;
    ::close(fd);
    if (result != 0) return fail_host_errno(error);
    return 0;
}

}  // namespace

std::int64_t Impl::handle_file_meta(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysPipe2) {
        const std::uint64_t flags = args[1];
        if ((flags & ~(linux_abi::kOCloexec | linux_abi::kONonblock)) != 0) {
            return -linux_abi::kEinval;
        }
        if (args[0] == 0) return -linux_abi::kEfault;
        int host_pipe[2] = {-1, -1};
        if (::pipe(host_pipe) != 0) return fail_host_errno(errno);
        const bool cloexec = (flags & linux_abi::kOCloexec) != 0;
        const bool nonblock = (flags & linux_abi::kONonblock) != 0;
        bool host_configured = true;
        int host_error = 0;
        for (int fd : host_pipe) {
            if (cloexec && ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
                host_configured = false;
                host_error = errno;
                break;
            }
            if (nonblock) {
                const int current = ::fcntl(fd, F_GETFL, 0);
                if (current < 0 || ::fcntl(fd, F_SETFL, current | O_NONBLOCK) != 0) {
                    host_configured = false;
                    host_error = errno;
                    break;
                }
            }
        }
        if (!host_configured) {
            const int error = host_error;
            ::close(host_pipe[0]);
            ::close(host_pipe[1]);
            return fail_host_errno(error);
        }
        struct stat pipe_stat {};
        std::string pipe_name = "pipe:[0]";
        if (::fstat(host_pipe[0], &pipe_stat) == 0) {
            pipe_name = "pipe:[" + std::to_string(pipe_stat.st_ino) + "]";
        }
        auto read_file = std::make_shared<OpenFile>();
        read_file->kind = OpenFile::Kind::HostFile;
        read_file->host_fd = host_pipe[0];
        read_file->owns_host_fd = true;
        read_file->linux_flags = linux_abi::kORdonly |
                                 (nonblock ? linux_abi::kONonblock : 0);
        read_file->virtual_path = pipe_name;

        auto write_file = std::make_shared<OpenFile>();
        write_file->kind = OpenFile::Kind::HostFile;
        write_file->host_fd = host_pipe[1];
        write_file->owns_host_fd = true;
        write_file->linux_flags = linux_abi::kOWronly |
                                  (nonblock ? linux_abi::kONonblock : 0);
        write_file->virtual_path = pipe_name;

        const int read_fd = install_fd(*this, read_file, cloexec);
        if (read_fd < 0) return -linux_abi::kEmfile;
        const int write_fd = install_fd(*this, write_file, cloexec);
        if (write_fd < 0) {
            std::lock_guard<std::mutex> lock(mutex);
            epoll_on_fd_closed(*this, read_fd);
            fds.erase(read_fd);
            fd_cloexec.erase(read_fd);
            return -linux_abi::kEmfile;
        }
        const std::array<std::int32_t, 2> guest_fds = {read_fd, write_fd};
        const std::int64_t write_error = write_guest(args[0], guest_fds);
        if (write_error != 0) {
            std::lock_guard<std::mutex> lock(mutex);
            for (int guest_fd : guest_fds) {
                epoll_on_fd_closed(*this, guest_fd);
                fds.erase(guest_fd);
                fd_cloexec.erase(guest_fd);
            }
            return write_error;
        }
        return 0;
    }

    if (number == linux_abi::kSysChdir) {
        std::string raw;
        std::int64_t error = read_path(args[0], raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_guest_path(*this, linux_abi::kAtFdcwd, raw, false, resolved);
        if (error != 0) return error;
        if (resolved.kind == MountKind::SyntheticDir) {
            // Synthetic directories always exist and are directories.
        } else if (resolved.kind == MountKind::Device) {
            return -linux_abi::kEnotdir;
        } else {
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            if (resolved.host_is_symlink) return -linux_abi::kEloop;
            if (!resolved.host_is_dir) return -linux_abi::kEnotdir;
            if (::access(resolved.host_path.string().c_str(), X_OK) != 0) {
                return fail_host_errno(errno);
            }
        }
        std::lock_guard<std::mutex> lock(mutex);
        cwd = resolved.virtual_path;
        return 0;
    }

    if (number == linux_abi::kSysFchdir) {
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        if (file->kind != OpenFile::Kind::Directory) return -linux_abi::kEnotdir;
        if (!file->host_path.empty() &&
            ::access(file->host_path.string().c_str(), X_OK) != 0) {
            return fail_host_errno(errno);
        }
        const std::string target = file->virtual_path;
        if (target.empty()) return -linux_abi::kEnoent;
        std::lock_guard<std::mutex> lock(mutex);
        cwd = target;
        return 0;
    }

    if (number == linux_abi::kSysUmask) {
        std::lock_guard<std::mutex> lock(mutex);
        const std::uint32_t previous = umask_value;
        umask_value = static_cast<std::uint32_t>(args[0]) & 0777U;
        return static_cast<std::int64_t>(previous);
    }

    if (number == linux_abi::kSysMknodat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint32_t raw_mode = static_cast<std::uint32_t>(args[2]);
        const std::uint32_t type = raw_mode & linux_abi::kSIfmt;
        mode_t host_type = 0;
        switch (type) {
            case 0:
            case linux_abi::kSIfreg:
                host_type = S_IFREG;
                break;
            case linux_abi::kSIfifo:
                host_type = S_IFIFO;
                break;
            case linux_abi::kSIfsock:
                host_type = S_IFSOCK;
                break;
            case linux_abi::kSIfchr:
            case 0060000U:  // block device: no guest privilege to create nodes
                return -linux_abi::kEperm;
            default:
                return -linux_abi::kEinval;
        }
        std::string raw;
        std::int64_t error = read_path(path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_guest_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        error = writable_guest_path(*this, raw, resolved, true);
        if (error != 0) return error;
        if (resolved.kind != MountKind::HostData) return -linux_abi::kEexist;
        if (resolved.host_exists) return -linux_abi::kEexist;
        mode_t create_mode;
        {
            std::lock_guard<std::mutex> lock(mutex);
            create_mode = static_cast<mode_t>(raw_mode & kPermissionBits) &
                          ~static_cast<mode_t>(umask_value);
        }
        return create_host_node(resolved.host_path.string(), host_type, create_mode);
    }

    if (number == linux_abi::kSysSymlinkat) {
        const int dirfd = static_cast<std::int32_t>(args[1]);
        const std::uint64_t path_address = args[2];
        std::string target;
        std::int64_t error = read_guest_cstring(args[0], target);
        if (error != 0) return error;
        std::string raw;
        error = read_path(path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        if (target.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_guest_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        error = writable_guest_path(*this, raw, resolved, true);
        if (error != 0) return error;
        if (resolved.kind != MountKind::HostData) return -linux_abi::kEexist;
        if (resolved.host_exists) return -linux_abi::kEexist;
        if (::symlink(target.c_str(), resolved.host_path.string().c_str()) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysLinkat) {
        const int olddirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t old_path_address = args[1];
        const int newdirfd = static_cast<std::int32_t>(args[2]);
        const std::uint64_t new_path_address = args[3];
        const std::uint64_t flags = args[4];
        const std::uint64_t allowed_flags =
            linux_abi::kAtSymlinkFollow | linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        if ((flags & (linux_abi::kAtSymlinkFollow | linux_abi::kAtEmptyPath)) != 0) {
            return -linux_abi::kEnosys;
        }
        std::string old_raw;
        std::string new_raw;
        std::int64_t error = read_path(old_path_address, old_raw);
        if (error != 0) return error;
        error = read_path(new_path_address, new_raw);
        if (error != 0) return error;
        if (old_raw.empty() || new_raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath old_resolved;
        error = resolve_guest_path(*this, olddirfd, old_raw, true, old_resolved);
        if (error != 0) return error;
        ResolvedPath new_resolved;
        error = resolve_guest_path(*this, newdirfd, new_raw, true, new_resolved);
        if (error != 0) return error;
        error = writable_guest_path(*this, new_raw, new_resolved, true);
        if (error != 0) return error;
        if (new_resolved.kind != MountKind::HostData) return -linux_abi::kEexist;
        if (old_resolved.kind != MountKind::HostData) return -linux_abi::kExdev;
        if (!old_resolved.host_exists) return -linux_abi::kEnoent;
        if (::link(old_resolved.host_path.string().c_str(),
                   new_resolved.host_path.string().c_str()) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysStatfs || number == linux_abi::kSysFstatfs) {
        linux_abi::LinuxStatfs value{};
        if (number == linux_abi::kSysFstatfs) {
            const int fd = static_cast<std::int32_t>(args[0]);
            auto file = lookup_fd(*this, fd);
            if (!file) return -linux_abi::kEbadf;
            std::int64_t error = 0;
            switch (file->kind) {
                case OpenFile::Kind::HostFile:
                case OpenFile::Kind::Socket:
#if defined(__linux__) || defined(__APPLE__)
                    error = host_fstatfs_fd(file->host_fd, value);
#else
                    error = synthetic_statfs(*this, false, value);
#endif
                    break;
                case OpenFile::Kind::Directory:
                    if (file->host_path.empty()) {
                        error = synthetic_statfs(*this, false, value);
                    } else {
#if defined(__linux__) || defined(__APPLE__)
                        error = host_statfs_path(file->host_path, value);
#else
                        error = synthetic_statfs(*this, false, value);
#endif
                    }
                    break;
                case OpenFile::Kind::Memfd:
                    error = synthetic_statfs(*this, true, value);
                    break;
                case OpenFile::Kind::Epoll:
                    epoll_statfs(*this, value);
                    break;
            }
            if (error != 0) return error;
            return write_guest(args[1], value);
        }
        std::string raw;
        std::int64_t error = read_path(args[0], raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_guest_path(*this, linux_abi::kAtFdcwd, raw, false, resolved);
        if (error != 0) return error;
        switch (resolved.kind) {
            case MountKind::SyntheticDir:
                error = synthetic_statfs(*this, false, value);
                break;
            case MountKind::HostData:
            case MountKind::HostSystem:
                if (!resolved.host_exists) return -linux_abi::kEnoent;
#if defined(__linux__) || defined(__APPLE__)
                error = host_statfs_path(resolved.host_path, value);
#else
                error = synthetic_statfs(*this, false, value);
#endif
                break;
            case MountKind::Device:
#if defined(__linux__) || defined(__APPLE__)
                error = host_statfs_path(resolved.host_path, value);
#else
                error = synthetic_statfs(*this, false, value);
#endif
                break;
        }
        if (error != 0) return error;
        return write_guest(args[1], value);
    }

    if (number == linux_abi::kSysTruncate) {
        const std::int64_t length = static_cast<std::int64_t>(args[1]);
        if (length < 0) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path(args[0], raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_guest_path(*this, linux_abi::kAtFdcwd, raw, false, resolved);
        if (error != 0) return error;
        switch (resolved.kind) {
            case MountKind::SyntheticDir:
                return -linux_abi::kEisdir;
            case MountKind::Device:
                return -linux_abi::kEinval;
            case MountKind::HostSystem:
                if (!resolved.host_exists) return -linux_abi::kEnoent;
                if (resolved.host_is_dir) return -linux_abi::kEisdir;
                return -linux_abi::kErofs;
            case MountKind::HostData:
                if (!resolved.host_exists) return -linux_abi::kEnoent;
                if (resolved.host_is_dir) return -linux_abi::kEisdir;
                if (::truncate(resolved.host_path.string().c_str(),
                               static_cast<off_t>(length)) != 0) {
                    return fail_host_errno(errno);
                }
                return 0;
        }
        return -linux_abi::kEinval;
    }

    if (number == linux_abi::kSysFtruncate) {
        const std::int64_t length = static_cast<std::int64_t>(args[1]);
        if (length < 0) return -linux_abi::kEinval;
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        return truncate_open_file(*this, *file, length);
    }

    if (number == linux_abi::kSysFallocate) {
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        const std::uint32_t mode = static_cast<std::uint32_t>(args[1]);
        const std::int64_t offset = static_cast<std::int64_t>(args[2]);
        const std::int64_t length = static_cast<std::int64_t>(args[3]);
        if (offset < 0 || length <= 0) return -linux_abi::kEinval;
        if (offset > std::numeric_limits<std::int64_t>::max() - length) {
            return -linux_abi::kEfbig;
        }
        if ((mode & ~(linux_abi::kFallacKeepSize | linux_abi::kFallacPunchHole)) != 0) {
            return -linux_abi::kEopnotsupp;
        }
        if ((mode & linux_abi::kFallacPunchHole) != 0 &&
            (mode & linux_abi::kFallacKeepSize) == 0) {
            return -linux_abi::kEopnotsupp;
        }
        if (file->read_only) return -linux_abi::kErofs;
        if (file->kind == OpenFile::Kind::Memfd) {
            return fallocate_memfd(*this, *file, mode, offset, length);
        }
        if (file->kind == OpenFile::Kind::Directory) return -linux_abi::kEbadf;
        if (file->kind != OpenFile::Kind::HostFile) return -linux_abi::kEnodev;
#if defined(__linux__)
        if (::fallocate(file->host_fd, static_cast<int>(mode),
                        static_cast<off_t>(offset), static_cast<off_t>(length)) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
#else
        return fallback_host_fallocate(*file, mode, offset, length);
#endif
    }

    if (number == linux_abi::kSysFchmod) {
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        return chmod_open_file(*this, *file, static_cast<std::uint32_t>(args[1]));
    }

    if (number == linux_abi::kSysFchmodat || number == linux_abi::kSysFchmodat2) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint32_t raw_mode = static_cast<std::uint32_t>(args[2]);
        const std::uint64_t flags = number == linux_abi::kSysFchmodat2 ? args[3] : 0;
        const std::uint64_t allowed_flags =
            linux_abi::kAtSymlinkNofollow | linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path(path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) {
            if ((flags & linux_abi::kAtEmptyPath) == 0) return -linux_abi::kEnoent;
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            return chmod_open_file(*this, *file, raw_mode);
        }
        ResolvedPath resolved;
        error = resolve_guest_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        if (resolved.host_is_symlink) {
            if ((flags & linux_abi::kAtSymlinkNofollow) != 0) {
                return -linux_abi::kEopnotsupp;
            }
            return -linux_abi::kEloop;
        }
        if (resolved.kind == MountKind::SyntheticDir) return -linux_abi::kErofs;
        if (resolved.kind == MountKind::HostSystem) {
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            return -linux_abi::kErofs;
        }
        if (resolved.kind == MountKind::Device) return -linux_abi::kErofs;
        if (!resolved.host_exists) return -linux_abi::kEnoent;
        const mode_t mode = permission_mode(raw_mode);
        if (::chmod(resolved.host_path.string().c_str(), mode) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysFchown) {
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        return chown_open_file(*this, *file, static_cast<std::uint32_t>(args[1]),
                               static_cast<std::uint32_t>(args[2]));
    }

    if (number == linux_abi::kSysFchownat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint32_t owner = static_cast<std::uint32_t>(args[2]);
        const std::uint32_t group = static_cast<std::uint32_t>(args[3]);
        const std::uint64_t flags = args[4];
        const std::uint64_t allowed_flags =
            linux_abi::kAtSymlinkNofollow | linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path(path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) {
            if ((flags & linux_abi::kAtEmptyPath) == 0) return -linux_abi::kEnoent;
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            return chown_open_file(*this, *file, owner, group);
        }
        ResolvedPath resolved;
        error = resolve_guest_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        const uid_t host_uid =
            is_uid_unchanged(owner) ? static_cast<uid_t>(-1) : static_cast<uid_t>(owner);
        const gid_t host_gid =
            is_uid_unchanged(group) ? static_cast<gid_t>(-1) : static_cast<gid_t>(group);
        if (resolved.host_is_symlink) {
            if ((flags & linux_abi::kAtSymlinkNofollow) == 0) {
                return -linux_abi::kEloop;
            }
            if (resolved.kind == MountKind::HostSystem) {
                if (!resolved.host_exists) return -linux_abi::kEnoent;
                return -linux_abi::kErofs;
            }
            if (resolved.kind != MountKind::HostData) return -linux_abi::kErofs;
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            if (::lchown(resolved.host_path.string().c_str(), host_uid, host_gid) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        }
        if (resolved.kind == MountKind::SyntheticDir) return -linux_abi::kErofs;
        if (resolved.kind == MountKind::HostSystem) {
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            return -linux_abi::kErofs;
        }
        if (resolved.kind == MountKind::Device) return -linux_abi::kErofs;
        if (!resolved.host_exists) return -linux_abi::kEnoent;
        if (::chown(resolved.host_path.string().c_str(), host_uid, host_gid) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysUtimensat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t times_address = args[2];
        const std::uint64_t flags = args[3];
        const std::uint64_t allowed_flags =
            linux_abi::kAtSymlinkNofollow | linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        UtimeRequest request{};
        std::int64_t error = read_utime_request(times_address, request);
        if (error != 0) return error;
        if (path_address == 0) {
            // Linux legacy futimens-style call: NULL pathname operates on dirfd.
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            return utimens_open_file(*this, *file, request);
        }
        std::string raw;
        error = read_path(path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) {
            if ((flags & linux_abi::kAtEmptyPath) == 0) return -linux_abi::kEnoent;
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            return utimens_open_file(*this, *file, request);
        }
        ResolvedPath resolved;
        error = resolve_guest_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        if (resolved.host_is_symlink) {
            if ((flags & linux_abi::kAtSymlinkNofollow) == 0) {
                return -linux_abi::kEloop;
            }
            if (resolved.kind == MountKind::HostSystem) {
                if (!resolved.host_exists) return -linux_abi::kEnoent;
                return -linux_abi::kErofs;
            }
            if (resolved.kind != MountKind::HostData) return -linux_abi::kErofs;
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            struct stat host {};
            const std::string native = resolved.host_path.string();
            if (::lstat(native.c_str(), &host) != 0) return fail_host_errno(errno);
            linux_abi::LinuxTimespec existing_atime{};
            linux_abi::LinuxTimespec existing_mtime{};
            times_from_stat(host, existing_atime, existing_mtime);
            ResolvedUtime resolved_times{};
            error = resolve_utime_request(request, existing_atime, existing_mtime,
                                          resolved_times);
            if (error != 0) return error;
            if (!resolved_times.changed) return 0;
            struct timespec host_times[2] {};
            host_timespec(resolved_times.atime, host_times[0]);
            host_timespec(resolved_times.mtime, host_times[1]);
            if (::utimensat(AT_FDCWD, native.c_str(), host_times,
                            AT_SYMLINK_NOFOLLOW) != 0) {
                return fail_host_errno(errno);
            }
            return 0;
        }
        if (resolved.kind == MountKind::SyntheticDir) return -linux_abi::kErofs;
        if (resolved.kind == MountKind::Device) return -linux_abi::kErofs;
        if (resolved.kind == MountKind::HostSystem) {
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            return -linux_abi::kErofs;
        }
        if (!resolved.host_exists) return -linux_abi::kEnoent;
        struct stat host {};
        const std::string native = resolved.host_path.string();
        if (::stat(native.c_str(), &host) != 0) return fail_host_errno(errno);
        linux_abi::LinuxTimespec existing_atime{};
        linux_abi::LinuxTimespec existing_mtime{};
        times_from_stat(host, existing_atime, existing_mtime);
        ResolvedUtime resolved_times{};
        error = resolve_utime_request(request, existing_atime, existing_mtime,
                                      resolved_times);
        if (error != 0) return error;
        if (!resolved_times.changed) return 0;
        struct timespec host_times[2] {};
        host_timespec(resolved_times.atime, host_times[0]);
        host_timespec(resolved_times.mtime, host_times[1]);
        if (::utimensat(AT_FDCWD, native.c_str(), host_times, 0) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysFlock) {
        return handle_flock(*this, args);
    }

    if (number == linux_abi::kSysSync) {
        ::sync();
        return 0;
    }

    if (number == linux_abi::kSysFsync || number == linux_abi::kSysFdatasync) {
        const bool data_only = number == linux_abi::kSysFdatasync;
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        switch (file->kind) {
            case OpenFile::Kind::HostFile: {
#if defined(__linux__)
                const int result =
                    data_only ? ::fdatasync(file->host_fd) : ::fsync(file->host_fd);
#else
                (void)data_only;
                const int result = ::fsync(file->host_fd);
#endif
                if (result != 0) return fail_host_errno(errno);
                return 0;
            }
            case OpenFile::Kind::Directory:
                return sync_directory(*file, data_only);
            case OpenFile::Kind::Memfd:
                return 0;
            case OpenFile::Kind::Socket:
            case OpenFile::Kind::Epoll:
                return -linux_abi::kEinval;
        }
        return -linux_abi::kEinval;
    }

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
