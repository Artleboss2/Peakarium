// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>

namespace peakarium::syscall {

OpenFile::~OpenFile() {
    if (owns_host_fd && host_fd >= 0) {
        ::close(host_fd);
        host_fd = -1;
    }
    if (epoll_wake_read >= 0) {
        ::close(epoll_wake_read);
        epoll_wake_read = -1;
    }
    if (epoll_wake_write >= 0) {
        ::close(epoll_wake_write);
        epoll_wake_write = -1;
    }
}

namespace {

bool valid_package_name(const std::string& name) {
    if (name.empty() || name.size() > 200) return false;
    if (name == "." || name == "..") return false;
    if (name.front() == '.') return false;
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::filesystem::path resolve_root(const std::string& raw, const char* label) {
    if (raw.empty()) {
        throw std::invalid_argument(std::string(label) + " must not be empty");
    }
    std::error_code ec;
    std::filesystem::path path(raw);
    if (!std::filesystem::exists(path, ec) || ec) {
        throw std::invalid_argument(std::string(label) + " does not exist: " + raw);
    }
    if (!std::filesystem::is_directory(path, ec) || ec) {
        throw std::invalid_argument(std::string(label) + " is not a directory: " + raw);
    }
    std::filesystem::path canonical = std::filesystem::canonical(path, ec);
    if (ec) {
        throw std::invalid_argument(std::string(label) + " cannot be resolved: " + raw);
    }
    return canonical;
}

int duplicate_standard_fd(int host_fd) {
    int fd = ::dup(host_fd);
    if (fd >= 0) {
        ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        return fd;
    }
    return ::open("/dev/null", O_RDWR | O_CLOEXEC);
}

void install_standard_fd(std::map<int, std::shared_ptr<OpenFile>>& fds, int guest_fd,
                         int host_fd, bool writable) {
    if (host_fd < 0) return;
    auto file = std::make_shared<OpenFile>();
    file->kind = OpenFile::Kind::HostFile;
    file->host_fd = host_fd;
    file->owns_host_fd = true;
    file->linux_flags = writable ? linux_abi::kOWronly : linux_abi::kORdonly;
    fds.emplace(guest_fd, std::move(file));
}

}  // namespace

std::int64_t read_guest_bytes(std::uint64_t address, void* out, std::size_t count) {
    if (count == 0) return 0;
    if (out == nullptr) return -linux_abi::kEfault;
    if (address == 0 || address + count < address) return -linux_abi::kEfault;
    std::memcpy(out, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                count);
    return 0;
}

std::int64_t write_guest_bytes(std::uint64_t address, const void* data, std::size_t count) {
    if (count == 0) return 0;
    if (data == nullptr) return -linux_abi::kEfault;
    if (address == 0 || address + count < address) return -linux_abi::kEfault;
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), data, count);
    return 0;
}

std::int64_t read_guest_cstring(std::uint64_t address, std::string& out) {
    if (address == 0) return -linux_abi::kEfault;
    out.clear();
    const auto* bytes = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(address));
    for (std::size_t i = 0; i < linux_abi::kPathMax; ++i) {
        const char c = bytes[i];
        if (c == '\0') return 0;
        out.push_back(c);
    }
    return -linux_abi::kEnametoolong;
}

int linux_errno_from_host(int error) {
    switch (error) {
        case 0: return 0;
#ifdef EPERM
        case EPERM: return static_cast<int>(linux_abi::kEperm);
#endif
#ifdef ENOENT
        case ENOENT: return static_cast<int>(linux_abi::kEnoent);
#endif
#ifdef ESRCH
        case ESRCH: return static_cast<int>(linux_abi::kEsrch);
#endif
#ifdef EINTR
        case EINTR: return static_cast<int>(linux_abi::kEintr);
#endif
#ifdef EIO
        case EIO: return static_cast<int>(linux_abi::kEio);
#endif
#ifdef ENXIO
        case ENXIO: return static_cast<int>(linux_abi::kEnxio);
#endif
#ifdef EBADF
        case EBADF: return static_cast<int>(linux_abi::kEbadf);
#endif
#ifdef EAGAIN
        case EAGAIN: return static_cast<int>(linux_abi::kEagain);
#endif
#ifdef ENOMEM
        case ENOMEM: return static_cast<int>(linux_abi::kEnomem);
#endif
#ifdef EACCES
        case EACCES: return static_cast<int>(linux_abi::kEacces);
#endif
#ifdef EFAULT
        case EFAULT: return static_cast<int>(linux_abi::kEfault);
#endif
#ifdef EBUSY
        case EBUSY: return static_cast<int>(linux_abi::kEbusy);
#endif
#ifdef EEXIST
        case EEXIST: return static_cast<int>(linux_abi::kEexist);
#endif
#ifdef EXDEV
        case EXDEV: return static_cast<int>(linux_abi::kExdev);
#endif
#ifdef ENODEV
        case ENODEV: return static_cast<int>(linux_abi::kEnodev);
#endif
#ifdef ENOTDIR
        case ENOTDIR: return static_cast<int>(linux_abi::kEnotdir);
#endif
#ifdef EISDIR
        case EISDIR: return static_cast<int>(linux_abi::kEisdir);
#endif
#ifdef EINVAL
        case EINVAL: return static_cast<int>(linux_abi::kEinval);
#endif
#ifdef ENFILE
        case ENFILE: return static_cast<int>(linux_abi::kEnfile);
#endif
#ifdef EMFILE
        case EMFILE: return static_cast<int>(linux_abi::kEmfile);
#endif
#ifdef ENOTTY
        case ENOTTY: return static_cast<int>(linux_abi::kEnotty);
#endif
#ifdef EFBIG
        case EFBIG: return static_cast<int>(linux_abi::kEfbig);
#endif
#ifdef ENOSPC
        case ENOSPC: return static_cast<int>(linux_abi::kEnospc);
#endif
#ifdef ESPIPE
        case ESPIPE: return static_cast<int>(linux_abi::kEspipe);
#endif
#ifdef EROFS
        case EROFS: return static_cast<int>(linux_abi::kErofs);
#endif
#ifdef EMLINK
        case EMLINK: return static_cast<int>(linux_abi::kEmlink);
#endif
#ifdef EPIPE
        case EPIPE: return static_cast<int>(linux_abi::kEpipe);
#endif
#ifdef EDOM
        case EDOM: return static_cast<int>(linux_abi::kEdom);
#endif
#ifdef ERANGE
        case ERANGE: return static_cast<int>(linux_abi::kErange);
#endif
#ifdef ENAMETOOLONG
        case ENAMETOOLONG: return static_cast<int>(linux_abi::kEnametoolong);
#endif
#ifdef ENOSYS
        case ENOSYS: return static_cast<int>(linux_abi::kEnosys);
#endif
#ifdef ENOTEMPTY
        case ENOTEMPTY: return static_cast<int>(linux_abi::kEnotempty);
#endif
#ifdef ELOOP
        case ELOOP: return static_cast<int>(linux_abi::kEloop);
#endif
#ifdef EOVERFLOW
        case EOVERFLOW: return static_cast<int>(linux_abi::kEoverflow);
#endif
#ifdef ENOTSOCK
        case ENOTSOCK: return static_cast<int>(linux_abi::kEnotsock);
#endif
#ifdef EDESTADDRREQ
        case EDESTADDRREQ: return static_cast<int>(linux_abi::kEdestaddrreq);
#endif
#ifdef EMSGSIZE
        case EMSGSIZE: return static_cast<int>(linux_abi::kEmsgsize);
#endif
#ifdef EPROTOTYPE
        case EPROTOTYPE: return static_cast<int>(linux_abi::kEprototype);
#endif
#ifdef ENOPROTOOPT
        case ENOPROTOOPT: return static_cast<int>(linux_abi::kEnoprotoopt);
#endif
#ifdef EPROTONOSUPPORT
        case EPROTONOSUPPORT: return static_cast<int>(linux_abi::kEprotonosupport);
#endif
#ifdef ESOCKTNOSUPPORT
        case ESOCKTNOSUPPORT: return static_cast<int>(linux_abi::kEsocktnosupport);
#endif
#ifdef EOPNOTSUPP
        case EOPNOTSUPP: return static_cast<int>(linux_abi::kEopnotsupp);
#endif
#ifdef EPFNOSUPPORT
        case EPFNOSUPPORT: return static_cast<int>(linux_abi::kEpfnosupport);
#endif
#ifdef EAFNOSUPPORT
        case EAFNOSUPPORT: return static_cast<int>(linux_abi::kEafnosupport);
#endif
#ifdef EADDRINUSE
        case EADDRINUSE: return static_cast<int>(linux_abi::kEaddrinuse);
#endif
#ifdef EADDRNOTAVAIL
        case EADDRNOTAVAIL: return static_cast<int>(linux_abi::kEaddrnottavail);
#endif
#ifdef ENETDOWN
        case ENETDOWN: return static_cast<int>(linux_abi::kEnetdown);
#endif
#ifdef ENETUNREACH
        case ENETUNREACH: return static_cast<int>(linux_abi::kEnetunreach);
#endif
#ifdef ENETRESET
        case ENETRESET: return static_cast<int>(linux_abi::kEnetreset);
#endif
#ifdef ECONNABORTED
        case ECONNABORTED: return static_cast<int>(linux_abi::kEconnaborted);
#endif
#ifdef ECONNRESET
        case ECONNRESET: return static_cast<int>(linux_abi::kEconnreset);
#endif
#ifdef ENOBUFS
        case ENOBUFS: return static_cast<int>(linux_abi::kEnobufs);
#endif
#ifdef EISCONN
        case EISCONN: return static_cast<int>(linux_abi::kEisconn);
#endif
#ifdef ENOTCONN
        case ENOTCONN: return static_cast<int>(linux_abi::kEnotconn);
#endif
#ifdef ESHUTDOWN
        case ESHUTDOWN: return static_cast<int>(linux_abi::kEshutdown);
#endif
#ifdef ETOOMANYREFS
        case ETOOMANYREFS: return static_cast<int>(linux_abi::kEtoomanyrefs);
#endif
#ifdef ETIMEDOUT
        case ETIMEDOUT: return static_cast<int>(linux_abi::kEtimeout);
#endif
#ifdef ECONNREFUSED
        case ECONNREFUSED: return static_cast<int>(linux_abi::kEconnrefused);
#endif
#ifdef EHOSTDOWN
        case EHOSTDOWN: return static_cast<int>(linux_abi::kEhostdown);
#endif
#ifdef EHOSTUNREACH
        case EHOSTUNREACH: return static_cast<int>(linux_abi::kEhostunreach);
#endif
#ifdef EALREADY
        case EALREADY: return static_cast<int>(linux_abi::kEalready);
#endif
#ifdef EINPROGRESS
        case EINPROGRESS: return static_cast<int>(linux_abi::kEinprogress);
#endif
#ifdef ESTALE
        case ESTALE: return static_cast<int>(linux_abi::kEstale);
#endif
#ifdef EDQUOT
        case EDQUOT: return static_cast<int>(linux_abi::kEdquot);
#endif
#ifdef ECANCELED
        case ECANCELED: return static_cast<int>(linux_abi::kEcanceled);
#endif
        default:
            return (error >= 1 && error <= 133) ? error : static_cast<int>(linux_abi::kEio);
    }
}

std::int64_t fail_host_errno(int error) {
    return -static_cast<std::int64_t>(linux_errno_from_host(error));
}

std::int64_t align_up(std::uint64_t value, std::uint64_t alignment, std::uint64_t& out) {
    if (alignment == 0) return -linux_abi::kEinval;
    if (value > UINT64_MAX - (alignment - 1)) return -linux_abi::kEnomem;
    out = (value + alignment - 1) & ~(alignment - 1);
    return 0;
}

std::int64_t validate_timespec(const linux_abi::LinuxTimespec& ts) {
    if (ts.tv_sec < 0) return -linux_abi::kEinval;
    if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) return -linux_abi::kEinval;
    return 0;
}

std::chrono::nanoseconds timespec_to_duration(const linux_abi::LinuxTimespec& ts) {
    constexpr std::int64_t kMaxNs = std::chrono::nanoseconds::max().count();
    if (ts.tv_sec > kMaxNs / 1000000000LL) return std::chrono::nanoseconds(kMaxNs);
    const std::int64_t base = ts.tv_sec * 1000000000LL;
    if (base > kMaxNs - ts.tv_nsec) return std::chrono::nanoseconds(kMaxNs);
    return std::chrono::nanoseconds(base + ts.tv_nsec);
}

linux_abi::LinuxTimespec duration_to_timespec(std::chrono::nanoseconds duration) {
    if (duration.count() < 0) duration = std::chrono::nanoseconds(0);
    linux_abi::LinuxTimespec ts{};
    ts.tv_sec = static_cast<std::int64_t>(duration.count() / 1000000000LL);
    ts.tv_nsec = static_cast<std::int64_t>(duration.count() % 1000000000LL);
    return ts;
}

std::int64_t current_timespec(std::int32_t clock_id, linux_abi::LinuxTimespec& out) {
    clockid_t host_clock = CLOCK_REALTIME;
    switch (clock_id) {
        case linux_abi::kClockRealtime:
            host_clock = CLOCK_REALTIME;
            break;
        case linux_abi::kClockMonotonic:
            host_clock = CLOCK_MONOTONIC;
            break;
        case linux_abi::kClockProcessCputime:
#ifdef CLOCK_PROCESS_CPUTIME_ID
            host_clock = CLOCK_PROCESS_CPUTIME_ID;
#else
            return -linux_abi::kEinval;
#endif
            break;
        case linux_abi::kClockThreadCputime:
#ifdef CLOCK_THREAD_CPUTIME_ID
            host_clock = CLOCK_THREAD_CPUTIME_ID;
#else
            return -linux_abi::kEinval;
#endif
            break;
        case linux_abi::kClockMonotonicRaw:
#ifdef CLOCK_MONOTONIC_RAW
            host_clock = CLOCK_MONOTONIC_RAW;
#else
            host_clock = CLOCK_MONOTONIC;
#endif
            break;
        case linux_abi::kClockBoottime:
#ifdef CLOCK_BOOTTIME
            host_clock = CLOCK_BOOTTIME;
#else
            // Darwin port: no boottime clock id; monotonic is the closest
            // monotonic uptime source.
            host_clock = CLOCK_MONOTONIC;
#endif
            break;
        default:
            return -linux_abi::kEinval;
    }
    struct timespec ts {};
    if (::clock_gettime(host_clock, &ts) != 0) return fail_host_errno(errno);
    out.tv_sec = static_cast<std::int64_t>(ts.tv_sec);
    out.tv_nsec = static_cast<std::int64_t>(ts.tv_nsec);
    return 0;
}

std::int64_t snapshot_directory(const std::filesystem::path& host,
                                std::vector<DirEntry>& entries) {
    entries.clear();
    std::error_code ec;
    std::filesystem::directory_iterator iterator(host, ec);
    if (ec) return fail_host_errno(ec.value() == 0 ? EIO : ENOENT);
    for (const auto& item : iterator) {
        std::error_code status_ec;
        const auto status = item.symlink_status(status_ec);
        if (status_ec) continue;
        DirEntry entry;
        entry.name = item.path().filename().string();
        if (std::filesystem::is_directory(status)) {
            entry.type = linux_abi::kDtDir;
        } else if (std::filesystem::is_symlink(status)) {
            entry.type = linux_abi::kDtLnk;
        } else if (std::filesystem::is_regular_file(status)) {
            entry.type = linux_abi::kDtReg;
        } else {
            entry.type = linux_abi::kDtUnknown;
        }
        struct stat st {};
        const std::string native = item.path().string();
        if (::lstat(native.c_str(), &st) == 0) {
            entry.ino = static_cast<std::uint64_t>(st.st_ino);
        } else {
            entry.ino = 0;
        }
        entries.push_back(std::move(entry));
    }
    return 0;
}

void append_synthetic_entries(std::vector<DirEntry>& entries,
                              const std::vector<std::string>& names) {
    std::uint64_t ino = 0x100;
    for (const auto& name : names) {
        DirEntry entry;
        entry.name = name;
        entry.type = linux_abi::kDtDir;
        entry.ino = ino++;
        entries.push_back(std::move(entry));
    }
}

void fill_linux_stat_from_host(const struct stat& host, linux_abi::LinuxStat& out) {
    out = linux_abi::LinuxStat{};
    out.st_dev = static_cast<std::uint64_t>(host.st_dev);
    out.st_ino = static_cast<std::uint64_t>(host.st_ino);
    out.st_mode = static_cast<std::uint32_t>(host.st_mode);
    out.st_nlink = static_cast<std::uint32_t>(host.st_nlink);
    out.st_uid = static_cast<std::uint32_t>(host.st_uid);
    out.st_gid = static_cast<std::uint32_t>(host.st_gid);
    out.st_rdev = static_cast<std::uint64_t>(host.st_rdev);
    out.st_size = static_cast<std::int64_t>(host.st_size);
    out.st_blksize = static_cast<std::int32_t>(host.st_blksize);
    out.st_blocks = static_cast<std::int64_t>(host.st_blocks);
#if defined(__APPLE__)
    out.st_atime_sec = static_cast<std::int64_t>(host.st_atimespec.tv_sec);
    out.st_atime_nsec = static_cast<std::uint64_t>(host.st_atimespec.tv_nsec);
    out.st_mtime_sec = static_cast<std::int64_t>(host.st_mtimespec.tv_sec);
    out.st_mtime_nsec = static_cast<std::uint64_t>(host.st_mtimespec.tv_nsec);
    out.st_ctime_sec = static_cast<std::int64_t>(host.st_ctimespec.tv_sec);
    out.st_ctime_nsec = static_cast<std::uint64_t>(host.st_ctimespec.tv_nsec);
#else
    out.st_atime_sec = static_cast<std::int64_t>(host.st_atim.tv_sec);
    out.st_atime_nsec = static_cast<std::uint64_t>(host.st_atim.tv_nsec);
    out.st_mtime_sec = static_cast<std::int64_t>(host.st_mtim.tv_sec);
    out.st_mtime_nsec = static_cast<std::uint64_t>(host.st_mtim.tv_nsec);
    out.st_ctime_sec = static_cast<std::int64_t>(host.st_ctim.tv_sec);
    out.st_ctime_nsec = static_cast<std::uint64_t>(host.st_ctim.tv_nsec);
#endif
}

void fill_synthetic_stat(const std::string& virtual_path, bool is_dir,
                         linux_abi::LinuxStat& out) {
    out = linux_abi::LinuxStat{};
    out.st_dev = 1;
    // Stable small inode derived from the virtual path.
    std::uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : virtual_path) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    out.st_ino = hash == 0 ? 1 : hash;
    out.st_mode = (is_dir ? linux_abi::kSIfdir : linux_abi::kSIfreg) | (is_dir ? 0555U : 0444U);
    out.st_nlink = is_dir ? 2 : 1;
    out.st_blksize = 4096;
    linux_abi::LinuxTimespec now{};
    if (current_timespec(linux_abi::kClockRealtime, now) == 0) {
        out.st_atime_sec = out.st_mtime_sec = out.st_ctime_sec = now.tv_sec;
        out.st_atime_nsec = out.st_mtime_nsec = out.st_ctime_nsec =
            static_cast<std::uint64_t>(now.tv_nsec);
    }
}

SyscallLayer::SyscallLayer(SyscallConfig config) : impl_(std::make_unique<SyscallImpl>()) {
    if (!valid_package_name(config.package_name)) {
        throw std::invalid_argument("invalid package name: " + config.package_name);
    }
    impl_->package_name = config.package_name;
    impl_->app_data_root = resolve_root(config.app_data_dir, "app data directory");
    impl_->system_root = resolve_root(config.guest_system_dir, "guest system directory");
    const long page = ::sysconf(_SC_PAGESIZE);
    impl_->page_size = (page > 0 && (static_cast<std::uint64_t>(page) &
                                     (static_cast<std::uint64_t>(page) - 1)) == 0)
                           ? static_cast<std::uint64_t>(page)
                           : 4096ULL;

    impl_->owner_thread = std::this_thread::get_id();
    initialize_process_state(*impl_);

    // Standard descriptors are private duplicates so guest close() never
    // closes the host process stdio.
    install_standard_fd(impl_->fds, 0, duplicate_standard_fd(STDIN_FILENO), false);
    install_standard_fd(impl_->fds, 1, duplicate_standard_fd(STDOUT_FILENO), true);
    install_standard_fd(impl_->fds, 2, duplicate_standard_fd(STDERR_FILENO), true);
}

SyscallLayer::~SyscallLayer() {
    if (!impl_) return;
    for (const auto& entry : impl_->mappings) {
        ::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(entry.first)),
                 static_cast<std::size_t>(entry.second.length));
    }
    if (impl_->brk_base != 0) {
        ::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(impl_->brk_base)),
                 static_cast<std::size_t>(Impl::kBrkSize));
    }
}
SyscallLayer::SyscallLayer(SyscallLayer&&) noexcept = default;
SyscallLayer& SyscallLayer::operator=(SyscallLayer&&) noexcept = default;

std::int64_t SyscallLayer::handle(std::uint64_t number, const std::uint64_t args[6]) {
    if (!impl_) return -linux_abi::kEfault;
    std::uint64_t arguments[6] = {0, 0, 0, 0, 0, 0};
    if (args == nullptr) return -linux_abi::kEfault;
    std::memcpy(arguments, args, sizeof(arguments));

    std::int64_t result = -linux_abi::kEnosys;
    bool handled = true;
    switch (number) {
        // Memory.
        case linux_abi::kSysBrk:
        case linux_abi::kSysMmap:
        case linux_abi::kSysMunmap:
        case linux_abi::kSysMremap:
        case linux_abi::kSysMprotect:
            result = impl_->handle_memory(number, arguments);
            break;

        // Files and descriptors.
        case linux_abi::kSysOpenat:
        case linux_abi::kSysClose:
        case linux_abi::kSysRead:
        case linux_abi::kSysWrite:
        case linux_abi::kSysReadv:
        case linux_abi::kSysWritev:
        case linux_abi::kSysPread64:
        case linux_abi::kSysPwrite64:
        case linux_abi::kSysLseek:
        case linux_abi::kSysFstat:
        case linux_abi::kSysNewfstatat:
        case linux_abi::kSysGetdents64:
        case linux_abi::kSysMkdirat:
        case linux_abi::kSysUnlinkat:
        case linux_abi::kSysRenameat:
        case linux_abi::kSysRenameat2:
        case linux_abi::kSysFaccessat:
        case linux_abi::kSysFaccessat2:
        case linux_abi::kSysDup:
        case linux_abi::kSysDup3:
        case linux_abi::kSysFcntl:
        case linux_abi::kSysGetcwd:
        case linux_abi::kSysMemfdCreate:
        case linux_abi::kSysReadlinkat:
            result = impl_->handle_files(number, arguments);
            break;

        // Filesystem metadata and lifecycle.
        case linux_abi::kSysFlock:
        case linux_abi::kSysMknodat:
        case linux_abi::kSysSymlinkat:
        case linux_abi::kSysLinkat:
        case linux_abi::kSysStatfs:
        case linux_abi::kSysFstatfs:
        case linux_abi::kSysTruncate:
        case linux_abi::kSysFtruncate:
        case linux_abi::kSysFallocate:
        case linux_abi::kSysChdir:
        case linux_abi::kSysFchdir:
        case linux_abi::kSysFchmod:
        case linux_abi::kSysFchmodat:
        case linux_abi::kSysFchmodat2:
        case linux_abi::kSysFchown:
        case linux_abi::kSysFchownat:
        case linux_abi::kSysPipe2:
        case linux_abi::kSysSync:
        case linux_abi::kSysFsync:
        case linux_abi::kSysFdatasync:
        case linux_abi::kSysUtimensat:
        case linux_abi::kSysUmask:
            result = impl_->handle_file_meta(number, arguments);
            break;

        // Descriptor controls.
        case linux_abi::kSysIoctl:
            result = impl_->handle_ioctl(arguments);
            break;

        // Sockets.
        case linux_abi::kSysSocket:
        case linux_abi::kSysSocketpair:
        case linux_abi::kSysBind:
        case linux_abi::kSysListen:
        case linux_abi::kSysAccept:
        case linux_abi::kSysConnect:
        case linux_abi::kSysGetsockname:
        case linux_abi::kSysGetpeername:
        case linux_abi::kSysSendto:
        case linux_abi::kSysRecvfrom:
        case linux_abi::kSysSetsockopt:
        case linux_abi::kSysGetsockopt:
        case linux_abi::kSysShutdown:
        case linux_abi::kSysSendmsg:
        case linux_abi::kSysRecvmsg:
        case linux_abi::kSysAccept4:
            result = impl_->handle_sockets(number, arguments);
            break;

        // Polling and select.
        case linux_abi::kSysEpollCreate1:
        case linux_abi::kSysEpollCtl:
        case linux_abi::kSysEpollPwait:
        case linux_abi::kSysPpoll:
        case linux_abi::kSysPselect6:
            result = impl_->handle_polling(number, arguments);
            break;

        // Process, threads, time, futex and prctl.
        case linux_abi::kSysGetpid:
        case linux_abi::kSysGetppid:
        case linux_abi::kSysGettid:
        case linux_abi::kSysSchedYield:
        case linux_abi::kSysSchedGetaffinity:
        case linux_abi::kSysSetTidAddress:
        case linux_abi::kSysSetRobustList:
        case linux_abi::kSysClockGettime:
        case linux_abi::kSysClockGetres:
        case linux_abi::kSysClockNanosleep:
        case linux_abi::kSysNanosleep:
        case linux_abi::kSysGettimeofday:
        case linux_abi::kSysGetrandom:
        case linux_abi::kSysUname:
        case linux_abi::kSysPrctl:
        case linux_abi::kSysFutex:
            result = impl_->handle_process(number, arguments);
            break;

        // Process identity, credentials, limits and usage accounting.
        case linux_abi::kSysGetuid:
        case linux_abi::kSysGeteuid:
        case linux_abi::kSysGetgid:
        case linux_abi::kSysGetegid:
        case linux_abi::kSysGetresuid:
        case linux_abi::kSysGetresgid:
        case linux_abi::kSysSetuid:
        case linux_abi::kSysSetgid:
        case linux_abi::kSysSetreuid:
        case linux_abi::kSysSetregid:
        case linux_abi::kSysSetresuid:
        case linux_abi::kSysSetresgid:
        case linux_abi::kSysSetfsuid:
        case linux_abi::kSysSetfsgid:
        case linux_abi::kSysGetgroups:
        case linux_abi::kSysSetgroups:
        case linux_abi::kSysGetpgid:
        case linux_abi::kSysSetpgid:
        case linux_abi::kSysGetsid:
        case linux_abi::kSysSetsid:
        case linux_abi::kSysGetrlimit:
        case linux_abi::kSysSetrlimit:
        case linux_abi::kSysPrlimit64:
        case linux_abi::kSysGetrusage:
        case linux_abi::kSysTimes:
        case linux_abi::kSysGetcpu:
            result = impl_->handle_process_meta(number, arguments);
            break;

        // Signals and signal-driven waiting.
        case linux_abi::kSysKill:
        case linux_abi::kSysTkill:
        case linux_abi::kSysTgkill:
        case linux_abi::kSysSigaltstack:
        case linux_abi::kSysRtSigaction:
        case linux_abi::kSysRtSigprocmask:
        case linux_abi::kSysRtSigpending:
        case linux_abi::kSysRtSigsuspend:
        case linux_abi::kSysRtSigtimedwait:
        case linux_abi::kSysRtSigqueueinfo:
        case linux_abi::kSysRtTgsigqueueinfo:
            result = impl_->handle_signal(number, arguments);
            break;

        default:
            handled = false;
            break;
    }
    if (!handled) {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        ++impl_->unsupported[number];
        result = -linux_abi::kEnosys;
    }
    deliver_pending_signals(*impl_);
    return result;
}

std::map<std::uint64_t, std::uint64_t> SyscallLayer::unsupported_syscalls() const {
    if (!impl_) return {};
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->unsupported;
}

std::uint64_t SyscallLayer::unsupported_total() const {
    if (!impl_) return 0;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::uint64_t total = 0;
    for (const auto& entry : impl_->unsupported) total += entry.second;
    return total;
}

std::size_t SyscallLayer::futex_waiter_count() const {
    if (!impl_) return 0;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::size_t count = 0;
    for (const auto& entry : impl_->futex_buckets) count += entry.second.waiters.size();
    return count;
}

bool SyscallLayer::terminated() const {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->terminated;
}

std::int32_t SyscallLayer::termination_signal() const {
    if (!impl_) return 0;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->termination_signal;
}

bool SyscallLayer::stopped() const {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->stopped;
}

std::int32_t SyscallLayer::stop_signal() const {
    if (!impl_) return 0;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->stop_signal;
}

}  // namespace peakarium::syscall
