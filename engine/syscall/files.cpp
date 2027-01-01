// SPDX-License-Identifier: GPL-2.0-or-later
// Files and descriptors: virtual filesystem mounts, descriptor table,
// openat/read/write/stat/getdents/mkdir/unlink/rename/access/dup/fcntl and
// memfd_create.

#include "internal.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace peakarium::syscall {
namespace {

int host_open_base_flags() {
#ifdef O_CLOEXEC
    return O_CLOEXEC;
#else
    return 0;
#endif
}

int translate_host_open_flags(std::uint64_t guest_flags) {
    int flags = 0;
    switch (guest_flags & linux_abi::kOAccmode) {
        case linux_abi::kORdonly: flags |= O_RDONLY; break;
        case linux_abi::kOWronly: flags |= O_WRONLY; break;
        case linux_abi::kORdwr: flags |= O_RDWR; break;
        default: break;
    }
    if ((guest_flags & linux_abi::kOCreat) != 0) flags |= O_CREAT;
    if ((guest_flags & linux_abi::kOExcl) != 0) flags |= O_EXCL;
    if ((guest_flags & linux_abi::kOTrunc) != 0) flags |= O_TRUNC;
    if ((guest_flags & linux_abi::kOAppend) != 0) flags |= O_APPEND;
#ifdef O_NONBLOCK
    if ((guest_flags & linux_abi::kONonblock) != 0) flags |= O_NONBLOCK;
#endif
    if ((guest_flags & linux_abi::kODirectory) != 0) flags |= O_DIRECTORY;
#ifdef O_NOFOLLOW
    if ((guest_flags & linux_abi::kONofollow) != 0) flags |= O_NOFOLLOW;
#endif
    return flags | host_open_base_flags();
}

std::uint64_t stored_linux_flags(std::uint64_t guest_flags) {
    const std::uint64_t keep = linux_abi::kOAccmode | linux_abi::kOAppend |
                               linux_abi::kONonblock | linux_abi::kODsync |
                               linux_abi::kOSync;
    return guest_flags & keep;
}

bool valid_open_flags(std::uint64_t guest_flags) {
    if ((guest_flags & linux_abi::kOAccmode) == 3) return false;
    const std::uint64_t allowed =
        linux_abi::kOAccmode | linux_abi::kOCreat | linux_abi::kOExcl |
        linux_abi::kONoctty | linux_abi::kOTrunc | linux_abi::kOAppend |
        linux_abi::kONonblock | linux_abi::kODsync | linux_abi::kOLargefile |
        linux_abi::kODirectory | linux_abi::kONofollow | linux_abi::kOCloexec |
        linux_abi::kOSync | linux_abi::kOAccmode;
    return (guest_flags & ~allowed) == 0;
}

std::string join_virtual(const std::vector<std::string>& components) {
    if (components.empty()) return "/";
    std::string out;
    for (const auto& component : components) {
        out.push_back('/');
        out += component;
    }
    return out;
}

std::int64_t normalize_path(const std::string& raw,
                            std::string& out, std::vector<std::string>& components,
                            bool& trailing_slash) {
    if (raw.empty()) return -linux_abi::kEnoent;
    if (raw.size() >= linux_abi::kPathMax) return -linux_abi::kEnametoolong;
    trailing_slash = raw.back() == '/';
    components.clear();
    std::size_t i = 0;
    while (i <= raw.size()) {
        std::size_t end = raw.find('/', i);
        if (end == std::string::npos) end = raw.size();
        const std::string component = raw.substr(i, end - i);
        i = end + 1;
        if (component.empty() || component == ".") continue;
        if (component == "..") {
            // Never climb out of a mount: /system, /dev and
            // /data/data/<package> are roots from the guest's point of view.
            const bool at_package =
                components.size() == 3 && components[0] == "data" &&
                components[1] == "data";
            const bool at_system = components.size() == 1 && components[0] == "system";
            const bool at_dev = components.size() == 1 && components[0] == "dev";
            const bool at_data_data =
                components.size() == 2 && components[0] == "data" &&
                components[1] == "data";
            if (at_package || at_system || at_dev || at_data_data) {
                return -linux_abi::kEacces;
            }
            if (!components.empty()) components.pop_back();
            continue;
        }
        if (component.size() > 255) return -linux_abi::kEnametoolong;
        components.push_back(component);
    }
    out = join_virtual(components);
    return 0;
}

bool starts_with_component(const std::string& path, const std::string& prefix) {
    if (path == prefix) return true;
    if (path.size() <= prefix.size()) return false;
    if (path.compare(0, prefix.size(), prefix) != 0) return false;
    return prefix == "/" || path[prefix.size()] == '/';
}

std::int64_t base_for_dirfd(Impl& impl, int dirfd, std::string& base) {
    if (dirfd == linux_abi::kAtFdcwd) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        base = impl.cwd;
        return 0;
    }
    if (dirfd < 0) return -linux_abi::kEbadf;
    std::lock_guard<std::mutex> lock(impl.mutex);
    const auto iterator = impl.fds.find(dirfd);
    if (iterator == impl.fds.end()) return -linux_abi::kEbadf;
    if (iterator->second->kind != OpenFile::Kind::Directory) return -linux_abi::kEnotdir;
    base = iterator->second->virtual_path;
    return 0;
}

// Rejects symlinks in every component except optionally the final one.
std::int64_t check_host_components(const std::filesystem::path& root,
                                   const std::vector<std::string>& components,
                                   std::size_t component_start,
                                   bool allow_final_symlink, ResolvedPath& out) {
    std::filesystem::path current = root;
    for (std::size_t i = component_start; i < components.size(); ++i) {
        current /= components[i];
        struct stat st {};
        const std::string native = current.string();
        if (::lstat(native.c_str(), &st) != 0) {
            if (errno == ENOENT) {
                out.host_exists = false;
                return 0;
            }
            return fail_host_errno(errno);
        }
        const bool last = i + 1 == components.size();
        if (S_ISLNK(st.st_mode)) {
            if (last && allow_final_symlink) {
                out.host_is_symlink = true;
                out.host_exists = true;
                return 0;
            }
            return -linux_abi::kEloop;
        }
        if (last) {
            out.host_exists = true;
            out.host_is_dir = S_ISDIR(st.st_mode);
        } else if (!S_ISDIR(st.st_mode)) {
            // A non-directory parent cannot contain children.
            return -linux_abi::kEnotdir;
        }
    }
    if (components.size() <= component_start) {
        out.host_exists = std::filesystem::is_directory(root);
        out.host_is_dir = out.host_exists;
    }
    return 0;
}

std::int64_t resolve_path(Impl& impl, int dirfd, const std::string& raw,
                          bool allow_final_symlink, ResolvedPath& out) {
    std::string base;
    if (!raw.empty() && raw[0] == '/') {
        base = "/";
    } else {
        const std::int64_t base_error = base_for_dirfd(impl, dirfd, base);
        if (base_error != 0) return base_error;
    }
    std::string combined = base;
    if (combined.empty()) combined = "/";
    if (combined.back() != '/') combined.push_back('/');
    combined += raw;

    std::vector<std::string> components;
    bool trailing_slash = false;
    const std::int64_t normalized = normalize_path(combined, out.virtual_path,
                                                   components, trailing_slash);
    if (normalized != 0) return normalized;

    const std::string& vpath = out.virtual_path;
    const std::string package_root = "/data/data/" + impl.package_name;

    if (vpath == "/") {
        out.kind = MountKind::SyntheticDir;
        out.entries = {"data", "dev", "system"};
        out.host_exists = true;
        out.host_is_dir = true;
    } else if (vpath == "/data") {
        out.kind = MountKind::SyntheticDir;
        out.entries = {"data"};
        out.host_exists = true;
        out.host_is_dir = true;
    } else if (vpath == "/data/data") {
        out.kind = MountKind::SyntheticDir;
        out.entries = {impl.package_name};
        out.host_exists = true;
        out.host_is_dir = true;
    } else if (starts_with_component(vpath, package_root)) {
        out.kind = MountKind::HostData;
        out.host_path = impl.app_data_root;
        // components: data, data, <package>, ...
        const std::size_t skip = 3;
        for (std::size_t i = skip; i < components.size(); ++i) {
            out.host_path /= components[i];
        }
        const std::int64_t checked = check_host_components(
            impl.app_data_root, components, skip, allow_final_symlink, out);
        if (checked != 0) return checked;
    } else if (starts_with_component(vpath, "/system")) {
        out.kind = MountKind::HostSystem;
        out.host_path = impl.system_root;
        const std::size_t skip = 1;  // after "system"
        for (std::size_t i = skip; i < components.size(); ++i) {
            out.host_path /= components[i];
        }
        const std::int64_t checked = check_host_components(
            impl.system_root, components, skip, allow_final_symlink, out);
        if (checked != 0) return checked;
    } else if (vpath == "/dev") {
        out.kind = MountKind::SyntheticDir;
        out.entries = {"null", "random", "urandom"};
        out.host_exists = true;
        out.host_is_dir = true;
    } else if (vpath == "/dev/null" || vpath == "/dev/random" ||
               vpath == "/dev/urandom") {
        out.kind = MountKind::Device;
        out.host_path = vpath;  // same path on Linux and Darwin
        out.host_exists = true;
        out.host_is_dir = false;
    } else {
        return -linux_abi::kEnoent;
    }

    if (trailing_slash) {
        if (out.kind == MountKind::SyntheticDir) {
            // Directory: fine.
        } else if (out.kind == MountKind::Device) {
            return -linux_abi::kEnotdir;
        } else if (out.host_exists && !out.host_is_dir) {
            return -linux_abi::kEnotdir;
        }
    }
    return 0;
}

int lowest_free_fd_locked(Impl& impl, int minimum) {
    if (minimum < 0) return -1;
    int maximum = 1048576;
    const std::uint64_t limit =
        impl.rlimits[linux_abi::kRlimitNofile].rlim_cur;
    if (limit != linux_abi::kRlimInfinity) {
        if (limit < static_cast<std::uint64_t>(maximum)) {
            maximum = static_cast<int>(limit);
        }
    }
    for (int fd = minimum; fd < maximum; ++fd) {
        if (impl.fds.find(fd) == impl.fds.end()) return fd;
    }
    return -1;
}

bool fd_number_out_of_limit(const Impl& impl, int fd) {
    const std::uint64_t limit =
        impl.rlimits[linux_abi::kRlimitNofile].rlim_cur;
    return limit != linux_abi::kRlimInfinity &&
           static_cast<std::uint64_t>(fd) >= limit;
}

void close_fd_locked(Impl& impl, int fd) {
    epoll_on_fd_closed(impl, fd);
    impl.fds.erase(fd);
    impl.fd_cloexec.erase(fd);
}

// Append "." and ".." before the real entries of a directory snapshot.
void add_dot_entries(const std::string& virtual_path, std::vector<DirEntry>& entries) {
    DirEntry dot;
    dot.name = ".";
    dot.type = linux_abi::kDtDir;
    dot.ino = 1;
    DirEntry dotdot;
    dotdot.name = "..";
    dotdot.type = linux_abi::kDtDir;
    dotdot.ino = 2;
    entries.insert(entries.begin(), {dotdot, dot});
    (void)virtual_path;
}

std::int64_t make_directory_file(Impl& impl, const std::string& virtual_path,
                                 const std::filesystem::path* host_path,
                                 const std::vector<std::string>& synthetic,
                                 std::shared_ptr<OpenFile>& out) {
    (void)impl;
    auto file = std::make_shared<OpenFile>();
    file->kind = OpenFile::Kind::Directory;
    file->virtual_path = virtual_path;
    if (host_path != nullptr) {
        file->host_path = *host_path;
        const std::int64_t snapshot = snapshot_directory(*host_path, file->dir_entries);
        if (snapshot != 0) return snapshot;
    } else {
        append_synthetic_entries(file->dir_entries, synthetic);
    }
    add_dot_entries(virtual_path, file->dir_entries);
    out = std::move(file);
    return 0;
}

std::int64_t fstat_file(Impl& impl, OpenFile& file, linux_abi::LinuxStat& out) {
    if (file.kind == OpenFile::Kind::Directory) {
        if (!file.host_path.empty()) {
            struct stat st {};
            if (::stat(file.host_path.string().c_str(), &st) == 0) {
                fill_linux_stat_from_host(st, out);
                return 0;
            }
        }
        fill_synthetic_stat(file.virtual_path, true, out);
        return 0;
    }
    if (file.kind == OpenFile::Kind::Memfd) {
        fill_synthetic_stat(file.virtual_path, false, out);
        out.st_mode = file.mem_mode;
        out.st_uid = file.mem_uid;
        out.st_gid = file.mem_gid;
        out.st_nlink = 1;
        out.st_size = static_cast<std::int64_t>(file.mem_data.size());
        out.st_blocks = static_cast<std::int64_t>((file.mem_data.size() + 511) / 512);
        out.st_atime_sec = file.mem_atime_sec;
        out.st_atime_nsec = file.mem_atime_nsec;
        out.st_mtime_sec = file.mem_mtime_sec;
        out.st_mtime_nsec = file.mem_mtime_nsec;
        out.st_ctime_sec = file.mem_ctime_sec;
        out.st_ctime_nsec = file.mem_ctime_nsec;
        return 0;
    }
    if (file.kind == OpenFile::Kind::Epoll) {
        fill_synthetic_stat(file.virtual_path, false, out);
        // Linux anon_inode epoll descriptors report mode 0600 with no type
        // bits, size 0 and nlink 1.
        out.st_mode = 0600U;
        out.st_nlink = 1;
        out.st_size = 0;
        out.st_blocks = 0;
        return 0;
    }
    struct stat st {};
    if (::fstat(file.host_fd, &st) != 0) return fail_host_errno(errno);
    fill_linux_stat_from_host(st, out);
    (void)impl;
    return 0;
}

std::int64_t stat_resolved(Impl& impl, const ResolvedPath& resolved, bool nofollow,
                           linux_abi::LinuxStat& out) {
    if (resolved.kind == MountKind::SyntheticDir) {
        fill_synthetic_stat(resolved.virtual_path, true, out);
        return 0;
    }
    struct stat st {};
    if (resolved.kind == MountKind::Device) {
        if (::stat(resolved.host_path.string().c_str(), &st) != 0) return fail_host_errno(errno);
        fill_linux_stat_from_host(st, out);
        return 0;
    }
    const bool use_lstat = nofollow || resolved.host_is_symlink;
    const std::string native = resolved.host_path.string();
    const int result = use_lstat ? ::lstat(native.c_str(), &st) : ::stat(native.c_str(), &st);
    if (result != 0) return fail_host_errno(errno);
    fill_linux_stat_from_host(st, out);
    (void)impl;
    return 0;
}

void touch_mem_metadata_locked(Impl& impl, OpenFile& file, bool atime, bool mtime,
                               bool ctime, bool clear_special) {
    linux_abi::LinuxTimespec now{};
    if (current_timespec(linux_abi::kClockRealtime, now) == 0) {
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
    if (clear_special && impl.euid != 0) {
        file.mem_mode &= ~(linux_abi::kSIsuid | linux_abi::kSIsgid);
    }
}

std::int64_t do_read(Impl& impl, int fd, std::uint64_t buffer, std::size_t count) {
    if (count > 0 && (buffer == 0 || buffer + count < buffer)) return -linux_abi::kEfault;
    if (count > 0x7ffff000ULL) count = 0x7ffff000ULL;
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    if (file->kind == OpenFile::Kind::Directory) return -linux_abi::kEisdir;
    if (file->kind == OpenFile::Kind::Epoll) return -linux_abi::kEinval;
    void* destination =
        count == 0 ? nullptr : reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer));
    if (file->kind == OpenFile::Kind::Memfd) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        if (file->mem_pos >= file->mem_data.size()) return 0;
        const std::size_t available = file->mem_data.size() - file->mem_pos;
        const std::size_t take = std::min(count, available);
        if (take > 0 && destination != nullptr) {
            std::memcpy(destination, file->mem_data.data() + file->mem_pos, take);
        }
        file->mem_pos += take;
        if (take > 0) {
            touch_mem_metadata_locked(impl, *file, true, false, false, false);
        }
        return static_cast<std::int64_t>(take);
    }
    const ssize_t result = ::read(file->host_fd, destination, count);
    if (result < 0) return fail_host_errno(errno);
    return static_cast<std::int64_t>(result);
}

std::int64_t do_write(Impl& impl, int fd, std::uint64_t buffer, std::size_t count) {
    if (count > 0 && (buffer == 0 || buffer + count < buffer)) return -linux_abi::kEfault;
    if (count > 0x7ffff000ULL) count = 0x7ffff000ULL;
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    if (file->kind == OpenFile::Kind::Directory) return -linux_abi::kEisdir;
    if (file->kind == OpenFile::Kind::Epoll) return -linux_abi::kEinval;
    const void* source =
        count == 0 ? nullptr : reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer));
    if (file->kind == OpenFile::Kind::Memfd) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        const std::size_t end = file->mem_pos + count;
        if (end < file->mem_pos) return -linux_abi::kEfbig;
        try {
            if (end > file->mem_data.size()) file->mem_data.resize(end, 0);
        } catch (const std::bad_alloc&) {
            return -linux_abi::kEnomem;
        } catch (const std::length_error&) {
            return -linux_abi::kEfbig;
        }
        if (count > 0 && source != nullptr) {
            std::memcpy(file->mem_data.data() + file->mem_pos, source, count);
        }
        file->mem_pos = end;
        if (count > 0) {
            touch_mem_metadata_locked(impl, *file, false, true, true, true);
        }
        return static_cast<std::int64_t>(count);
    }
    if (file->kind == OpenFile::Kind::Socket) {
#ifdef MSG_NOSIGNAL
        // The syscall layer does not deliver SIGPIPE yet; keep a broken peer
        // from terminating the runtime process and return EPIPE instead.
        const ssize_t sent = ::send(file->host_fd, source, count, MSG_NOSIGNAL);
        if (sent < 0) return fail_host_errno(errno);
        return static_cast<std::int64_t>(sent);
#endif
    }
    const ssize_t result = ::write(file->host_fd, source, count);
    if (result < 0) return fail_host_errno(errno);
    return static_cast<std::int64_t>(result);
}

std::int64_t do_pread(Impl& impl, int fd, std::uint64_t buffer, std::size_t count,
                      std::int64_t offset) {
    if (offset < 0) return -linux_abi::kEinval;
    if (count > 0 && (buffer == 0 || buffer + count < buffer)) return -linux_abi::kEfault;
    if (count > 0x7ffff000ULL) count = 0x7ffff000ULL;
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    if (file->kind == OpenFile::Kind::Directory) return -linux_abi::kEisdir;
    if (file->kind == OpenFile::Kind::Socket || file->kind == OpenFile::Kind::Epoll) {
        return -linux_abi::kEspipe;
    }
    void* destination =
        count == 0 ? nullptr : reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer));
    if (file->kind == OpenFile::Kind::Memfd) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        const std::uint64_t start = static_cast<std::uint64_t>(offset);
        if (start >= file->mem_data.size()) return 0;
        const std::size_t take =
            std::min(count, file->mem_data.size() - static_cast<std::size_t>(start));
        if (take > 0 && destination != nullptr) {
            std::memcpy(destination, file->mem_data.data() + start, take);
        }
        if (take > 0) {
            touch_mem_metadata_locked(impl, *file, true, false, false, false);
        }
        return static_cast<std::int64_t>(take);
    }
    const ssize_t result = ::pread(file->host_fd, destination, count, offset);
    if (result < 0) return fail_host_errno(errno);
    return static_cast<std::int64_t>(result);
}

std::int64_t do_pwrite(Impl& impl, int fd, std::uint64_t buffer, std::size_t count,
                       std::int64_t offset) {
    if (offset < 0) return -linux_abi::kEinval;
    if (count > 0 && (buffer == 0 || buffer + count < buffer)) return -linux_abi::kEfault;
    if (count > 0x7ffff000ULL) count = 0x7ffff000ULL;
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    if (file->kind == OpenFile::Kind::Directory) return -linux_abi::kEisdir;
    if (file->kind == OpenFile::Kind::Socket || file->kind == OpenFile::Kind::Epoll) {
        return -linux_abi::kEspipe;
    }
    const void* source =
        count == 0 ? nullptr : reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer));
    if (file->kind == OpenFile::Kind::Memfd) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        const std::uint64_t start = static_cast<std::uint64_t>(offset);
        if (start + count < start) return -linux_abi::kEfbig;
        const std::size_t end = static_cast<std::size_t>(start + count);
        try {
            if (end > file->mem_data.size()) file->mem_data.resize(end, 0);
        } catch (const std::bad_alloc&) {
            return -linux_abi::kEnomem;
        } catch (const std::length_error&) {
            return -linux_abi::kEfbig;
        }
        if (count > 0 && source != nullptr) {
            std::memcpy(file->mem_data.data() + start, source, count);
        }
        if (count > 0) {
            touch_mem_metadata_locked(impl, *file, false, true, true, true);
        }
        return static_cast<std::int64_t>(count);
    }
    const ssize_t result = ::pwrite(file->host_fd, source, count, offset);
    if (result < 0) return fail_host_errno(errno);
    return static_cast<std::int64_t>(result);
}

std::int64_t read_path_arg(int dirfd, std::uint64_t address, std::string& out) {
    (void)dirfd;
    const std::int64_t error = read_guest_cstring(address, out);
    if (error != 0) return error;
    return 0;
}

std::int64_t writable_host_path(Impl& impl, const std::string& raw_virtual,
                                const ResolvedPath& resolved, bool allow_root) {
    if (resolved.kind == MountKind::HostSystem) return -linux_abi::kErofs;
    if (resolved.kind == MountKind::SyntheticDir) {
        if (resolved.virtual_path == "/data/data/" + impl.package_name ||
            resolved.virtual_path == "/" || resolved.virtual_path == "/data" ||
            resolved.virtual_path == "/data/data" || resolved.virtual_path == "/dev") {
            return allow_root ? 0 : -linux_abi::kEbusy;
        }
        return -linux_abi::kEacces;
    }
    if (resolved.kind == MountKind::Device) return -linux_abi::kEacces;
    const std::string package_root = "/data/data/" + impl.package_name;
    if (!allow_root && resolved.virtual_path == package_root) return -linux_abi::kEbusy;
    (void)raw_virtual;
    return 0;
}

}  // namespace

std::int64_t resolve_guest_path(Impl& impl, int dirfd, const std::string& raw,
                                bool allow_final_symlink, ResolvedPath& out) {
    return resolve_path(impl, dirfd, raw, allow_final_symlink, out);
}

std::int64_t writable_guest_path(Impl& impl, const std::string& raw,
                                 const ResolvedPath& resolved, bool allow_root) {
    return writable_host_path(impl, raw, resolved, allow_root);
}

std::shared_ptr<OpenFile> lookup_fd(Impl& impl, int fd) {
    std::lock_guard<std::mutex> lock(impl.mutex);
    const auto iterator = impl.fds.find(fd);
    if (iterator == impl.fds.end()) return nullptr;
    return iterator->second;
}

int install_fd(Impl& impl, std::shared_ptr<OpenFile> file, bool cloexec) {
    std::lock_guard<std::mutex> lock(impl.mutex);
    const int fd = lowest_free_fd_locked(impl, 0);
    if (fd < 0) return -1;
    impl.fds.emplace(fd, std::move(file));
    impl.fd_cloexec[fd] = cloexec;
    return fd;
}

std::int64_t apply_file_status_flags(OpenFile& file, std::uint64_t linux_flags) {
    if ((file.kind == OpenFile::Kind::HostFile ||
         file.kind == OpenFile::Kind::Socket) &&
        file.host_fd >= 0) {
        int host_flags = 0;
#ifdef O_APPEND
        if ((linux_flags & linux_abi::kOAppend) != 0) host_flags |= O_APPEND;
#endif
#ifdef O_NONBLOCK
        if ((linux_flags & linux_abi::kONonblock) != 0) host_flags |= O_NONBLOCK;
#endif
#ifdef F_SETFL
        if (::fcntl(file.host_fd, F_SETFL, host_flags) != 0) {
            return fail_host_errno(errno);
        }
#endif
    }
    file.linux_flags = linux_flags;
    return 0;
}

std::int64_t Impl::handle_files(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysOpenat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t guest_flags = args[2];
        const std::uint64_t mode = args[3];

        if (!valid_open_flags(guest_flags)) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;

        ResolvedPath resolved;
        error = resolve_path(*this, dirfd, raw, false, resolved);
        if (error != 0) return error;

        const std::uint64_t access = guest_flags & linux_abi::kOAccmode;
        const bool writable = access != linux_abi::kORdonly;
        const bool creating = (guest_flags & linux_abi::kOCreat) != 0;
        const bool exclusive = (guest_flags & linux_abi::kOExcl) != 0;
        const bool truncating = (guest_flags & linux_abi::kOTrunc) != 0;
        const bool cloexec = (guest_flags & linux_abi::kOCloexec) != 0;

        if (resolved.kind == MountKind::SyntheticDir) {
            if (creating && exclusive) return -linux_abi::kEexist;
            if (writable || truncating) return -linux_abi::kEisdir;
            std::shared_ptr<OpenFile> file;
            error = make_directory_file(*this, resolved.virtual_path, nullptr,
                                        resolved.entries, file);
            if (error != 0) return error;
            file->linux_flags = stored_linux_flags(guest_flags);
            const int fd = install_fd(*this, std::move(file), cloexec);
            return fd < 0 ? -linux_abi::kEmfile : fd;
        }

        if (resolved.kind == MountKind::Device) {
            if (creating && exclusive) return -linux_abi::kEexist;
            if ((guest_flags & linux_abi::kODirectory) != 0) return -linux_abi::kEnotdir;
            if (writable && creating) {
                // Creation on an existing device node is allowed unless O_EXCL.
            }
            std::uint64_t host_guest_flags = guest_flags & ~linux_abi::kOCreat;
            const int host_fd = ::open(resolved.host_path.string().c_str(),
                                       translate_host_open_flags(host_guest_flags), 0);
            if (host_fd < 0) return fail_host_errno(errno);
            if (cloexec) {
                ::fcntl(host_fd, F_SETFD, FD_CLOEXEC);
            }
            auto file = std::make_shared<OpenFile>();
            file->kind = OpenFile::Kind::HostFile;
            file->host_fd = host_fd;
            file->owns_host_fd = true;
            file->linux_flags = stored_linux_flags(guest_flags);
            file->virtual_path = resolved.virtual_path;
            file->host_path = resolved.host_path;
            file->device_node = true;
            const int fd = install_fd(*this, std::move(file), cloexec);
            if (fd < 0) {
                ::close(host_fd);
                return -linux_abi::kEmfile;
            }
            return fd;
        }

        if (resolved.kind == MountKind::HostSystem) {
            if (writable || creating || truncating) return -linux_abi::kErofs;
        }

        // HostData or read-only HostSystem. No symlink is followed.
        const bool exists = resolved.host_exists;
        if (exists && resolved.host_is_symlink) return -linux_abi::kEloop;
        if (exists && resolved.host_is_dir) {
            if (creating && exclusive) return -linux_abi::kEexist;
            if (writable || truncating) return -linux_abi::kEisdir;
            std::shared_ptr<OpenFile> file;
            error = make_directory_file(*this, resolved.virtual_path, &resolved.host_path,
                                        {}, file);
            if (error != 0) return error;
            file->linux_flags = stored_linux_flags(guest_flags);
            file->read_only = resolved.kind == MountKind::HostSystem;
            const int fd = install_fd(*this, std::move(file), cloexec);
            return fd < 0 ? -linux_abi::kEmfile : fd;
        }
        if ((guest_flags & linux_abi::kODirectory) != 0 && exists) {
            return -linux_abi::kEnotdir;
        }
        const bool host_creating = creating && !exists;
        mode_t create_mode = static_cast<mode_t>(mode & 07777U);
        if (host_creating) {
            std::lock_guard<std::mutex> lock(mutex);
            create_mode = static_cast<mode_t>(create_mode &
                                              ~static_cast<mode_t>(umask_value));
        }
        const int host_fd = ::open(resolved.host_path.string().c_str(),
                                   translate_host_open_flags(guest_flags), create_mode);
        if (host_fd < 0) return fail_host_errno(errno);
        if (host_creating && ::fchmod(host_fd, create_mode) != 0) {
            const int error = errno;
            ::close(host_fd);
            return fail_host_errno(error);
        }
        if (cloexec) {
            ::fcntl(host_fd, F_SETFD, FD_CLOEXEC);
        }
        auto file = std::make_shared<OpenFile>();
        file->kind = OpenFile::Kind::HostFile;
        file->host_fd = host_fd;
        file->owns_host_fd = true;
        file->linux_flags = stored_linux_flags(guest_flags);
        file->virtual_path = resolved.virtual_path;
        file->host_path = resolved.host_path;
        file->read_only = resolved.kind == MountKind::HostSystem;
        const int fd = install_fd(*this, std::move(file), cloexec);
        if (fd < 0) {
            ::close(host_fd);
            return -linux_abi::kEmfile;
        }
        return fd;
    }

    if (number == linux_abi::kSysClose) {
        const int fd = static_cast<int>(static_cast<std::int32_t>(args[0]));
        std::lock_guard<std::mutex> lock(mutex);
        if (fds.find(fd) == fds.end()) return -linux_abi::kEbadf;
        close_fd_locked(*this, fd);
        return 0;
    }

    if (number == linux_abi::kSysRead) {
        return do_read(*this, static_cast<std::int32_t>(args[0]), args[1],
                       static_cast<std::size_t>(args[2]));
    }
    if (number == linux_abi::kSysWrite) {
        return do_write(*this, static_cast<std::int32_t>(args[0]), args[1],
                        static_cast<std::size_t>(args[2]));
    }
    if (number == linux_abi::kSysPread64) {
        return do_pread(*this, static_cast<std::int32_t>(args[0]), args[1],
                        static_cast<std::size_t>(args[2]),
                        static_cast<std::int64_t>(args[3]));
    }
    if (number == linux_abi::kSysPwrite64) {
        return do_pwrite(*this, static_cast<std::int32_t>(args[0]), args[1],
                         static_cast<std::size_t>(args[2]),
                         static_cast<std::int64_t>(args[3]));
    }

    if (number == linux_abi::kSysReadv || number == linux_abi::kSysWritev) {
        const int fd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t iov_address = args[1];
        const std::int64_t raw_count = static_cast<std::int64_t>(args[2]);
        if (raw_count < 0 || static_cast<std::uint64_t>(raw_count) > linux_abi::kUioMaxIov) {
            return -linux_abi::kEinval;
        }
        if (raw_count == 0) return 0;
        const std::size_t count = static_cast<std::size_t>(raw_count);
        std::vector<linux_abi::LinuxIovec> vectors(count);
        const std::int64_t copy_error =
            read_guest_bytes(iov_address, vectors.data(), count * sizeof(linux_abi::LinuxIovec));
        if (copy_error != 0) return copy_error;
        std::int64_t total = 0;
        for (const auto& vector : vectors) {
            if (vector.iov_len == 0) continue;
            const std::int64_t result =
                number == linux_abi::kSysReadv
                    ? do_read(*this, fd, vector.iov_base,
                              static_cast<std::size_t>(vector.iov_len))
                    : do_write(*this, fd, vector.iov_base,
                               static_cast<std::size_t>(vector.iov_len));
            if (result < 0) {
                return total > 0 ? total : result;
            }
            if (result > std::numeric_limits<std::int64_t>::max() - total) {
                return -linux_abi::kEinval;
            }
            total += result;
            if (static_cast<std::uint64_t>(result) < vector.iov_len) break;
        }
        return total;
    }

    if (number == linux_abi::kSysLseek) {
        const int fd = static_cast<std::int32_t>(args[0]);
        const std::int64_t offset = static_cast<std::int64_t>(args[1]);
        const int whence = static_cast<int>(args[2]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        if (file->kind == OpenFile::Kind::Directory || file->kind == OpenFile::Kind::Socket) {
            return -linux_abi::kEspipe;
        }
        if (whence < 0 || whence > 2) return -linux_abi::kEinval;
        if (file->kind == OpenFile::Kind::Epoll) return 0;
        if (file->kind == OpenFile::Kind::Memfd) {
            std::lock_guard<std::mutex> lock(mutex);
            std::int64_t base = 0;
            if (whence == 0) {
                base = 0;
            } else if (whence == 1) {
                base = static_cast<std::int64_t>(file->mem_pos);
            } else {
                base = static_cast<std::int64_t>(file->mem_data.size());
            }
            if ((offset > 0 && base > std::numeric_limits<std::int64_t>::max() - offset) ||
                (offset < 0 && base < std::numeric_limits<std::int64_t>::min() - offset)) {
                return -linux_abi::kEinval;
            }
            const std::int64_t next = base + offset;
            if (next < 0) return -linux_abi::kEinval;
            file->mem_pos = static_cast<std::size_t>(next);
            return next;
        }
        const off_t result = ::lseek(file->host_fd, offset, whence);
        if (result < 0) return fail_host_errno(errno);
        return static_cast<std::int64_t>(result);
    }

    if (number == linux_abi::kSysFstat) {
        const int fd = static_cast<std::int32_t>(args[0]);
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        linux_abi::LinuxStat stat_value{};
        const std::int64_t error = fstat_file(*this, *file, stat_value);
        if (error != 0) return error;
        return write_guest(args[1], stat_value);
    }

    if (number == linux_abi::kSysNewfstatat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t stat_address = args[2];
        const std::uint64_t flags = args[3];
        const std::uint64_t allowed_flags = linux_abi::kAtSymlinkNofollow |
                                            linux_abi::kAtNoAutomount |
                                            linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        if (stat_address == 0) return -linux_abi::kEfault;
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) {
            if ((flags & linux_abi::kAtEmptyPath) == 0 || dirfd == linux_abi::kAtFdcwd) {
                return -linux_abi::kEnoent;
            }
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            linux_abi::LinuxStat stat_value{};
            error = fstat_file(*this, *file, stat_value);
            if (error != 0) return error;
            return write_guest(stat_address, stat_value);
        }
        ResolvedPath resolved;
        const bool nofollow = (flags & linux_abi::kAtSymlinkNofollow) != 0;
        error = resolve_path(*this, dirfd, raw, nofollow, resolved);
        if (error != 0) return error;
        linux_abi::LinuxStat stat_value{};
        error = stat_resolved(*this, resolved, nofollow, stat_value);
        if (error != 0) return error;
        return write_guest(stat_address, stat_value);
    }

    if (number == linux_abi::kSysGetdents64) {
        const int fd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t buffer_address = args[1];
        const std::uint64_t buffer_size = args[2];
        if (buffer_size == 0) return -linux_abi::kEinval;
        if (buffer_address == 0) return -linux_abi::kEfault;
        auto file = lookup_fd(*this, fd);
        if (!file) return -linux_abi::kEbadf;
        if (file->kind != OpenFile::Kind::Directory) return -linux_abi::kEnotdir;
        std::lock_guard<std::mutex> lock(mutex);
        std::vector<std::uint8_t> output;
        output.reserve(std::min<std::size_t>(static_cast<std::size_t>(buffer_size), 65536));
        const std::size_t limit = static_cast<std::size_t>(buffer_size);
        std::size_t index = file->dir_index;
        while (index < file->dir_entries.size()) {
            const DirEntry& entry = file->dir_entries[index];
            const std::size_t name_length = entry.name.size();
            const std::size_t raw_length = 19 + name_length + 1;
            const std::size_t record_length = (raw_length + 7) & ~std::size_t(7);
            if (output.size() + record_length > limit) {
                if (output.empty()) return -linux_abi::kEinval;
                break;
            }
            const std::size_t start = output.size();
            output.resize(start + record_length, 0);
            auto* header = reinterpret_cast<linux_abi::LinuxDirent64Header*>(output.data() + start);
            header->d_ino = entry.ino;
            header->d_off = static_cast<std::int64_t>(index + 1);
            header->d_reclen = static_cast<std::uint16_t>(record_length);
            header->d_type = entry.type;
            std::memcpy(output.data() + start + 19, entry.name.data(), name_length);
            output[start + 19 + name_length] = '\0';
            ++index;
        }
        if (output.empty()) return 0;
        const std::int64_t write_error =
            write_guest_bytes(buffer_address, output.data(), output.size());
        if (write_error != 0) return write_error;
        file->dir_index = index;
        return static_cast<std::int64_t>(output.size());
    }

    if (number == linux_abi::kSysMkdirat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t mode = args[2];
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        error = writable_host_path(*this, raw, resolved, true);
        if (error != 0) return error;
        if (resolved.kind != MountKind::HostData) return -linux_abi::kEexist;
        if (resolved.host_exists && !resolved.host_is_symlink) return -linux_abi::kEexist;
        mode_t create_mode;
        {
            std::lock_guard<std::mutex> lock(mutex);
            create_mode = static_cast<mode_t>(mode & 07777U) &
                          ~static_cast<mode_t>(umask_value);
        }
        const std::string native = resolved.host_path.string();
        if (::mkdir(native.c_str(), create_mode) != 0) {
            return fail_host_errno(errno);
        }
        // The host umask also applies to mkdir(2); normalize to the guest
        // mode so the guest's own umask is the only mask that takes effect.
        if (::chmod(native.c_str(), create_mode) != 0) {
            const int error = errno;
            ::rmdir(native.c_str());
            return fail_host_errno(error);
        }
        return 0;
    }

    if (number == linux_abi::kSysUnlinkat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t flags = args[2];
        if ((flags & ~linux_abi::kAtRemovedir) != 0) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath resolved;
        error = resolve_path(*this, dirfd, raw, true, resolved);
        if (error != 0) return error;
        error = writable_host_path(*this, raw, resolved, false);
        if (error != 0) return error;
        if (resolved.kind != MountKind::HostData) return -linux_abi::kEacces;
        if (resolved.kind == MountKind::HostData && resolved.virtual_path == "/data/data/" + package_name) {
            return -linux_abi::kEbusy;
        }
        const std::string native = resolved.host_path.string();
        if ((flags & linux_abi::kAtRemovedir) != 0) {
            if (::rmdir(native.c_str()) != 0) return fail_host_errno(errno);
        } else {
            if (::unlink(native.c_str()) != 0) return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysRenameat || number == linux_abi::kSysRenameat2) {
        const int olddirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t old_path_address = args[1];
        const int newdirfd = static_cast<std::int32_t>(args[2]);
        const std::uint64_t new_path_address = args[3];
        const std::uint64_t flags =
            number == linux_abi::kSysRenameat ? 0 : args[4];
        if ((flags & ~linux_abi::kRenameNoreplace) != 0) return -linux_abi::kEinval;
        std::string old_raw;
        std::string new_raw;
        std::int64_t error = read_path_arg(olddirfd, old_path_address, old_raw);
        if (error != 0) return error;
        error = read_path_arg(newdirfd, new_path_address, new_raw);
        if (error != 0) return error;
        if (old_raw.empty() || new_raw.empty()) return -linux_abi::kEnoent;
        ResolvedPath old_resolved;
        error = resolve_path(*this, olddirfd, old_raw, true, old_resolved);
        if (error != 0) return error;
        ResolvedPath new_resolved;
        error = resolve_path(*this, newdirfd, new_raw, true, new_resolved);
        if (error != 0) return error;
        error = writable_host_path(*this, old_raw, old_resolved, false);
        if (error != 0) return error;
        error = writable_host_path(*this, new_raw, new_resolved, false);
        if (error != 0) return error;
        if (old_resolved.kind != MountKind::HostData ||
            new_resolved.kind != MountKind::HostData) {
            return -linux_abi::kExdev;
        }
        if (old_resolved.virtual_path == "/data/data/" + package_name ||
            new_resolved.virtual_path == "/data/data/" + package_name) {
            return -linux_abi::kEbusy;
        }
        if ((flags & linux_abi::kRenameNoreplace) != 0) {
            struct stat st {};
            if (::lstat(new_resolved.host_path.string().c_str(), &st) == 0) {
                return -linux_abi::kEexist;
            }
            if (errno != ENOENT) return fail_host_errno(errno);
        }
        if (::rename(old_resolved.host_path.string().c_str(),
                     new_resolved.host_path.string().c_str()) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysFaccessat || number == linux_abi::kSysFaccessat2) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t mode = args[2];
        const std::uint64_t flags = number == linux_abi::kSysFaccessat2 ? args[3] : 0;
        if ((mode & ~(linux_abi::kRok | linux_abi::kWok | linux_abi::kXok)) != 0) {
            return -linux_abi::kEinval;
        }
        const std::uint64_t allowed_flags = linux_abi::kAtEaccess |
                                            linux_abi::kAtSymlinkNofollow |
                                            linux_abi::kAtEmptyPath;
        if ((flags & ~allowed_flags) != 0) return -linux_abi::kEinval;
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) {
            if ((flags & linux_abi::kAtEmptyPath) == 0 || dirfd == linux_abi::kAtFdcwd) {
                return -linux_abi::kEnoent;
            }
            auto file = lookup_fd(*this, dirfd);
            if (!file) return -linux_abi::kEbadf;
            if (mode == linux_abi::kFok) return 0;
            if (file->kind == OpenFile::Kind::Directory) {
                if ((mode & linux_abi::kWok) != 0) return -linux_abi::kEacces;
                return 0;
            }
            return 0;
        }
        ResolvedPath resolved;
        const bool nofollow = (flags & linux_abi::kAtSymlinkNofollow) != 0;
        error = resolve_path(*this, dirfd, raw, nofollow, resolved);
        if (error != 0) return error;
        if (resolved.kind == MountKind::SyntheticDir) {
            if (mode == linux_abi::kFok) return 0;
            if ((mode & linux_abi::kWok) != 0) return -linux_abi::kEacces;
            return 0;
        }
        if (resolved.kind == MountKind::HostSystem) {
            // Verify existence first, even for write checks on the read-only
            // mount; missing paths return ENOENT, not EROFS.
            std::error_code exists_ec;
            const bool exists = std::filesystem::exists(resolved.host_path, exists_ec);
            if (!resolved.host_exists && !exists) return -linux_abi::kEnoent;
            if ((mode & linux_abi::kWok) != 0) return -linux_abi::kErofs;
        }
        if (mode == linux_abi::kFok) {
            if (resolved.kind == MountKind::Device) {
                struct stat st {};
                if (::stat(resolved.host_path.string().c_str(), &st) != 0) {
                    return fail_host_errno(errno);
                }
                return 0;
            }
            if (resolved.kind == MountKind::HostData || resolved.kind == MountKind::HostSystem) {
                struct stat st {};
                if (::lstat(resolved.host_path.string().c_str(), &st) != 0) {
                    return fail_host_errno(errno);
                }
                return 0;
            }
            return 0;
        }
        int host_mode = 0;
        if ((mode & linux_abi::kRok) != 0) host_mode |= R_OK;
        if ((mode & linux_abi::kWok) != 0) host_mode |= W_OK;
        if ((mode & linux_abi::kXok) != 0) host_mode |= X_OK;
        if (::access(resolved.host_path.string().c_str(), host_mode) != 0) {
            return fail_host_errno(errno);
        }
        return 0;
    }

    if (number == linux_abi::kSysDup) {
        const int oldfd = static_cast<std::int32_t>(args[0]);
        std::lock_guard<std::mutex> lock(mutex);
        const auto iterator = fds.find(oldfd);
        if (iterator == fds.end()) return -linux_abi::kEbadf;
        const int newfd = lowest_free_fd_locked(*this, 0);
        if (newfd < 0) return -linux_abi::kEmfile;
        fds.emplace(newfd, iterator->second);
        fd_cloexec[newfd] = false;
        return newfd;
    }

    if (number == linux_abi::kSysDup3) {
        const int oldfd = static_cast<std::int32_t>(args[0]);
        const int newfd = static_cast<std::int32_t>(args[1]);
        const std::uint64_t flags = args[2];
        if ((flags & ~linux_abi::kOCloexec) != 0) return -linux_abi::kEinval;
        if (oldfd == newfd) return -linux_abi::kEinval;
        if (newfd < 0) return -linux_abi::kEbadf;
        std::lock_guard<std::mutex> lock(mutex);
        if (fd_number_out_of_limit(*this, newfd)) return -linux_abi::kEbadf;
        const auto iterator = fds.find(oldfd);
        if (iterator == fds.end()) return -linux_abi::kEbadf;
        close_fd_locked(*this, newfd);
        fds.emplace(newfd, iterator->second);
        fd_cloexec[newfd] = (flags & linux_abi::kOCloexec) != 0;
        return newfd;
    }

    if (number == linux_abi::kSysFcntl) {
        const int fd = static_cast<std::int32_t>(args[0]);
        const int command = static_cast<std::int32_t>(args[1]);
        const std::uint64_t argument = args[2];
        std::lock_guard<std::mutex> lock(mutex);
        const auto iterator = fds.find(fd);
        if (iterator == fds.end()) return -linux_abi::kEbadf;
        auto& file = iterator->second;
        if (command == linux_abi::kFDupfd || command == linux_abi::kFDupfdCloexec) {
            if (static_cast<std::int64_t>(argument) < 0 ||
                argument > static_cast<std::uint64_t>(INT_MAX)) {
                return -linux_abi::kEinval;
            }
            if (fd_number_out_of_limit(*this, static_cast<int>(argument))) {
                return -linux_abi::kEinval;
            }
            const int newfd = lowest_free_fd_locked(*this, static_cast<int>(argument));
            if (newfd < 0) return -linux_abi::kEmfile;
            fds.emplace(newfd, file);
            fd_cloexec[newfd] = command == linux_abi::kFDupfdCloexec;
            return newfd;
        }
        if (command == linux_abi::kFGetfd) {
            return fd_cloexec[fd] ? static_cast<std::int64_t>(linux_abi::kFdCloexec) : 0;
        }
        if (command == linux_abi::kFSetfd) {
            fd_cloexec[fd] = (argument & linux_abi::kFdCloexec) != 0;
            return 0;
        }
        if (command == linux_abi::kFGetfl) {
            return static_cast<std::int64_t>(file->linux_flags);
        }
        if (command == linux_abi::kFSetfl) {
            const std::uint64_t changeable = linux_abi::kOAppend | linux_abi::kONonblock;
            const std::uint64_t updated =
                (file->linux_flags & ~changeable) | (argument & changeable);
            return apply_file_status_flags(*file, updated);
        }
        return -linux_abi::kEinval;
    }

    if (number == linux_abi::kSysGetcwd) {
        const std::uint64_t buffer_address = args[0];
        const std::uint64_t size = args[1];
        if (buffer_address == 0) return -linux_abi::kEfault;
        std::string cwd_snapshot;
        {
            std::lock_guard<std::mutex> lock(mutex);
            cwd_snapshot = cwd;
        }
        if (size < cwd_snapshot.size() + 1) return -linux_abi::kErange;
        const std::int64_t error =
            write_guest_bytes(buffer_address, cwd_snapshot.data(), cwd_snapshot.size() + 1);
        if (error != 0) return error;
        return static_cast<std::int64_t>(cwd_snapshot.size() + 1);
    }

    if (number == linux_abi::kSysReadlinkat) {
        const int dirfd = static_cast<std::int32_t>(args[0]);
        const std::uint64_t path_address = args[1];
        const std::uint64_t buffer_address = args[2];
        // The kernel takes bufsiz as a signed 32-bit int; zero or negative
        // values (and values whose low 32 bits are) are EINVAL.
        const std::uint32_t raw_buffer_size = static_cast<std::uint32_t>(args[3] & 0xffffffffULL);
        if (raw_buffer_size == 0 || raw_buffer_size > 0x7fffffffU) {
            return -linux_abi::kEinval;
        }
        const std::uint64_t buffer_size = raw_buffer_size;
        std::string raw;
        std::int64_t error = read_path_arg(dirfd, path_address, raw);
        if (error != 0) return error;
        if (raw.empty()) return -linux_abi::kEnoent;

        std::string base;
        if (raw[0] == '/') {
            base = "/";
        } else {
            error = base_for_dirfd(*this, dirfd, base);
            if (error != 0) return error;
        }
        std::string combined = base.empty() ? "/" : base;
        if (combined.back() != '/') combined.push_back('/');
        combined += raw;
        if (combined.size() >= linux_abi::kPathMax) return -linux_abi::kEnametoolong;

        // Walk the path without collapsing a suffix after /proc/self/cwd or
        // /proc/self/fd/<n>: a trailing slash, "." or ".." must resolve like
        // Linux (EINVAL for a directory, ENOTDIR for a file).
        auto synthetic_link_kind = [](const std::vector<std::string>& parts) -> int {
            if (parts.size() == 3 && parts[0] == "proc" && parts[1] == "self" &&
                parts[2] == "cwd") {
                return 1;
            }
            if (parts.size() == 4 && parts[0] == "proc" && parts[1] == "self" &&
                parts[2] == "fd") {
                return 2;
            }
            return 0;
        };
        const bool trailing_slash = combined.back() == '/';
        std::vector<std::string> stack;
        std::vector<std::string> suffix;
        bool collecting_suffix = false;
        std::size_t cursor = 0;
        while (cursor < combined.size()) {
            const std::size_t slash = combined.find('/', cursor);
            const std::size_t end = slash == std::string::npos ? combined.size() : slash;
            const std::string component = combined.substr(cursor, end - cursor);
            cursor = end == combined.size() ? combined.size() : end + 1;
            if (component.empty()) continue;
            if (!collecting_suffix && synthetic_link_kind(stack) != 0) {
                collecting_suffix = true;
            }
            if (collecting_suffix) {
                suffix.push_back(component);
                continue;
            }
            if (component == ".") continue;
            if (component == "..") {
                const bool at_package =
                    stack.size() == 3 && stack[0] == "data" && stack[1] == "data";
                const bool at_system = stack.size() == 1 && stack[0] == "system";
                const bool at_dev = stack.size() == 1 && stack[0] == "dev";
                const bool at_data_data =
                    stack.size() == 2 && stack[0] == "data" && stack[1] == "data";
                if (at_package || at_system || at_dev || at_data_data) {
                    return -linux_abi::kEacces;
                }
                if (!stack.empty()) stack.pop_back();
                continue;
            }
            if (component.size() > 255) return -linux_abi::kEnametoolong;
            stack.push_back(component);
        }

        const auto write_host_symlink = [&](const std::filesystem::path& path) -> std::int64_t {
            char link_target[linux_abi::kPathMax];
            const ssize_t length =
                ::readlink(path.string().c_str(), link_target, sizeof(link_target));
            if (length < 0) return fail_host_errno(errno);
            const std::uint64_t count = std::min<std::uint64_t>(
                static_cast<std::uint64_t>(length), buffer_size);
            if (count > 0) {
                const std::int64_t write_error = write_guest_bytes(
                    buffer_address, link_target, static_cast<std::size_t>(count));
                if (write_error != 0) return write_error;
            }
            return static_cast<std::int64_t>(count);
        };

        const int link_kind = synthetic_link_kind(stack);
        if (link_kind == 0) {
            ResolvedPath resolved;
            error = resolve_path(*this, dirfd, raw, true, resolved);
            if (error != 0) return error;
            if (!resolved.host_exists) return -linux_abi::kEnoent;
            if (resolved.host_is_symlink) return write_host_symlink(resolved.host_path);
            return -linux_abi::kEinval;
        }

        std::string target;
        bool target_is_directory = false;
        if (link_kind == 1) {
            {
                std::lock_guard<std::mutex> lock(mutex);
                target = cwd;
            }
            target_is_directory = true;
        } else {
            const std::string& digits = stack[3];
            std::uint64_t fd_value = 0;
            for (char c : digits) {
                if (c < '0' || c > '9') return -linux_abi::kEnoent;
                fd_value = fd_value * 10 + static_cast<std::uint64_t>(c - '0');
                if (fd_value > static_cast<std::uint64_t>(INT_MAX)) {
                    return -linux_abi::kEnoent;
                }
            }
            const int fd = static_cast<int>(fd_value);
            std::lock_guard<std::mutex> lock(mutex);
            const auto iterator = fds.find(fd);
            if (iterator == fds.end()) return -linux_abi::kEnoent;
            target = iterator->second->virtual_path;
            target_is_directory = iterator->second->kind == OpenFile::Kind::Directory;
            if (target.empty()) {
                if (fd == 0) {
                    target = "/dev/stdin";
                } else if (fd == 1) {
                    target = "/dev/stdout";
                } else if (fd == 2) {
                    target = "/dev/stderr";
                } else {
                    target = "/dev/null";
                }
            }
        }
        if (target.empty()) return -linux_abi::kEnoent;
        const auto write_target = [&]() -> std::int64_t {
            const std::uint64_t count = std::min<std::uint64_t>(
                static_cast<std::uint64_t>(target.size()), buffer_size);
            if (count > 0) {
                const std::int64_t write_error = write_guest_bytes(
                    buffer_address, target.data(), static_cast<std::size_t>(count));
                if (write_error != 0) return write_error;
            }
            return static_cast<std::int64_t>(count);
        };
        if (suffix.empty() && !trailing_slash) return write_target();
        if (!target_is_directory) return -linux_abi::kEnotdir;
        if (trailing_slash && suffix.empty()) return -linux_abi::kEinval;
        bool only_dots = true;
        for (const std::string& component : suffix) {
            if (component != "." && component != "..") {
                only_dots = false;
                break;
            }
        }
        if (only_dots) return -linux_abi::kEinval;

        // Resolve the suffix against the directory the synthetic link points
        // to, using the normal guest path rules.
        std::string actual = target;
        for (const std::string& component : suffix) {
            if (actual.empty() || actual.back() != '/') actual.push_back('/');
            actual += component;
        }
        ResolvedPath resolved;
        error = resolve_path(*this, static_cast<int>(linux_abi::kAtFdcwd), actual, true, resolved);
        if (error != 0) return error;
        if (!resolved.host_exists) return -linux_abi::kEnoent;
        if (resolved.host_is_symlink) return write_host_symlink(resolved.host_path);
        return -linux_abi::kEinval;
    }

    if (number == linux_abi::kSysMemfdCreate) {
        std::string name;
        std::int64_t error = read_guest_cstring(args[0], name);
        if (error != 0) return error;
        const std::uint64_t flags = args[1];
        if ((flags & ~static_cast<std::uint64_t>(1)) != 0) return -linux_abi::kEinval;
        if (name.size() > 249) return -linux_abi::kEnametoolong;
        auto file = std::make_shared<OpenFile>();
        file->kind = OpenFile::Kind::Memfd;
        file->virtual_path = "/memfd:" + name;
        file->linux_flags = linux_abi::kORdwr;
        {
            std::lock_guard<std::mutex> lock(mutex);
            file->mem_uid = fsuid;
            file->mem_gid = fsgid;
        }
        linux_abi::LinuxTimespec now{};
        if (current_timespec(linux_abi::kClockRealtime, now) == 0) {
            file->mem_atime_sec = now.tv_sec;
            file->mem_mtime_sec = now.tv_sec;
            file->mem_ctime_sec = now.tv_sec;
            file->mem_atime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
            file->mem_mtime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
            file->mem_ctime_nsec = static_cast<std::uint64_t>(now.tv_nsec);
        }
        const int fd = install_fd(*this, std::move(file), (flags & 1) != 0);
        return fd < 0 ? -linux_abi::kEmfile : fd;
    }

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
