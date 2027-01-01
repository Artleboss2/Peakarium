// SPDX-License-Identifier: GPL-2.0-or-later
// Descriptor ioctl v0: close-on-exec flags, non-blocking mode and read-ahead
// counts for guest descriptors. Interface and terminal ioctls are not part of
// v0; unsupported requests return the per-descriptor error Linux gives
// (-EINVAL on epoll and the random devices, -ENOTTY elsewhere).

#include "internal.hpp"

#include <cerrno>
#include <cstdint>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace peakarium::syscall {
namespace {

std::int64_t unsupported_ioctl_error(const OpenFile& file) {
    if (file.kind == OpenFile::Kind::Epoll) return -linux_abi::kEinval;
    if (file.kind == OpenFile::Kind::HostFile &&
        (file.virtual_path == "/dev/random" || file.virtual_path == "/dev/urandom")) {
        return -linux_abi::kEinval;
    }
    return -linux_abi::kEnotty;
}

std::int32_t remaining_to_int32(std::int64_t remaining) {
    // Linux writes the remaining-byte count as a 32-bit int; a position past
    // the end therefore appears as a negative value.
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(remaining));
}

#ifdef FIONREAD
std::int64_t host_fionread(int host_fd, std::uint64_t argument) {
    int bytes = 0;
    if (::ioctl(host_fd, FIONREAD, &bytes) != 0) return fail_host_errno(errno);
    if (argument == 0) return -linux_abi::kEfault;
    return write_guest(argument, static_cast<std::int32_t>(bytes));
}
#endif

std::int64_t ioctl_fionread(OpenFile& file, std::uint64_t argument) {
    if (file.kind == OpenFile::Kind::Directory) return -linux_abi::kEnotty;
    if (file.kind == OpenFile::Kind::Epoll) return -linux_abi::kEinval;
    if (file.kind == OpenFile::Kind::Memfd) {
        if (argument == 0) return -linux_abi::kEfault;
        const std::int64_t remaining =
            static_cast<std::int64_t>(file.mem_data.size()) -
            static_cast<std::int64_t>(file.mem_pos);
        return write_guest(argument, remaining_to_int32(remaining));
    }
    if (file.kind == OpenFile::Kind::HostFile) {
        if (file.virtual_path == "/dev/null") return -linux_abi::kEnotty;
        if (file.virtual_path == "/dev/random" ||
            file.virtual_path == "/dev/urandom") {
            return -linux_abi::kEinval;
        }
        if (file.host_fd < 0) return -linux_abi::kEbadf;
        struct stat st {};
        if (::fstat(file.host_fd, &st) != 0) return fail_host_errno(errno);
        if (S_ISREG(st.st_mode)) {
            if (argument == 0) return -linux_abi::kEfault;
            const off_t position = ::lseek(file.host_fd, 0, SEEK_CUR);
            if (position < 0) return fail_host_errno(errno);
            const std::int64_t remaining =
                static_cast<std::int64_t>(st.st_size) -
                static_cast<std::int64_t>(position);
            return write_guest(argument, remaining_to_int32(remaining));
        }
        if (S_ISDIR(st.st_mode)) return -linux_abi::kEnotty;
#ifdef FIONREAD
        return host_fionread(file.host_fd, argument);
#else
        return -linux_abi::kEnotty;
#endif
    }
    if (file.kind == OpenFile::Kind::Socket) {
        if (file.host_fd < 0) return -linux_abi::kEbadf;
#ifdef FIONREAD
        return host_fionread(file.host_fd, argument);
#else
        return -linux_abi::kEnotty;
#endif
    }
    return unsupported_ioctl_error(file);
}

}  // namespace

std::int64_t Impl::handle_ioctl(const std::uint64_t* args) {
    const int fd = static_cast<std::int32_t>(args[0]);
    // The AArch64 kernel takes the request as an unsigned int; high bits of
    // the register are ignored like on Linux.
    const std::uint32_t request = static_cast<std::uint32_t>(args[1]);
    const std::uint64_t argument = args[2];

    std::lock_guard<std::mutex> lock(mutex);
    const auto iterator = fds.find(fd);
    if (iterator == fds.end()) return -linux_abi::kEbadf;
    auto& file = iterator->second;

    if (request == linux_abi::kIoctlFioclex ||
        request == linux_abi::kIoctlFionclex) {
        fd_cloexec[fd] = request == linux_abi::kIoctlFioclex;
        return 0;
    }
    if (request == linux_abi::kIoctlFionbio) {
        std::int32_t enabled = 0;
        const std::int64_t read_error = read_guest(argument, enabled);
        if (read_error != 0) return read_error;
        const std::uint64_t updated =
            enabled != 0 ? (file->linux_flags | linux_abi::kONonblock)
                         : (file->linux_flags & ~linux_abi::kONonblock);
        return apply_file_status_flags(*file, updated);
    }
    if (request == linux_abi::kIoctlFionread) {
        return ioctl_fionread(*file, argument);
    }
    return unsupported_ioctl_error(*file);
}

}  // namespace peakarium::syscall
