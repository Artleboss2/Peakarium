// SPDX-License-Identifier: GPL-2.0-or-later
// Polling: ppoll(2) and pselect6(2) over host descriptors and synthetic guest
// files. Signal masks are validated but not applied because signal delivery is
// not implemented yet; timeouts use host poll(2) millisecond resolution.

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <poll.h>
#include <vector>

namespace peakarium::syscall {
namespace {

// Regular-file-like readiness covers read and write bits only. Linux polls on
// directories and memfd do not report POLLPRI or band events as ready.
constexpr std::int16_t kSyntheticReadyMask = static_cast<std::int16_t>(
    linux_abi::kPollIn | linux_abi::kPollRdnorm | linux_abi::kPollOut |
    linux_abi::kPollWrnorm);
constexpr std::int16_t kPollOutputOnlyMask = static_cast<std::int16_t>(
    linux_abi::kPollErr | linux_abi::kPollHup | linux_abi::kPollNval);

short host_events_from_guest(std::int16_t guest) {
    short host = 0;
    if ((guest & linux_abi::kPollIn) != 0) host |= POLLIN;
    if ((guest & linux_abi::kPollPri) != 0) host |= POLLPRI;
    if ((guest & linux_abi::kPollOut) != 0) host |= POLLOUT;
#ifdef POLLRDNORM
    if ((guest & linux_abi::kPollRdnorm) != 0) host |= POLLRDNORM;
#endif
#ifdef POLLRDBAND
    if ((guest & linux_abi::kPollRdb) != 0) host |= POLLRDBAND;
#endif
#ifdef POLLWRNORM
    if ((guest & linux_abi::kPollWrnorm) != 0) host |= POLLWRNORM;
#endif
#ifdef POLLWRBAND
    if ((guest & linux_abi::kPollWrb) != 0) host |= POLLWRBAND;
#endif
#ifdef POLLRDHUP
    if ((guest & linux_abi::kPollRdhup) != 0) host |= POLLRDHUP;
#endif
    return host;
}

std::int16_t guest_events_from_host(short host) {
    std::int16_t guest = 0;
    if ((host & POLLIN) != 0) guest |= linux_abi::kPollIn;
    if ((host & POLLPRI) != 0) guest |= linux_abi::kPollPri;
    if ((host & POLLOUT) != 0) guest |= linux_abi::kPollOut;
    if ((host & POLLERR) != 0) guest |= linux_abi::kPollErr;
    if ((host & POLLHUP) != 0) guest |= linux_abi::kPollHup;
    if ((host & POLLNVAL) != 0) guest |= linux_abi::kPollNval;
#ifdef POLLRDNORM
    if ((host & POLLRDNORM) != 0) guest |= linux_abi::kPollRdnorm;
#endif
#ifdef POLLRDBAND
    if ((host & POLLRDBAND) != 0) guest |= linux_abi::kPollRdb;
#endif
#ifdef POLLWRNORM
    if ((host & POLLWRNORM) != 0) guest |= linux_abi::kPollWrnorm;
#endif
#ifdef POLLWRBAND
    if ((host & POLLWRBAND) != 0) guest |= linux_abi::kPollWrb;
#endif
#ifdef POLLRDHUP
    if ((host & POLLRDHUP) != 0) guest |= linux_abi::kPollRdhup;
#endif
    return guest;
}

std::int64_t parse_timespec_timeout(std::uint64_t address, int& timeout_ms) {
    if (address == 0) {
        timeout_ms = -1;
        return 0;
    }
    linux_abi::LinuxTimespec ts{};
    const std::int64_t read_error = read_guest(address, ts);
    if (read_error != 0) return read_error;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) {
        return -linux_abi::kEinval;
    }
    if (ts.tv_sec > INT_MAX / 1000LL) {
        timeout_ms = INT_MAX;
        return 0;
    }
    const std::int64_t milliseconds =
        ts.tv_sec * 1000LL + (ts.tv_nsec + 999999LL) / 1000000LL;
    timeout_ms = milliseconds > INT_MAX ? INT_MAX : static_cast<int>(milliseconds);
    return 0;
}

struct PollEntry {
    std::shared_ptr<OpenFile> file;
    int host_index = -1;
};

// Wait for guest pollfd entries and fill revents. timeout_ms < 0 waits forever.
std::int64_t poll_guest_fds(Impl& impl, std::vector<linux_abi::LinuxPollfd>& fds,
                            int timeout_ms) {
    std::vector<PollEntry> entries(fds.size());
    std::vector<struct pollfd> host_fds;
    host_fds.reserve(fds.size());
    bool immediate = false;

    for (std::size_t i = 0; i < fds.size(); ++i) {
        fds[i].revents = 0;
        if (fds[i].fd < 0) continue;
        std::shared_ptr<OpenFile> file = lookup_fd(impl, fds[i].fd);
        if (!file) {
            fds[i].revents = linux_abi::kPollNval;
            immediate = true;
            continue;
        }
        entries[i].file = std::move(file);
        const OpenFile& open_file = *entries[i].file;
        switch (open_file.kind) {
            case OpenFile::Kind::HostFile:
            case OpenFile::Kind::Socket: {
                if (open_file.host_fd < 0) {
                    fds[i].revents = linux_abi::kPollNval;
                    immediate = true;
                    break;
                }
                struct pollfd entry {};
                entry.fd = open_file.host_fd;
                entry.events = host_events_from_guest(fds[i].events);
                entry.revents = 0;
                entries[i].host_index = static_cast<int>(host_fds.size());
                host_fds.push_back(entry);
                break;
            }
            case OpenFile::Kind::Directory:
            case OpenFile::Kind::Memfd: {
                const std::int16_t ready =
                    static_cast<std::int16_t>(fds[i].events & kSyntheticReadyMask);
                if (ready != 0) {
                    fds[i].revents = ready;
                    immediate = true;
                }
                break;
            }
        }
    }

    const int wait_ms = immediate ? 0 : timeout_ms;
    struct pollfd placeholder {};
    const int host_result =
        ::poll(host_fds.empty() ? &placeholder : host_fds.data(),
               static_cast<nfds_t>(host_fds.size()), wait_ms);
    if (host_result < 0) return fail_host_errno(errno);

    for (std::size_t i = 0; i < fds.size(); ++i) {
        if (entries[i].host_index < 0) continue;
        const short host_revents =
            host_fds[static_cast<std::size_t>(entries[i].host_index)].revents;
        const std::int16_t mapped = guest_events_from_host(host_revents);
        // Return only requested event bits plus error, hangup and invalid-fd
        // notifications; this also hides host aliases on Darwin.
        fds[i].revents = static_cast<std::int16_t>(
            mapped & static_cast<std::int16_t>(fds[i].events | kPollOutputOnlyMask));
    }

    std::int64_t ready = 0;
    for (const auto& entry : fds) {
        if (entry.revents != 0) ++ready;
    }
    return ready;
}

std::int64_t validate_poll_sigmask(std::uint64_t sigmask_address,
                                   std::uint64_t sigsetsize) {
    if (sigmask_address == 0) return 0;
    if (sigsetsize != 8) return -linux_abi::kEinval;
    std::uint64_t mask = 0;
    const std::int64_t read_error = read_guest(sigmask_address, mask);
    if (read_error != 0) return read_error;
    (void)mask;
    return 0;
}

std::int64_t validate_select_sigmask(std::uint64_t argument_address) {
    if (argument_address == 0) return 0;
    std::uint64_t parts[2] = {0, 0};
    const std::int64_t read_error =
        read_guest_bytes(argument_address, parts, sizeof(parts));
    if (read_error != 0) return read_error;
    if (parts[0] == 0) return 0;
    if (parts[1] != 8) return -linux_abi::kEinval;
    std::uint64_t mask = 0;
    const std::int64_t mask_error = read_guest(parts[0], mask);
    if (mask_error != 0) return mask_error;
    (void)mask;
    return 0;
}

bool bitmap_has(const std::array<unsigned char, linux_abi::kMaxSelectFds / 8>& bits,
                int fd) {
    return (bits[static_cast<std::size_t>(fd / 8)] &
            static_cast<unsigned char>(1U << (fd % 8))) != 0;
}

void bitmap_set(std::array<unsigned char, linux_abi::kMaxSelectFds / 8>& bits,
                int fd) {
    bits[static_cast<std::size_t>(fd / 8)] |=
        static_cast<unsigned char>(1U << (fd % 8));
}

using FdBitmap = std::array<unsigned char, linux_abi::kMaxSelectFds / 8>;

std::int64_t handle_ppoll(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t fds_address = args[0];
    const std::uint32_t nfds = static_cast<std::uint32_t>(args[1]);
    if (nfds > linux_abi::kMaxPollFds) return -linux_abi::kEinval;
    const std::int64_t sigmask_error =
        validate_poll_sigmask(args[3], args[4]);
    if (sigmask_error != 0) return sigmask_error;
    int timeout_ms = -1;
    const std::int64_t timeout_error =
        parse_timespec_timeout(args[2], timeout_ms);
    if (timeout_error != 0) return timeout_error;

    std::vector<linux_abi::LinuxPollfd> fds(nfds);
    if (nfds > 0) {
        const std::int64_t read_error =
            read_guest_bytes(fds_address, fds.data(), nfds * sizeof(linux_abi::LinuxPollfd));
        if (read_error != 0) return read_error;
    }
    const std::int64_t ready = poll_guest_fds(impl, fds, timeout_ms);
    if (ready < 0) return ready;
    if (nfds > 0) {
        const std::int64_t write_error =
            write_guest_bytes(fds_address, fds.data(), nfds * sizeof(linux_abi::LinuxPollfd));
        if (write_error != 0) return write_error;
    }
    return ready;
}

std::int64_t handle_pselect6(Impl& impl, const std::uint64_t* args) {
    const std::int32_t nfds = static_cast<std::int32_t>(args[0]);
    if (nfds < 0 || nfds > linux_abi::kMaxSelectFds) return -linux_abi::kEinval;
    const std::int64_t sigmask_error = validate_select_sigmask(args[5]);
    if (sigmask_error != 0) return sigmask_error;
    int timeout_ms = -1;
    const std::int64_t timeout_error = parse_timespec_timeout(args[4], timeout_ms);
    if (timeout_error != 0) return timeout_error;

    const std::uint64_t read_address = args[1];
    const std::uint64_t write_address = args[2];
    const std::uint64_t except_address = args[3];
    const std::size_t set_bytes =
        static_cast<std::size_t>(((static_cast<unsigned>(nfds) + 63U) / 64U) * 8U);
    FdBitmap read_bits{};
    FdBitmap write_bits{};
    FdBitmap except_bits{};
    if (set_bytes > 0) {
        if (read_address != 0) {
            const std::int64_t error =
                read_guest_bytes(read_address, read_bits.data(), set_bytes);
            if (error != 0) return error;
        }
        if (write_address != 0) {
            const std::int64_t error =
                read_guest_bytes(write_address, write_bits.data(), set_bytes);
            if (error != 0) return error;
        }
        if (except_address != 0) {
            const std::int64_t error =
                read_guest_bytes(except_address, except_bits.data(), set_bytes);
            if (error != 0) return error;
        }
    }

    if (nfds == 0) {
        std::vector<linux_abi::LinuxPollfd> none;
        const std::int64_t result = poll_guest_fds(impl, none, timeout_ms);
        return result < 0 ? result : 0;
    }

    std::vector<linux_abi::LinuxPollfd> fds;
    for (int fd = 0; fd < nfds; ++fd) {
        const bool want_read = read_address != 0 && bitmap_has(read_bits, fd);
        const bool want_write = write_address != 0 && bitmap_has(write_bits, fd);
        const bool want_except = except_address != 0 && bitmap_has(except_bits, fd);
        if (!want_read && !want_write && !want_except) continue;
        std::shared_ptr<OpenFile> file = lookup_fd(impl, fd);
        if (!file) return -linux_abi::kEbadf;
        if ((file->kind == OpenFile::Kind::HostFile ||
             file->kind == OpenFile::Kind::Socket) &&
            file->host_fd < 0) {
            return -linux_abi::kEbadf;
        }
        linux_abi::LinuxPollfd entry{};
        entry.fd = fd;
        if (want_read) entry.events |= linux_abi::kPollIn;
        if (want_write) entry.events |= linux_abi::kPollOut;
        if (want_except) entry.events |= linux_abi::kPollPri;
        fds.push_back(entry);
    }

    const std::int64_t wait_result = poll_guest_fds(impl, fds, timeout_ms);
    if (wait_result < 0) return wait_result;

    FdBitmap out_read{};
    FdBitmap out_write{};
    FdBitmap out_except{};
    std::int64_t ready_count = 0;
    for (const auto& entry : fds) {
        const std::int16_t revents = entry.revents;
        const bool readable =
            (revents & (linux_abi::kPollIn | linux_abi::kPollRdnorm |
                        linux_abi::kPollHup | linux_abi::kPollErr)) != 0;
        const bool writable =
            (revents & (linux_abi::kPollOut | linux_abi::kPollWrnorm |
                        linux_abi::kPollErr)) != 0;
        const bool excepted = (revents & linux_abi::kPollPri) != 0;
        if (read_address != 0 && bitmap_has(read_bits, entry.fd) && readable) {
            bitmap_set(out_read, entry.fd);
            ++ready_count;
        }
        if (write_address != 0 && bitmap_has(write_bits, entry.fd) && writable) {
            bitmap_set(out_write, entry.fd);
            ++ready_count;
        }
        if (except_address != 0 && bitmap_has(except_bits, entry.fd) && excepted) {
            bitmap_set(out_except, entry.fd);
            ++ready_count;
        }
    }
    if (set_bytes > 0) {
        if (read_address != 0) {
            const std::int64_t error =
                write_guest_bytes(read_address, out_read.data(), set_bytes);
            if (error != 0) return error;
        }
        if (write_address != 0) {
            const std::int64_t error =
                write_guest_bytes(write_address, out_write.data(), set_bytes);
            if (error != 0) return error;
        }
        if (except_address != 0) {
            const std::int64_t error =
                write_guest_bytes(except_address, out_except.data(), set_bytes);
            if (error != 0) return error;
        }
    }
    return ready_count;
}

}  // namespace

std::int64_t Impl::handle_polling(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysPpoll) return handle_ppoll(*this, args);
    if (number == linux_abi::kSysPselect6) return handle_pselect6(*this, args);
    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
