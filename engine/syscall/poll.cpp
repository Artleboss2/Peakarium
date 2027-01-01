// SPDX-License-Identifier: GPL-2.0-or-later
// Polling: ppoll(2), pselect6(2) and epoll(7) over host descriptors and
// synthetic guest files. Signal masks are validated but not applied because
// signal delivery is not implemented yet; timeouts use host poll(2)
// millisecond resolution.

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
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
            case OpenFile::Kind::Epoll: {
                // Epoll descriptors are not wired to poll readiness in v0.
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

void signal_epoll_wake(const OpenFile& epoll) {
    if (epoll.epoll_wake_write < 0) return;
    const char byte = 1;
    const ssize_t result = ::write(epoll.epoll_wake_write, &byte, 1);
    (void)result;
}

void drain_epoll_wake(const OpenFile& epoll) {
    if (epoll.epoll_wake_read < 0) return;
    char buffer[64];
    while (::read(epoll.epoll_wake_read, buffer, sizeof(buffer)) > 0) {
    }
}

std::int64_t create_epoll_wake_pipe(int& read_fd, int& write_fd) {
    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) return fail_host_errno(errno);
    for (int fd : fds) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
            ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            const int error = errno;
            ::close(fds[0]);
            ::close(fds[1]);
            return fail_host_errno(error == 0 ? EIO : error);
        }
    }
    read_fd = fds[0];
    write_fd = fds[1];
    return 0;
}

std::int64_t handle_epoll_create1(Impl& impl, const std::uint64_t* args) {
    const std::uint32_t flags = static_cast<std::uint32_t>(args[0]);
    if ((flags & ~linux_abi::kEpollCloexec) != 0) return -linux_abi::kEinval;
    auto file = std::make_shared<OpenFile>();
    file->kind = OpenFile::Kind::Epoll;
    file->linux_flags = linux_abi::kORdwr;
    file->virtual_path = "anon_inode:[eventpoll]";
    const std::int64_t pipe_error =
        create_epoll_wake_pipe(file->epoll_wake_read, file->epoll_wake_write);
    if (pipe_error != 0) return pipe_error;
    const int fd =
        install_fd(impl, std::move(file), (flags & linux_abi::kEpollCloexec) != 0);
    return fd < 0 ? -linux_abi::kEmfile : fd;
}

void prune_epoll_registrations_locked(Impl& impl, OpenFile& epoll) {
    auto& registrations = epoll.epoll_registrations;
    registrations.erase(
        std::remove_if(registrations.begin(), registrations.end(),
                       [&impl](const OpenFile::EpollRegistration& registration) {
                           const auto iterator = impl.fds.find(registration.fd);
                           return iterator == impl.fds.end() ||
                                  iterator->second != registration.target;
                       }),
        registrations.end());
}

bool epoll_target_pollable(const OpenFile& file) {
    if (file.kind == OpenFile::Kind::Socket) return file.host_fd >= 0;
    if (file.kind != OpenFile::Kind::HostFile || file.host_fd < 0) return false;
    struct stat st {};
    if (::fstat(file.host_fd, &st) != 0) return false;
    // Linux refuses regular files and directories in epoll_ctl(ADD).
    return !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode);
}

std::int64_t handle_epoll_ctl(Impl& impl, const std::uint64_t* args) {
    const int epfd = static_cast<std::int32_t>(args[0]);
    const int op = static_cast<std::int32_t>(args[1]);
    const int fd = static_cast<std::int32_t>(args[2]);
    const std::uint64_t event_address = args[3];
    auto epoll = lookup_fd(impl, epfd);
    if (!epoll) return -linux_abi::kEbadf;
    if (epoll->kind != OpenFile::Kind::Epoll) return -linux_abi::kEinval;
    linux_abi::LinuxEpollEvent guest_event{};
    // Linux copies the event before it validates op and the target fd.
    if (op != linux_abi::kEpollCtlDel) {
        if (event_address == 0) return -linux_abi::kEfault;
        const std::int64_t read_error = read_guest(event_address, guest_event);
        if (read_error != 0) return read_error;
    }
    auto target = lookup_fd(impl, fd);
    if (!target) return -linux_abi::kEbadf;
    if (fd == epfd) return -linux_abi::kEinval;
    if (op != linux_abi::kEpollCtlAdd && op != linux_abi::kEpollCtlDel &&
        op != linux_abi::kEpollCtlMod) {
        return -linux_abi::kEinval;
    }
    if (op != linux_abi::kEpollCtlDel &&
        (guest_event.events & ~linux_abi::kEpollSupportedEvents) != 0) {
        return -linux_abi::kEinval;
    }
    if (target->kind == OpenFile::Kind::Epoll) return -linux_abi::kEopnotsupp;
    const bool pollable = op == linux_abi::kEpollCtlAdd ? epoll_target_pollable(*target)
                                                        : false;
    std::lock_guard<std::mutex> lock(impl.mutex);
    prune_epoll_registrations_locked(impl, *epoll);
    auto& registrations = epoll->epoll_registrations;
    const auto existing =
        std::find_if(registrations.begin(), registrations.end(),
                     [fd](const OpenFile::EpollRegistration& registration) {
                         return registration.fd == fd;
                     });
    if (op == linux_abi::kEpollCtlAdd) {
        if (existing != registrations.end()) return -linux_abi::kEexist;
        if (!pollable) return -linux_abi::kEperm;
        OpenFile::EpollRegistration registration;
        registration.fd = fd;
        registration.target = target;
        registration.events = guest_event.events;
        registration.data = guest_event.data;
        registrations.push_back(std::move(registration));
        signal_epoll_wake(*epoll);
        return 0;
    }
    if (op == linux_abi::kEpollCtlMod) {
        if (existing == registrations.end()) return -linux_abi::kEnoent;
        existing->events = guest_event.events;
        existing->data = guest_event.data;
        existing->oneshot_disabled = false;
        existing->edge_ready = false;
        signal_epoll_wake(*epoll);
        return 0;
    }
    if (existing == registrations.end()) return -linux_abi::kEnoent;
    registrations.erase(existing);
    signal_epoll_wake(*epoll);
    return 0;
}

std::int64_t handle_epoll_pwait(Impl& impl, const std::uint64_t* args) {
    const int epfd = static_cast<std::int32_t>(args[0]);
    const std::uint64_t events_address = args[1];
    const std::int32_t maxevents = static_cast<std::int32_t>(args[2]);
    const std::int32_t timeout_ms = static_cast<std::int32_t>(args[3]);
    if (maxevents <= 0 || static_cast<std::uint32_t>(maxevents) > linux_abi::kMaxEpollEvents) {
        return -linux_abi::kEinval;
    }
    const std::int64_t sigmask_error = validate_poll_sigmask(args[4], args[5]);
    if (sigmask_error != 0) return sigmask_error;
    auto epoll = lookup_fd(impl, epfd);
    if (!epoll) return -linux_abi::kEbadf;
    if (epoll->kind != OpenFile::Kind::Epoll) return -linux_abi::kEinval;

    struct Snapshot {
        int fd = -1;
        std::shared_ptr<OpenFile> target;
        std::uint32_t events = 0;
        std::uint64_t data = 0;
        bool disabled = false;
        bool edge_ready = false;
        int host_index = -1;
        std::uint32_t ready_events = 0;
        bool ready = false;
        bool selected = false;
    };

    auto make_host_pollfd = [](const OpenFile& target, std::uint32_t events) {
        struct pollfd entry {};
        entry.fd = target.host_fd;
        entry.events = host_events_from_guest(static_cast<std::int16_t>(events & 0xffffU));
        return entry;
    };
    auto update_registrations = [&](const std::vector<Snapshot>& entries) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        prune_epoll_registrations_locked(impl, *epoll);
        auto& registrations = epoll->epoll_registrations;
        for (const auto& entry : entries) {
            if (entry.disabled) continue;
            const auto iterator = std::find_if(
                registrations.begin(), registrations.end(),
                [&entry](const OpenFile::EpollRegistration& registration) {
                    return registration.fd == entry.fd &&
                           registration.target == entry.target;
                });
            if (iterator == registrations.end()) continue;
            if (entry.selected) {
                if ((iterator->events & linux_abi::kEpollOneshot) != 0) {
                    iterator->oneshot_disabled = true;
                }
                if ((iterator->events & linux_abi::kEpollEt) != 0) {
                    iterator->edge_ready = true;
                }
            } else if (!entry.ready && (iterator->events & linux_abi::kEpollEt) != 0) {
                iterator->edge_ready = false;
            }
        }
    };

    const auto begin = std::chrono::steady_clock::now();
    for (;;) {
        // Clear stale notifications before taking a new snapshot; any control
        // change after the snapshot writes a new byte and wakes the wait.
        drain_epoll_wake(*epoll);
        std::vector<Snapshot> entries;
        {
            std::lock_guard<std::mutex> lock(impl.mutex);
            prune_epoll_registrations_locked(impl, *epoll);
            entries.reserve(epoll->epoll_registrations.size());
            for (const auto& registration : epoll->epoll_registrations) {
                Snapshot entry;
                entry.fd = registration.fd;
                entry.target = registration.target;
                entry.events = registration.events;
                entry.data = registration.data;
                entry.disabled = registration.oneshot_disabled;
                entry.edge_ready = registration.edge_ready;
                entries.push_back(std::move(entry));
            }
        }

        // Non-blocking scan of every active registration.
        std::vector<struct pollfd> scan_fds;
        scan_fds.reserve(entries.size());
        for (auto& entry : entries) {
            if (entry.disabled || !entry.target) continue;
            const OpenFile& target = *entry.target;
            if ((target.kind == OpenFile::Kind::HostFile ||
                 target.kind == OpenFile::Kind::Socket) &&
                target.host_fd >= 0) {
                entry.host_index = static_cast<int>(scan_fds.size());
                scan_fds.push_back(make_host_pollfd(target, entry.events));
            }
        }
        struct pollfd placeholder {};
        if (::poll(scan_fds.empty() ? &placeholder : scan_fds.data(),
                   static_cast<nfds_t>(scan_fds.size()), 0) < 0) {
            return fail_host_errno(errno);
        }
        for (auto& entry : entries) {
            if (entry.disabled || entry.host_index < 0) continue;
            const short host_revents =
                scan_fds[static_cast<std::size_t>(entry.host_index)].revents;
            const std::uint32_t raw = static_cast<std::uint32_t>(
                static_cast<std::uint16_t>(guest_events_from_host(host_revents)));
            const std::uint32_t requested =
                (entry.events & 0xffffU) | linux_abi::kEpollErr | linux_abi::kEpollHup;
            entry.ready_events = raw & requested;
            entry.ready = entry.ready_events != 0;
        }

        std::vector<linux_abi::LinuxEpollEvent> output;
        output.reserve(std::min<std::size_t>(entries.size(),
                                            static_cast<std::size_t>(maxevents)));
        for (auto& entry : entries) {
            if (entry.disabled || !entry.ready) continue;
            if ((entry.events & linux_abi::kEpollEt) != 0 && entry.edge_ready) continue;
            if (output.size() >= static_cast<std::size_t>(maxevents)) break;
            linux_abi::LinuxEpollEvent event{};
            event.events = entry.ready_events;
            event.data = entry.data;
            output.push_back(event);
            entry.selected = true;
        }
        if (!output.empty()) {
            const std::int64_t write_error = write_guest_bytes(
                events_address, output.data(),
                output.size() * sizeof(linux_abi::LinuxEpollEvent));
            if (write_error != 0) return write_error;
            update_registrations(entries);
            return static_cast<std::int64_t>(output.size());
        }

        // No events this round: re-arm edge-triggered entries that are no
        // longer ready and persist that state.
        for (auto& entry : entries) {
            if (!entry.disabled && !entry.ready &&
                (entry.events & linux_abi::kEpollEt) != 0) {
                entry.edge_ready = false;
            }
        }
        update_registrations(entries);

        if (timeout_ms == 0) return 0;
        int wait_ms = -1;
        if (timeout_ms > 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - begin)
                                     .count();
            if (elapsed >= timeout_ms) return 0;
            wait_ms = static_cast<int>(timeout_ms - elapsed);
            if (wait_ms <= 0) return 0;
        }

        // Block only on descriptors that can still produce a report. An
        // edge-triggered entry already reported while still ready is skipped
        // so it cannot spin the wait loop.
        std::vector<struct pollfd> block_fds;
        block_fds.reserve(entries.size() + 1);
        if (epoll->epoll_wake_read >= 0) {
            struct pollfd wake_entry {};
            wake_entry.fd = epoll->epoll_wake_read;
            wake_entry.events = POLLIN;
            block_fds.push_back(wake_entry);
        }
        for (const auto& entry : entries) {
            if (entry.disabled || !entry.target) continue;
            if ((entry.events & linux_abi::kEpollEt) != 0 && entry.edge_ready) continue;
            const OpenFile& target = *entry.target;
            if ((target.kind == OpenFile::Kind::HostFile ||
                 target.kind == OpenFile::Kind::Socket) &&
                target.host_fd >= 0) {
                block_fds.push_back(make_host_pollfd(target, entry.events));
            }
        }
        const int wait_result =
            ::poll(block_fds.empty() ? &placeholder : block_fds.data(),
                   static_cast<nfds_t>(block_fds.size()), wait_ms);
        if (wait_result < 0) {
            if (errno == EINTR) return -linux_abi::kEintr;
            return fail_host_errno(errno);
        }
    }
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

void epoll_on_fd_closed(Impl& impl, int fd) {
    for (auto& entry : impl.fds) {
        auto& file = entry.second;
        if (!file || file->kind != OpenFile::Kind::Epoll) continue;
        auto& registrations = file->epoll_registrations;
        const std::size_t previous_size = registrations.size();
        registrations.erase(
            std::remove_if(registrations.begin(), registrations.end(),
                           [fd](const OpenFile::EpollRegistration& registration) {
                               return registration.fd == fd;
                           }),
            registrations.end());
        if (registrations.size() != previous_size) signal_epoll_wake(*file);
    }
}

std::int64_t Impl::handle_polling(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysEpollCreate1) return handle_epoll_create1(*this, args);
    if (number == linux_abi::kSysEpollCtl) return handle_epoll_ctl(*this, args);
    if (number == linux_abi::kSysEpollPwait) return handle_epoll_pwait(*this, args);
    if (number == linux_abi::kSysPpoll) return handle_ppoll(*this, args);
    if (number == linux_abi::kSysPselect6) return handle_pselect6(*this, args);
    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
