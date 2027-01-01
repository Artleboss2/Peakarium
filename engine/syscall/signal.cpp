// SPDX-License-Identifier: GPL-2.0-or-later
// Signal actions, masks, pending queues, synchronous handler delivery and the
// signal-related syscalls (v0, one guest thread per layer).

#include "internal.hpp"

#include <chrono>
#include <cstdint>
#include <unistd.h>

namespace peakarium::syscall {
namespace {

constexpr std::uint64_t kUnblockableMask =
    (1ULL << (linux_abi::kSigkill - 1)) | (1ULL << (linux_abi::kSigstop - 1));

std::uint64_t sanitize_sigmask(std::uint64_t mask) {
    return mask & ~kUnblockableMask;
}

std::uint64_t signal_bit(int signal) {
    return 1ULL << (static_cast<unsigned>(signal) - 1U);
}

std::int64_t parse_signal(std::uint64_t raw) {
    const std::int64_t value = static_cast<std::int64_t>(raw);
    if (value < 0 || value > static_cast<std::int64_t>(linux_abi::kNsig)) {
        return -linux_abi::kEinval;
    }
    return value;
}

bool ignored_by_default(int signal) {
    switch (signal) {
        case static_cast<int>(linux_abi::kSigchld):
        case static_cast<int>(linux_abi::kSigcont):
        case static_cast<int>(linux_abi::kSigurg):
        case static_cast<int>(linux_abi::kSigwinch):
            return true;
        default:
            return false;
    }
}

bool stopped_by_default(int signal) {
    switch (signal) {
        case static_cast<int>(linux_abi::kSigstop):
        case static_cast<int>(linux_abi::kSigtstp):
        case static_cast<int>(linux_abi::kSigttin):
        case static_cast<int>(linux_abi::kSigttou):
            return true;
        default:
            return false;
    }
}

bool is_realtime_signal(int signal) {
    return signal >= static_cast<int>(linux_abi::kSigrtmin);
}

linux_abi::LinuxSiginfo make_kill_siginfo(int signal, std::int32_t code,
                                          std::int32_t sender_pid,
                                          std::uint32_t sender_uid) {
    linux_abi::LinuxSiginfo info{};
    info.si_signo = signal;
    info.si_errno = 0;
    info.si_code = code;
    info.payload.queue.si_pid = sender_pid;
    info.payload.queue.si_uid = sender_uid;
    return info;
}

void clear_pending_locked(Impl& impl, int signal) {
    impl.pending_info[signal].clear();
    impl.sigpending &= ~signal_bit(signal);
}

linux_abi::LinuxSiginfo pop_pending_locked(Impl& impl, int signal) {
    auto& queue = impl.pending_info[signal];
    linux_abi::LinuxSiginfo info{};
    if (!queue.empty()) {
        info = queue.front();
        queue.pop_front();
    }
    if (queue.empty()) impl.sigpending &= ~signal_bit(signal);
    info.si_signo = signal;
    return info;
}

// Queues a signal record. Standard signals coalesce and keep their first
// record; realtime signals append in FIFO order. SIGCONT resumes a stopped
// guest before disposition handling, even when ignored or blocked.
std::int64_t queue_signal_info_locked(Impl& impl, int signal,
                                      const linux_abi::LinuxSiginfo& info) {
    if (signal <= 0 || signal > static_cast<int>(linux_abi::kNsig)) {
        return -linux_abi::kEinval;
    }
    if (impl.terminated) return -linux_abi::kEsrch;
    if (signal == static_cast<int>(linux_abi::kSigcont)) {
        impl.stopped = false;
        impl.stop_signal = 0;
    }
    if (signal != static_cast<int>(linux_abi::kSigkill) &&
        signal != static_cast<int>(linux_abi::kSigstop) &&
        impl.sigactions[signal].sa_handler == linux_abi::kSigIgn) {
        return 0;
    }
    auto& queue = impl.pending_info[signal];
    const std::uint64_t bit = signal_bit(signal);
    if (is_realtime_signal(signal)) {
        queue.push_back(info);
        impl.sigpending |= bit;
    } else if (queue.empty()) {
        queue.push_back(info);
        impl.sigpending |= bit;
    }
    impl.signal_cv.notify_all();
    return 0;
}

std::int64_t queue_signal_locked(Impl& impl, int signal, std::int32_t code,
                                 std::int32_t sender_pid, std::uint32_t sender_uid) {
    return queue_signal_info_locked(
        impl, signal, make_kill_siginfo(signal, code, sender_pid, sender_uid));
}

bool kill_target_matches_locked(const Impl& impl, std::int32_t pid) {
    const std::int32_t self = static_cast<std::int32_t>(::getpid());
    if (pid > 0) return pid == self;
    if (pid == 0 || pid == -1) return true;
    const std::int64_t target_group = -static_cast<std::int64_t>(pid);
    return target_group == static_cast<std::int64_t>(impl.pgid);
}

// True when an unblocked pending signal can interrupt sigsuspend or
// sigtimedwait. Pending signals whose current disposition ignores them
// (SIG_IGN or default-ignore) are discarded while scanning.
bool has_deliverable_signal_locked(Impl& impl) {
    for (;;) {
        const std::uint64_t candidates = impl.sigpending & ~impl.sigmask;
        if (candidates == 0) return false;
        bool discarded = false;
        for (int candidate = 1; candidate <= static_cast<int>(linux_abi::kNsig);
             ++candidate) {
            const std::uint64_t bit = signal_bit(candidate);
            if ((candidates & bit) == 0) continue;
            if (impl.stopped && candidate != static_cast<int>(linux_abi::kSigkill) &&
                candidate != static_cast<int>(linux_abi::kSigcont)) {
                continue;
            }
            if (candidate == static_cast<int>(linux_abi::kSigkill) ||
                candidate == static_cast<int>(linux_abi::kSigstop)) {
                return true;
            }
            const linux_abi::LinuxSigaction action = impl.sigactions[candidate];
            if (action.sa_handler == linux_abi::kSigIgn ||
                (action.sa_handler == linux_abi::kSigDfl &&
                 ignored_by_default(candidate))) {
                clear_pending_locked(impl, candidate);
                discarded = true;
                break;
            }
            return true;
        }
        if (!discarded) return false;
    }
}

std::int64_t handle_sigaction(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t signal = args[0];
    const std::uint64_t action_address = args[1];
    const std::uint64_t old_action_address = args[2];
    const std::uint64_t sigset_size = args[3];
    if (signal == 0 || signal > linux_abi::kNsig) return -linux_abi::kEinval;
    if (sigset_size != sizeof(std::uint64_t)) return -linux_abi::kEinval;
    linux_abi::LinuxSigaction new_action{};
    if (action_address != 0) {
        const std::int64_t read_error = read_guest(action_address, new_action);
        if (read_error != 0) return read_error;
        if (signal == linux_abi::kSigkill || signal == linux_abi::kSigstop) {
            return -linux_abi::kEinval;
        }
    }
    std::lock_guard<std::mutex> lock(impl.mutex);
    const linux_abi::LinuxSigaction previous = impl.sigactions[signal];
    if (action_address != 0) {
        impl.sigactions[signal] = new_action;
        if (new_action.sa_handler == linux_abi::kSigIgn) {
            clear_pending_locked(impl, static_cast<int>(signal));
        }
        impl.signal_cv.notify_all();
    }
    if (old_action_address != 0) {
        const std::int64_t write_error = write_guest(old_action_address, previous);
        if (write_error != 0) return write_error;
    }
    return 0;
}

std::int64_t handle_sigprocmask(Impl& impl, const std::uint64_t* args) {
    const std::int32_t how = static_cast<std::int32_t>(args[0]);
    const std::uint64_t set_address = args[1];
    const std::uint64_t old_set_address = args[2];
    const std::uint64_t sigset_size = args[3];
    if (sigset_size != sizeof(std::uint64_t)) return -linux_abi::kEinval;
    if (how != linux_abi::kSigBlock && how != linux_abi::kSigUnblock &&
        how != linux_abi::kSigSetmask) {
        return -linux_abi::kEinval;
    }
    std::uint64_t incoming = 0;
    if (set_address != 0) {
        const std::int64_t read_error = read_guest(set_address, incoming);
        if (read_error != 0) return read_error;
    }
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (old_set_address != 0) {
        const std::int64_t write_error = write_guest(old_set_address, impl.sigmask);
        if (write_error != 0) return write_error;
    }
    if (set_address != 0) {
        if (how == linux_abi::kSigBlock) {
            impl.sigmask |= incoming;
        } else if (how == linux_abi::kSigUnblock) {
            impl.sigmask &= ~incoming;
        } else {
            impl.sigmask = incoming;
        }
        impl.sigmask = sanitize_sigmask(impl.sigmask);
        impl.signal_cv.notify_all();
    }
    return 0;
}

std::int64_t handle_sigpending(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t set_address = args[0];
    const std::uint64_t sigset_size = args[1];
    if (sigset_size != sizeof(std::uint64_t)) return -linux_abi::kEinval;
    if (set_address == 0) return -linux_abi::kEfault;
    std::uint64_t pending = 0;
    {
        std::lock_guard<std::mutex> lock(impl.mutex);
        pending = impl.sigpending;
    }
    return write_guest(set_address, pending);
}

std::int64_t handle_sigsuspend(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t set_address = args[0];
    const std::uint64_t sigset_size = args[1];
    if (sigset_size != sizeof(std::uint64_t)) return -linux_abi::kEinval;
    if (set_address == 0) return -linux_abi::kEfault;
    std::uint64_t incoming = 0;
    const std::int64_t read_error = read_guest(set_address, incoming);
    if (read_error != 0) return read_error;
    incoming = sanitize_sigmask(incoming);
    std::unique_lock<std::mutex> lock(impl.mutex);
    const std::uint64_t old_mask = impl.sigmask;
    impl.sigmask = incoming;
    impl.signal_cv.notify_all();
    for (;;) {
        if (impl.terminated || has_deliverable_signal_locked(impl)) break;
        impl.signal_cv.wait(lock);
    }
    impl.sigmask = old_mask;
    return -linux_abi::kEintr;
}

std::int64_t handle_sigtimedwait(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t set_address = args[0];
    const std::uint64_t info_address = args[1];
    const std::uint64_t timeout_address = args[2];
    const std::uint64_t sigset_size = args[3];
    if (sigset_size != sizeof(std::uint64_t)) return -linux_abi::kEinval;
    if (set_address == 0) return -linux_abi::kEfault;
    std::uint64_t wait_set = 0;
    const std::int64_t read_error = read_guest(set_address, wait_set);
    if (read_error != 0) return read_error;
    if ((wait_set & kUnblockableMask) != 0) return -linux_abi::kEinval;
    bool has_deadline = false;
    std::chrono::steady_clock::time_point deadline{};
    if (timeout_address != 0) {
        linux_abi::LinuxTimespec timeout{};
        const std::int64_t timeout_error = read_guest(timeout_address, timeout);
        if (timeout_error != 0) return timeout_error;
        const std::int64_t valid = validate_timespec(timeout);
        if (valid != 0) return valid;
        has_deadline = true;
        const auto now = std::chrono::steady_clock::now();
        const auto maximum = std::chrono::steady_clock::time_point::max();
        const auto duration = timespec_to_duration(timeout);
        if (duration >= maximum - now) {
            deadline = maximum;
        } else {
            deadline = now + duration;
        }
    }

    std::unique_lock<std::mutex> lock(impl.mutex);
    bool expired = false;
    for (;;) {
        if (impl.terminated) {
            lock.unlock();
            return -linux_abi::kEintr;
        }
        const std::uint64_t available = impl.sigpending & wait_set;
        if (available != 0) {
            const int signal = __builtin_ctzll(available) + 1;
            const linux_abi::LinuxSiginfo info = pop_pending_locked(impl, signal);
            lock.unlock();
            if (info_address != 0) {
                const std::int64_t write_error = write_guest(info_address, info);
                if (write_error != 0) return write_error;
            }
            return signal;
        }
        // An unblocked pending signal outside wait_set interrupts the wait
        // (the caller returns -EINTR and the handler/fatal action is delivered
        // at the syscall boundary).
        std::uint64_t outside = impl.sigpending & ~impl.sigmask & ~wait_set;
        bool interrupted = false;
        while (outside != 0) {
            const int candidate = __builtin_ctzll(outside) + 1;
            const std::uint64_t bit = signal_bit(candidate);
            outside &= ~bit;
            if (impl.stopped && candidate != static_cast<int>(linux_abi::kSigkill) &&
                candidate != static_cast<int>(linux_abi::kSigcont)) {
                continue;
            }
            if (candidate == static_cast<int>(linux_abi::kSigkill) ||
                candidate == static_cast<int>(linux_abi::kSigstop)) {
                interrupted = true;
                break;
            }
            const linux_abi::LinuxSigaction action = impl.sigactions[candidate];
            if (action.sa_handler == linux_abi::kSigIgn ||
                (action.sa_handler == linux_abi::kSigDfl &&
                 ignored_by_default(candidate))) {
                clear_pending_locked(impl, candidate);
                continue;
            }
            interrupted = true;
            break;
        }
        if (interrupted) {
            lock.unlock();
            return -linux_abi::kEintr;
        }
        if (expired) return -linux_abi::kEagain;
        if (has_deadline) {
            expired = impl.signal_cv.wait_until(lock, deadline) ==
                      std::cv_status::timeout;
        } else {
            impl.signal_cv.wait(lock);
        }
    }
}

std::int64_t handle_sigaltstack(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t new_address = args[0];
    const std::uint64_t old_address = args[1];
    bool replace = false;
    linux_abi::LinuxStack next{};
    if (new_address != 0) {
        const std::int64_t read_error = read_guest(new_address, next);
        if (read_error != 0) return read_error;
        if ((next.ss_flags & ~linux_abi::kSsDisable) != 0) return -linux_abi::kEinval;
        if ((next.ss_flags & linux_abi::kSsDisable) != 0) {
            next.ss_sp = 0;
            next.ss_size = 0;
            next.ss_flags = linux_abi::kSsDisable;
        } else {
            if (next.ss_size < linux_abi::kMinSigStksize) return -linux_abi::kEnomem;
            next.ss_flags = 0;
        }
        replace = true;
    }
    linux_abi::LinuxStack previous{};
    {
        std::lock_guard<std::mutex> lock(impl.mutex);
        previous = impl.altstack;
        if ((previous.ss_flags & linux_abi::kSsDisable) != 0) {
            previous.ss_sp = 0;
            previous.ss_size = 0;
            previous.ss_flags = linux_abi::kSsDisable;
        } else {
            previous.ss_flags = 0;
        }
    }
    if (old_address != 0) {
        const std::int64_t write_error = write_guest(old_address, previous);
        if (write_error != 0) return write_error;
    }
    if (replace) {
        std::lock_guard<std::mutex> lock(impl.mutex);
        impl.altstack = next;
    }
    return 0;
}

std::int64_t handle_kill(Impl& impl, const std::uint64_t* args) {
    const std::int32_t pid = static_cast<std::int32_t>(args[0]);
    const std::int64_t signal_value = parse_signal(args[1]);
    if (signal_value < 0) return signal_value;
    const int signal = static_cast<int>(signal_value);
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (impl.terminated) return -linux_abi::kEsrch;
    if (!kill_target_matches_locked(impl, pid)) return -linux_abi::kEsrch;
    if (signal == 0) return 0;
    return queue_signal_locked(impl, signal, linux_abi::kSiUser,
                               static_cast<std::int32_t>(::getpid()), impl.uid);
}

std::int64_t handle_tkill(Impl& impl, const std::uint64_t* args) {
    const std::int32_t tid = static_cast<std::int32_t>(args[0]);
    if (tid <= 0) return -linux_abi::kEinval;
    const std::int64_t signal_value = parse_signal(args[1]);
    if (signal_value < 0) return signal_value;
    const int signal = static_cast<int>(signal_value);
    const std::int32_t self = static_cast<std::int32_t>(::getpid());
    if (tid != self) return -linux_abi::kEsrch;
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (impl.terminated) return -linux_abi::kEsrch;
    if (signal == 0) return 0;
    return queue_signal_locked(impl, signal, linux_abi::kSiTkill, self, impl.uid);
}

std::int64_t handle_tgkill(Impl& impl, const std::uint64_t* args) {
    const std::int32_t tgid = static_cast<std::int32_t>(args[0]);
    const std::int32_t tid = static_cast<std::int32_t>(args[1]);
    if (tgid <= 0 || tid <= 0) return -linux_abi::kEinval;
    const std::int64_t signal_value = parse_signal(args[2]);
    if (signal_value < 0) return signal_value;
    const int signal = static_cast<int>(signal_value);
    const std::int32_t self = static_cast<std::int32_t>(::getpid());
    if (tgid != self || tid != self) return -linux_abi::kEsrch;
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (impl.terminated) return -linux_abi::kEsrch;
    if (signal == 0) return 0;
    return queue_signal_locked(impl, signal, linux_abi::kSiTkill, self, impl.uid);
}

std::int64_t handle_sigqueueinfo(Impl& impl, const std::uint64_t* args, bool thread_group) {
    std::uint64_t sig_raw = 0;
    std::uint64_t info_address = 0;
    const std::int32_t self = static_cast<std::int32_t>(::getpid());
    if (thread_group) {
        const std::int32_t tgid = static_cast<std::int32_t>(args[0]);
        const std::int32_t tid = static_cast<std::int32_t>(args[1]);
        if (tgid <= 0 || tid <= 0) return -linux_abi::kEinval;
        if (tgid != self || tid != self) return -linux_abi::kEsrch;
        sig_raw = args[2];
        info_address = args[3];
    } else {
        const std::int32_t target_pid = static_cast<std::int32_t>(args[0]);
        if (target_pid <= 0 || target_pid != self) return -linux_abi::kEsrch;
        sig_raw = args[1];
        info_address = args[2];
    }
    const std::int64_t signal_value = parse_signal(sig_raw);
    if (signal_value < 0) return signal_value;
    const int signal = static_cast<int>(signal_value);
    linux_abi::LinuxSiginfo incoming{};
    const std::int64_t read_error = read_guest(info_address, incoming);
    if (read_error != 0) return read_error;
    std::lock_guard<std::mutex> lock(impl.mutex);
    if (impl.terminated) return -linux_abi::kEsrch;
    if (signal == 0) return 0;
    // Self-targeted queueinfo preserves the caller's siginfo payload,
    // including si_errno, si_pid, si_uid and si_value; only si_signo is
    // replaced. Current Linux accepts kernel-reserved si_code values toward
    // self; only a different target pid is rejected.
    linux_abi::LinuxSiginfo queued = incoming;
    queued.si_signo = signal;
    return queue_signal_info_locked(impl, signal, queued);
}

}  // namespace

void deliver_pending_signals(Impl& impl) {
    if (std::this_thread::get_id() != impl.owner_thread) return;
    for (;;) {
        int delivered_signal = 0;
        linux_abi::LinuxSigaction action{};
        linux_abi::LinuxSiginfo info{};
        linux_abi::LinuxUcontext ucontext{};
        std::uint64_t old_mask = 0;
        bool restart = false;
        {
            std::lock_guard<std::mutex> lock(impl.mutex);
            if (impl.terminated) return;
            const std::uint64_t candidates = impl.sigpending & ~impl.sigmask;
            if (candidates == 0) return;
            for (int candidate = 1; candidate <= static_cast<int>(linux_abi::kNsig);
                 ++candidate) {
                const std::uint64_t bit = signal_bit(candidate);
                if ((candidates & bit) == 0) continue;
                if (impl.stopped && candidate != static_cast<int>(linux_abi::kSigkill) &&
                    candidate != static_cast<int>(linux_abi::kSigcont)) {
                    continue;
                }
                if (candidate == static_cast<int>(linux_abi::kSigkill)) {
                    clear_pending_locked(impl, candidate);
                    impl.terminated = true;
                    impl.termination_signal = candidate;
                    impl.signal_cv.notify_all();
                    return;
                }
                if (candidate == static_cast<int>(linux_abi::kSigstop)) {
                    clear_pending_locked(impl, candidate);
                    impl.stopped = true;
                    impl.stop_signal = candidate;
                    impl.signal_cv.notify_all();
                    return;
                }
                const linux_abi::LinuxSigaction candidate_action =
                    impl.sigactions[candidate];
                if (candidate_action.sa_handler == linux_abi::kSigIgn) {
                    clear_pending_locked(impl, candidate);
                    restart = true;
                    break;
                }
                if (candidate_action.sa_handler == linux_abi::kSigDfl) {
                    clear_pending_locked(impl, candidate);
                    if (stopped_by_default(candidate)) {
                        impl.stopped = true;
                        impl.stop_signal = candidate;
                        impl.signal_cv.notify_all();
                        return;
                    }
                    if (ignored_by_default(candidate)) {
                        restart = true;
                        break;
                    }
                    impl.terminated = true;
                    impl.termination_signal = candidate;
                    impl.signal_cv.notify_all();
                    return;
                }
                delivered_signal = candidate;
                action = candidate_action;
                info = pop_pending_locked(impl, candidate);
                old_mask = impl.sigmask;
                std::uint64_t blocked = action.sa_mask | bit;
                if ((action.sa_flags & linux_abi::kSaNodefer) != 0) blocked &= ~bit;
                impl.sigmask = sanitize_sigmask(old_mask | blocked);
                if ((action.sa_flags & linux_abi::kSaResethand) != 0) {
                    impl.sigactions[candidate] = linux_abi::LinuxSigaction{};
                }
                ucontext.uc_flags = 0;
                ucontext.uc_link = 0;
                ucontext.uc_stack = impl.altstack;
                if ((ucontext.uc_stack.ss_flags & linux_abi::kSsDisable) != 0) {
                    ucontext.uc_stack.ss_sp = 0;
                    ucontext.uc_stack.ss_size = 0;
                    ucontext.uc_stack.ss_flags = linux_abi::kSsDisable;
                } else {
                    ucontext.uc_stack.ss_flags = 0;
                }
                ucontext.uc_sigmask = old_mask;
                break;
            }
            if (restart) continue;
        }
        if (delivered_signal == 0) return;
        if ((action.sa_flags & linux_abi::kSaSiginfo) != 0) {
            using SiginfoHandler = void (*)(int, linux_abi::LinuxSiginfo*,
                                            linux_abi::LinuxUcontext*);
            const auto handler = reinterpret_cast<SiginfoHandler>(
                static_cast<std::uintptr_t>(action.sa_handler));
            handler(delivered_signal, &info, &ucontext);
        } else {
            using SimpleHandler = void (*)(int);
            const auto handler = reinterpret_cast<SimpleHandler>(
                static_cast<std::uintptr_t>(action.sa_handler));
            handler(delivered_signal);
        }
        std::lock_guard<std::mutex> lock(impl.mutex);
        impl.sigmask = old_mask;
    }
}

std::int64_t Impl::handle_signal(std::uint64_t number, const std::uint64_t* args) {
    switch (number) {
        case linux_abi::kSysRtSigaction:
            return handle_sigaction(*this, args);
        case linux_abi::kSysRtSigprocmask:
            return handle_sigprocmask(*this, args);
        case linux_abi::kSysRtSigpending:
            return handle_sigpending(*this, args);
        case linux_abi::kSysRtSigsuspend:
            return handle_sigsuspend(*this, args);
        case linux_abi::kSysRtSigtimedwait:
            return handle_sigtimedwait(*this, args);
        case linux_abi::kSysSigaltstack:
            return handle_sigaltstack(*this, args);
        case linux_abi::kSysKill:
            return handle_kill(*this, args);
        case linux_abi::kSysTkill:
            return handle_tkill(*this, args);
        case linux_abi::kSysTgkill:
            return handle_tgkill(*this, args);
        case linux_abi::kSysRtSigqueueinfo:
            return handle_sigqueueinfo(*this, args, false);
        case linux_abi::kSysRtTgsigqueueinfo:
            return handle_sigqueueinfo(*this, args, true);
        default:
            return -linux_abi::kEnosys;
    }
}

}  // namespace peakarium::syscall
