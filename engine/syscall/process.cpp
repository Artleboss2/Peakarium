// SPDX-License-Identifier: GPL-2.0-or-later
// Process, thread, time, futex and signal syscalls (v0, one guest thread).

#include "internal.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <thread>
#include <time.h>
#include <unistd.h>

namespace peakarium::syscall {
namespace {

bool map_host_clock(std::int32_t clock_id, clockid_t& host_clock) {
    switch (clock_id) {
        case linux_abi::kClockRealtime:
            host_clock = CLOCK_REALTIME;
            return true;
        case linux_abi::kClockMonotonic:
            host_clock = CLOCK_MONOTONIC;
            return true;
        case linux_abi::kClockProcessCputime:
#ifdef CLOCK_PROCESS_CPUTIME_ID
            host_clock = CLOCK_PROCESS_CPUTIME_ID;
            return true;
#else
            return false;
#endif
        case linux_abi::kClockThreadCputime:
#ifdef CLOCK_THREAD_CPUTIME_ID
            host_clock = CLOCK_THREAD_CPUTIME_ID;
            return true;
#else
            return false;
#endif
        case linux_abi::kClockMonotonicRaw:
#ifdef CLOCK_MONOTONIC_RAW
            host_clock = CLOCK_MONOTONIC_RAW;
#else
            host_clock = CLOCK_MONOTONIC;
#endif
            return true;
        case linux_abi::kClockBoottime:
#ifdef CLOCK_BOOTTIME
            host_clock = CLOCK_BOOTTIME;
#else
            host_clock = CLOCK_MONOTONIC;
#endif
            return true;
        default:
            return false;
    }
}

std::int64_t sleep_nanoseconds(std::chrono::nanoseconds duration) {
    if (duration.count() <= 0) return 0;
    std::this_thread::sleep_for(duration);
    return 0;
}

std::int64_t handle_futex(Impl& impl, const std::uint64_t* args) {
    const std::uint64_t uaddr = args[0];
    const std::uint32_t op = static_cast<std::uint32_t>(args[1]);
    const std::uint32_t val = static_cast<std::uint32_t>(args[2]);
    const std::uint64_t timeout_address = args[3];
    const std::uint64_t val3 = args[5];

    if (uaddr == 0 || (uaddr % 4) != 0) return -linux_abi::kEinval;
    const std::uint32_t command = op & linux_abi::kFutexCmdMask;
    const bool is_private = (op & linux_abi::kFutexPrivateFlag) != 0;
    const bool realtime = (op & linux_abi::kFutexClockRealtime) != 0;

    if (command != linux_abi::kFutexWait && command != linux_abi::kFutexWake &&
        command != linux_abi::kFutexWaitBitset && command != linux_abi::kFutexWakeBitset) {
        return -linux_abi::kEnosys;
    }

    const FutexKey key{uaddr, !is_private};
    auto* word = reinterpret_cast<std::uint32_t*>(static_cast<std::uintptr_t>(uaddr));

    if (command == linux_abi::kFutexWake || command == linux_abi::kFutexWakeBitset) {
        std::uint32_t bitset = linux_abi::kFutexBitsetMatchAny;
        if (command == linux_abi::kFutexWakeBitset) {
            bitset = static_cast<std::uint32_t>(val3);
            if (bitset == 0) return -linux_abi::kEinval;
        }
        const std::uint32_t maximum = val;
        if (maximum == 0) return 0;
        std::lock_guard<std::mutex> lock(impl.mutex);
        auto bucket_it = impl.futex_buckets.find(key);
        if (bucket_it == impl.futex_buckets.end()) return 0;
        std::uint32_t woken = 0;
        for (const auto& waiter : bucket_it->second.waiters) {
            if (waiter->woken) continue;
            if (command == linux_abi::kFutexWakeBitset &&
                (waiter->bitset & bitset) == 0) {
                continue;
            }
            waiter->woken = true;
            ++woken;
            if (woken >= maximum) break;
        }
        if (woken > 0) bucket_it->second.cv.notify_all();
        return static_cast<std::int64_t>(woken);
    }

    // WAIT / WAIT_BITSET.
    std::uint32_t bitset = linux_abi::kFutexBitsetMatchAny;
    if (command == linux_abi::kFutexWaitBitset) {
        bitset = static_cast<std::uint32_t>(val3);
        if (bitset == 0) return -linux_abi::kEinval;
    }

    const std::uint32_t current =
        __atomic_load_n(word, __ATOMIC_ACQUIRE);
    if (current != val) return -linux_abi::kEagain;

    bool has_deadline = false;
    std::chrono::steady_clock::time_point deadline{};
    if (timeout_address != 0) {
        linux_abi::LinuxTimespec timeout{};
        const std::int64_t read_error = read_guest(timeout_address, timeout);
        if (read_error != 0) return read_error;
        const std::int64_t valid = validate_timespec(timeout);
        if (valid != 0) return valid;
        std::chrono::nanoseconds duration = timespec_to_duration(timeout);
        if (command == linux_abi::kFutexWaitBitset) {
            // WAIT_BITSET takes an absolute timeout on CLOCK_MONOTONIC (or
            // CLOCK_REALTIME with FUTEX_CLOCK_REALTIME).
            linux_abi::LinuxTimespec now{};
            const std::int64_t clock_error =
                current_timespec(realtime ? linux_abi::kClockRealtime
                                          : linux_abi::kClockMonotonic,
                                 now);
            if (clock_error != 0) return clock_error;
            const std::chrono::nanoseconds current_duration = timespec_to_duration(now);
            if (duration.count() <= current_duration.count()) {
                return -linux_abi::kEtimeout;
            }
            duration = duration - current_duration;
        }
        if (duration.count() <= 0) return -linux_abi::kEtimeout;
        deadline = std::chrono::steady_clock::now() + duration;
        has_deadline = true;
    }

    auto waiter = std::make_shared<FutexWaiter>();
    waiter->bitset = bitset;
    std::unique_lock<std::mutex> lock(impl.mutex);
    FutexBucket& bucket = impl.futex_buckets[key];
    bucket.waiters.push_back(waiter);
    bool woken = false;
    if (has_deadline) {
        woken = bucket.cv.wait_until(lock, deadline, [&waiter] { return waiter->woken; });
    } else {
        bucket.cv.wait(lock, [&waiter] { return waiter->woken; });
        woken = true;
    }
    // Remove the waiter from the bucket.
    auto& waiters = bucket.waiters;
    for (auto it = waiters.begin(); it != waiters.end(); ++it) {
        if (it->get() == waiter.get()) {
            waiters.erase(it);
            break;
        }
    }
    if (waiters.empty()) impl.futex_buckets.erase(key);
    return woken ? 0 : -linux_abi::kEtimeout;
}

std::int64_t read_guest_block(std::uint64_t address, void* out, std::size_t size) {
    if (address == 0 || address + size < address) return -linux_abi::kEfault;
    std::memcpy(out, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)), size);
    return 0;
}

std::int64_t write_guest_block(std::uint64_t address, const void* data, std::size_t size) {
    if (address == 0 || address + size < address) return -linux_abi::kEfault;
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), data, size);
    return 0;
}

void copy_string(char (&target)[65], const char* value) {
    std::memset(target, 0, sizeof(target));
    const std::size_t length = std::min(std::strlen(value), sizeof(target) - 1);
    std::memcpy(target, value, length);
}

std::int64_t read_random(std::uint64_t buffer, std::uint64_t length, std::uint64_t flags) {
    if (length == 0) return 0;
    if ((flags & ~static_cast<std::uint64_t>(7)) != 0) return -linux_abi::kEinval;
    if (buffer == 0 || buffer + length < buffer) return -linux_abi::kEfault;
    const std::uint64_t maximum = 32ULL * 1024ULL * 1024ULL;
    const std::size_t wanted =
        static_cast<std::size_t>(length > maximum ? maximum : length);
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -linux_abi::kEio;
    std::size_t done = 0;
    auto* destination = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(buffer));
    while (done < wanted) {
        const ssize_t got = ::read(fd, destination + done, wanted - done);
        if (got < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return -linux_abi::kEio;
        }
        if (got == 0) break;
        done += static_cast<std::size_t>(got);
    }
    ::close(fd);
    return static_cast<std::int64_t>(done);
}

}  // namespace

std::int64_t Impl::handle_process(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysGetpid) return static_cast<std::int64_t>(::getpid());
    if (number == linux_abi::kSysGetppid) return static_cast<std::int64_t>(::getppid());
    if (number == linux_abi::kSysGettid) return static_cast<std::int64_t>(::getpid());
    if (number == linux_abi::kSysSchedYield) {
        std::this_thread::yield();
        return 0;
    }

    if (number == linux_abi::kSysSetTidAddress) {
        std::lock_guard<std::mutex> lock(mutex);
        clear_child_tid = args[0];
        return static_cast<std::int64_t>(::getpid());
    }

    if (number == linux_abi::kSysSetRobustList) {
        if (args[1] != 24) return -linux_abi::kEinval;
        std::lock_guard<std::mutex> lock(mutex);
        robust_list_head = args[0];
        robust_list_len = args[1];
        return 0;
    }

    if (number == linux_abi::kSysSchedGetaffinity) {
        const std::int64_t pid = static_cast<std::int64_t>(args[0]);
        const std::uint64_t cpusetsize = args[1];
        const std::uint64_t mask_address = args[2];
        if (pid != 0 && pid != ::getpid()) return -linux_abi::kEsrch;
        if (mask_address == 0) return -linux_abi::kEfault;
        if (cpusetsize < 8) return -linux_abi::kEinval;
        const std::uint64_t mask = 1;  // one guest CPU, core 0
        const std::int64_t write_error = write_guest(mask_address, mask);
        if (write_error != 0) return write_error;
        return 8;
    }

    if (number == linux_abi::kSysClockGettime) {
        const std::int32_t clock_id = static_cast<std::int32_t>(args[0]);
        linux_abi::LinuxTimespec ts{};
        const std::int64_t error = current_timespec(clock_id, ts);
        if (error != 0) return error;
        return write_guest(args[1], ts);
    }

    if (number == linux_abi::kSysClockGetres) {
        const std::int32_t clock_id = static_cast<std::int32_t>(args[0]);
        const std::uint64_t result_address = args[1];
        if (result_address == 0) return -linux_abi::kEfault;
        clockid_t host_clock = CLOCK_REALTIME;
        if (!map_host_clock(clock_id, host_clock)) return -linux_abi::kEinval;
        struct timespec res {};
        if (::clock_getres(host_clock, &res) != 0) return fail_host_errno(errno);
        linux_abi::LinuxTimespec out{};
        out.tv_sec = static_cast<std::int64_t>(res.tv_sec);
        out.tv_nsec = static_cast<std::int64_t>(res.tv_nsec);
        return write_guest(result_address, out);
    }

    if (number == linux_abi::kSysNanosleep) {
        linux_abi::LinuxTimespec request{};
        const std::int64_t read_error = read_guest(args[0], request);
        if (read_error != 0) return read_error;
        const std::int64_t valid = validate_timespec(request);
        if (valid != 0) return valid;
        return sleep_nanoseconds(timespec_to_duration(request));
    }

    if (number == linux_abi::kSysClockNanosleep) {
        const std::int32_t clock_id = static_cast<std::int32_t>(args[0]);
        const std::uint64_t flags = args[1];
        const std::uint64_t request_address = args[2];
        if ((flags & ~linux_abi::kTimerAbstime) != 0) return -linux_abi::kEinval;
        linux_abi::LinuxTimespec request{};
        const std::int64_t read_error = read_guest(request_address, request);
        if (read_error != 0) return read_error;
        const std::int64_t valid = validate_timespec(request);
        if (valid != 0) return valid;
        clockid_t host_clock = CLOCK_REALTIME;
        if (!map_host_clock(clock_id, host_clock)) return -linux_abi::kEinval;
        std::chrono::nanoseconds duration = timespec_to_duration(request);
        if ((flags & linux_abi::kTimerAbstime) != 0) {
            linux_abi::LinuxTimespec now{};
            const std::int64_t clock_error = current_timespec(clock_id, now);
            if (clock_error != 0) return clock_error;
            const std::chrono::nanoseconds now_duration = timespec_to_duration(now);
            if (duration.count() <= now_duration.count()) return 0;
            duration -= now_duration;
        }
        return sleep_nanoseconds(duration);
    }

    if (number == linux_abi::kSysGettimeofday) {
        const std::uint64_t tv_address = args[0];
        const std::uint64_t tz_address = args[1];
        if (tv_address != 0) {
            linux_abi::LinuxTimespec ts{};
            const std::int64_t error =
                current_timespec(linux_abi::kClockRealtime, ts);
            if (error != 0) return error;
            linux_abi::LinuxTimeval tv{};
            tv.tv_sec = ts.tv_sec;
            tv.tv_usec = ts.tv_nsec / 1000;
            const std::int64_t write_error = write_guest(tv_address, tv);
            if (write_error != 0) return write_error;
        }
        if (tz_address != 0) {
            linux_abi::LinuxTimezone tz{0, 0};
            const std::int64_t write_error = write_guest(tz_address, tz);
            if (write_error != 0) return write_error;
        }
        return 0;
    }

    if (number == linux_abi::kSysGetrandom) {
        return read_random(args[0], args[1], args[2]);
    }

    if (number == linux_abi::kSysUname) {
        linux_abi::LinuxUtsname uts{};
        copy_string(uts.sysname, "Linux");
        copy_string(uts.nodename, "peakarium");
        copy_string(uts.release, "6.1.0-peakarium");
        copy_string(uts.version, "#1 SMP Peakarium");
        copy_string(uts.machine, "aarch64");
        copy_string(uts.domainname, "(none)");
        return write_guest(args[0], uts);
    }

    if (number == linux_abi::kSysPrctl) {
        const std::int32_t option = static_cast<std::int32_t>(args[0]);
        if (option == linux_abi::kPrSetName) {
            if (args[1] == 0) return -linux_abi::kEfault;
            char name[16] = {0};
            const std::int64_t read_error = read_guest_block(args[1], name, sizeof(name) - 1);
            if (read_error != 0) return read_error;
            std::lock_guard<std::mutex> lock(mutex);
            std::memcpy(thread_name, name, sizeof(name));
            thread_name[15] = '\0';
            return 0;
        }
        if (option == linux_abi::kPrGetName) {
            if (args[1] == 0) return -linux_abi::kEfault;
            std::lock_guard<std::mutex> lock(mutex);
            return write_guest_block(args[1], thread_name, sizeof(thread_name));
        }
        return -linux_abi::kEnosys;
    }

    if (number == linux_abi::kSysFutex) {
        return handle_futex(*this, args);
    }

    if (number == linux_abi::kSysRtSigaction) {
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
        std::lock_guard<std::mutex> lock(mutex);
        const linux_abi::LinuxSigaction previous = sigactions[signal];
        if (action_address != 0) sigactions[signal] = new_action;
        if (old_action_address != 0) {
            const std::int64_t write_error = write_guest(old_action_address, previous);
            if (write_error != 0) return write_error;
        }
        return 0;
    }

    if (number == linux_abi::kSysRtSigprocmask) {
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
        std::lock_guard<std::mutex> lock(mutex);
        if (old_set_address != 0) {
            const std::int64_t write_error = write_guest(old_set_address, sigmask);
            if (write_error != 0) return write_error;
        }
        if (set_address != 0) {
            if (how == linux_abi::kSigBlock) {
                sigmask |= incoming;
            } else if (how == linux_abi::kSigUnblock) {
                sigmask &= ~incoming;
            } else {
                sigmask = incoming;
            }
            const std::uint64_t unblockable =
                (1ULL << (linux_abi::kSigkill - 1)) |
                (1ULL << (linux_abi::kSigstop - 1));
            sigmask &= ~unblockable;
        }
        return 0;
    }

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
