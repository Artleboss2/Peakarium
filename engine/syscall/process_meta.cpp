// SPDX-License-Identifier: GPL-2.0-or-later
// Process identity, credentials, groups, session/process group, resource
// limits and usage accounting syscalls (v0, one guest process).

#include "internal.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <sys/resource.h>
#include <sys/times.h>
#include <unistd.h>

namespace peakarium::syscall {
namespace {

constexpr std::uint32_t kInvalidId = 0xffffffffU;
constexpr std::size_t kMaxGroups = 65536;

bool is_invalid_id(std::uint64_t raw) {
    return static_cast<std::uint32_t>(raw) == kInvalidId;
}

std::uint32_t low_id(std::uint64_t raw) {
    return static_cast<std::uint32_t>(raw);
}

linux_abi::LinuxRlimit fallback_rlimit(std::int32_t resource) {
    linux_abi::LinuxRlimit limit{linux_abi::kRlimInfinity, linux_abi::kRlimInfinity};
    if (resource == linux_abi::kRlimitStack) {
        limit.rlim_cur = 8ULL * 1024ULL * 1024ULL;
        limit.rlim_max = 8ULL * 1024ULL * 1024ULL;
    } else if (resource == linux_abi::kRlimitNofile) {
        limit.rlim_cur = 1024;
        limit.rlim_max = 4096;
    }
    return limit;
}

std::int64_t write_three_ids(std::uint64_t first_address, std::uint64_t second_address,
                             std::uint64_t third_address, std::uint32_t first,
                             std::uint32_t second, std::uint32_t third) {
    std::int64_t error = write_guest(first_address, first);
    if (error != 0) return error;
    error = write_guest(second_address, second);
    if (error != 0) return error;
    return write_guest(third_address, third);
}

std::int64_t apply_limit_locked(Impl& impl, std::int32_t resource,
                                const linux_abi::LinuxRlimit& next) {
    if (resource < 0 || resource >= linux_abi::kRlimitNlimits) return -linux_abi::kEinval;
    if (next.rlim_cur > next.rlim_max) return -linux_abi::kEinval;
    const linux_abi::LinuxRlimit& previous = impl.rlimits[resource];
    if (impl.euid != 0 && next.rlim_max > previous.rlim_max) {
        return -linux_abi::kEperm;
    }
    impl.rlimits[resource] = next;
    return 0;
}

std::int64_t set_resuid_locked(Impl& impl, bool real_present, std::uint64_t real_raw,
                               bool effective_present, std::uint64_t effective_raw,
                               bool saved_present, std::uint64_t saved_raw) {
    const std::uint32_t old_uid = impl.uid;
    const std::uint32_t old_euid = impl.euid;
    const std::uint32_t old_suid = impl.suid;
    const std::uint32_t real = real_present ? low_id(real_raw) : old_uid;
    const std::uint32_t effective = effective_present ? low_id(effective_raw) : old_euid;
    std::uint32_t saved = saved_present ? low_id(saved_raw) : old_suid;
    if (old_euid != 0) {
        if (real_present && real != old_uid && real != old_euid) return -linux_abi::kEperm;
        if (effective_present && effective != old_uid && effective != old_euid &&
            effective != old_suid) {
            return -linux_abi::kEperm;
        }
        if (saved_present && saved != old_uid && saved != old_euid &&
            saved != old_suid) {
            return -linux_abi::kEperm;
        }
    }
    if (real_present || effective_present) {
        if (!saved_present) saved = effective;
    }
    impl.uid = real;
    impl.euid = effective;
    impl.suid = saved;
    // Linux setresuid always synchronizes fsuid with the new euid, even for
    // the all-(-1) no-op form.
    impl.fsuid = effective;
    return 0;
}

std::int64_t set_reuid_locked(Impl& impl, bool real_present, std::uint64_t real_raw,
                              bool effective_present, std::uint64_t effective_raw) {
    const std::uint32_t old_uid = impl.uid;
    const std::uint32_t old_euid = impl.euid;
    const std::uint32_t old_suid = impl.suid;
    const std::uint32_t real = real_present ? low_id(real_raw) : old_uid;
    const std::uint32_t effective = effective_present ? low_id(effective_raw) : old_euid;
    if (old_euid != 0) {
        if (real_present && real != old_uid && real != old_euid) return -linux_abi::kEperm;
        if (effective_present && effective != old_uid && effective != old_euid &&
            effective != old_suid) {
            return -linux_abi::kEperm;
        }
    }
    std::uint32_t saved = old_suid;
    if (real_present || (effective_present && effective != old_uid)) {
        saved = effective;
    }
    impl.uid = real;
    impl.euid = effective;
    impl.suid = saved;
    // Linux setreuid always synchronizes fsuid with the new euid.
    impl.fsuid = effective;
    return 0;
}

std::int64_t set_resgid_locked(Impl& impl, bool real_present, std::uint64_t real_raw,
                               bool effective_present, std::uint64_t effective_raw,
                               bool saved_present, std::uint64_t saved_raw) {
    const std::uint32_t old_gid = impl.gid;
    const std::uint32_t old_egid = impl.egid;
    const std::uint32_t old_sgid = impl.sgid;
    const std::uint32_t real = real_present ? low_id(real_raw) : old_gid;
    const std::uint32_t effective = effective_present ? low_id(effective_raw) : old_egid;
    std::uint32_t saved = saved_present ? low_id(saved_raw) : old_sgid;
    if (old_egid != 0) {
        if (real_present && real != old_gid && real != old_egid) return -linux_abi::kEperm;
        if (effective_present && effective != old_gid && effective != old_egid &&
            effective != old_sgid) {
            return -linux_abi::kEperm;
        }
        if (saved_present && saved != old_gid && saved != old_egid &&
            saved != old_sgid) {
            return -linux_abi::kEperm;
        }
    }
    if (real_present || effective_present) {
        if (!saved_present) saved = effective;
    }
    impl.gid = real;
    impl.egid = effective;
    impl.sgid = saved;
    impl.fsgid = effective;
    return 0;
}

std::int64_t set_regid_locked(Impl& impl, bool real_present, std::uint64_t real_raw,
                              bool effective_present, std::uint64_t effective_raw) {
    const std::uint32_t old_gid = impl.gid;
    const std::uint32_t old_egid = impl.egid;
    const std::uint32_t old_sgid = impl.sgid;
    const std::uint32_t real = real_present ? low_id(real_raw) : old_gid;
    const std::uint32_t effective = effective_present ? low_id(effective_raw) : old_egid;
    if (old_egid != 0) {
        if (real_present && real != old_gid && real != old_egid) return -linux_abi::kEperm;
        if (effective_present && effective != old_gid && effective != old_egid &&
            effective != old_sgid) {
            return -linux_abi::kEperm;
        }
    }
    std::uint32_t saved = old_sgid;
    if (real_present || (effective_present && effective != old_gid)) {
        saved = effective;
    }
    impl.gid = real;
    impl.egid = effective;
    impl.sgid = saved;
    impl.fsgid = effective;
    return 0;
}

constexpr int kInvalidRusageWho = 1000000;

int32_t host_rusage_who(std::int64_t who) {
    if (who == linux_abi::kRusageSelf) return RUSAGE_SELF;
    if (who == linux_abi::kRusageChildren) return RUSAGE_CHILDREN;
#if defined(RUSAGE_THREAD)
    if (who == linux_abi::kRusageThread) return RUSAGE_THREAD;
#endif
    return kInvalidRusageWho;
}

void fill_linux_rusage(const struct rusage& host, linux_abi::LinuxRusage& out) {
    std::memset(&out, 0, sizeof(out));
    out.ru_utime.tv_sec = static_cast<std::int64_t>(host.ru_utime.tv_sec);
    out.ru_utime.tv_usec = static_cast<std::int64_t>(host.ru_utime.tv_usec);
    out.ru_stime.tv_sec = static_cast<std::int64_t>(host.ru_stime.tv_sec);
    out.ru_stime.tv_usec = static_cast<std::int64_t>(host.ru_stime.tv_usec);
    std::uint64_t maxrss = static_cast<std::uint64_t>(host.ru_maxrss);
#if defined(__APPLE__)
    // Darwin reports ru_maxrss in bytes; Linux reports kilobytes.
    maxrss /= 1024;
#endif
    out.ru_maxrss = maxrss;
    out.ru_ixrss = static_cast<std::uint64_t>(host.ru_ixrss);
    out.ru_idrss = static_cast<std::uint64_t>(host.ru_idrss);
    out.ru_isrss = static_cast<std::uint64_t>(host.ru_isrss);
    out.ru_minflt = static_cast<std::uint64_t>(host.ru_minflt);
    out.ru_majflt = static_cast<std::uint64_t>(host.ru_majflt);
    out.ru_nswap = static_cast<std::uint64_t>(host.ru_nswap);
    out.ru_inblock = static_cast<std::uint64_t>(host.ru_inblock);
    out.ru_oublock = static_cast<std::uint64_t>(host.ru_oublock);
    out.ru_msgsnd = static_cast<std::uint64_t>(host.ru_msgsnd);
    out.ru_msgrcv = static_cast<std::uint64_t>(host.ru_msgrcv);
    out.ru_nsignals = static_cast<std::uint64_t>(host.ru_nsignals);
    out.ru_nvcsw = static_cast<std::uint64_t>(host.ru_nvcsw);
    out.ru_nivcsw = static_cast<std::uint64_t>(host.ru_nivcsw);
}

}  // namespace

void initialize_process_state(Impl& impl) {
    impl.uid = static_cast<std::uint32_t>(::getuid());
    impl.euid = static_cast<std::uint32_t>(::geteuid());
    impl.suid = impl.euid;
    impl.fsuid = impl.euid;
    impl.gid = static_cast<std::uint32_t>(::getgid());
    impl.egid = static_cast<std::uint32_t>(::getegid());
    impl.sgid = impl.egid;
    impl.fsgid = impl.egid;
    impl.supplementary_groups.clear();
    const std::int32_t pid = static_cast<std::int32_t>(::getpid());
    impl.pgid = pid;
    impl.sid = pid;
    for (std::int32_t resource = 0; resource < linux_abi::kRlimitNlimits; ++resource) {
#if defined(__linux__)
        struct rlimit host{};
        if (::getrlimit(static_cast<int>(resource), &host) == 0) {
            impl.rlimits[resource].rlim_cur = static_cast<std::uint64_t>(host.rlim_cur);
            impl.rlimits[resource].rlim_max = static_cast<std::uint64_t>(host.rlim_max);
        } else {
            impl.rlimits[resource] = fallback_rlimit(resource);
        }
#else
        impl.rlimits[resource] = fallback_rlimit(resource);
#endif
    }
}

std::int64_t Impl::handle_process_meta(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysGetuid || number == linux_abi::kSysGeteuid ||
        number == linux_abi::kSysGetgid || number == linux_abi::kSysGetegid) {
        std::lock_guard<std::mutex> lock(mutex);
        if (number == linux_abi::kSysGetuid) return static_cast<std::int64_t>(uid);
        if (number == linux_abi::kSysGeteuid) return static_cast<std::int64_t>(euid);
        if (number == linux_abi::kSysGetgid) return static_cast<std::int64_t>(gid);
        return static_cast<std::int64_t>(egid);
    }

    if (number == linux_abi::kSysGetresuid || number == linux_abi::kSysGetresgid) {
        std::uint32_t first = 0;
        std::uint32_t second = 0;
        std::uint32_t third = 0;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (number == linux_abi::kSysGetresuid) {
                first = uid;
                second = euid;
                third = suid;
            } else {
                first = gid;
                second = egid;
                third = sgid;
            }
        }
        return write_three_ids(args[0], args[1], args[2], first, second, third);
    }

    if (number == linux_abi::kSysSetuid) {
        const std::uint32_t target = low_id(args[0]);
        std::lock_guard<std::mutex> lock(mutex);
        if (euid == 0) {
            uid = euid = suid = fsuid = target;
            return 0;
        }
        if (target == uid || target == suid || target == euid) {
            euid = target;
            fsuid = target;
            return 0;
        }
        return -linux_abi::kEperm;
    }

    if (number == linux_abi::kSysSetgid) {
        const std::uint32_t target = low_id(args[0]);
        std::lock_guard<std::mutex> lock(mutex);
        if (egid == 0) {
            gid = egid = sgid = fsgid = target;
            return 0;
        }
        if (target == gid || target == sgid || target == egid) {
            egid = target;
            fsgid = target;
            return 0;
        }
        return -linux_abi::kEperm;
    }

    if (number == linux_abi::kSysSetreuid) {
        std::lock_guard<std::mutex> lock(mutex);
        return set_reuid_locked(*this, !is_invalid_id(args[0]), args[0],
                                !is_invalid_id(args[1]), args[1]);
    }

    if (number == linux_abi::kSysSetresuid) {
        std::lock_guard<std::mutex> lock(mutex);
        return set_resuid_locked(*this, !is_invalid_id(args[0]), args[0],
                                 !is_invalid_id(args[1]), args[1],
                                 !is_invalid_id(args[2]), args[2]);
    }

    if (number == linux_abi::kSysSetregid) {
        std::lock_guard<std::mutex> lock(mutex);
        return set_regid_locked(*this, !is_invalid_id(args[0]), args[0],
                                !is_invalid_id(args[1]), args[1]);
    }

    if (number == linux_abi::kSysSetresgid) {
        std::lock_guard<std::mutex> lock(mutex);
        return set_resgid_locked(*this, !is_invalid_id(args[0]), args[0],
                                 !is_invalid_id(args[1]), args[1],
                                 !is_invalid_id(args[2]), args[2]);
    }

    if (number == linux_abi::kSysSetfsuid || number == linux_abi::kSysSetfsgid) {
        std::lock_guard<std::mutex> lock(mutex);
        const bool user = number == linux_abi::kSysSetfsuid;
        const std::uint32_t target = low_id(args[0]);
        const std::uint32_t previous = user ? fsuid : fsgid;
        if (target == kInvalidId) return static_cast<std::int64_t>(previous);
        const bool allowed =
            user ? (euid == 0 || target == uid || target == euid || target == suid ||
                    target == fsuid)
                 : (egid == 0 || target == gid || target == egid || target == sgid ||
                    target == fsgid);
        if (allowed) {
            if (user) {
                fsuid = target;
            } else {
                fsgid = target;
            }
        }
        return static_cast<std::int64_t>(previous);
    }

    if (number == linux_abi::kSysGetgroups) {
        const std::int64_t requested_size = static_cast<std::int64_t>(args[0]);
        std::vector<std::uint32_t> groups;
        {
            std::lock_guard<std::mutex> lock(mutex);
            groups = supplementary_groups;
        }
        if (requested_size < 0) return -linux_abi::kEinval;
        if (requested_size == 0) return static_cast<std::int64_t>(groups.size());
        if (requested_size > static_cast<std::int64_t>(kMaxGroups)) {
            return -linux_abi::kEinval;
        }
        if (groups.size() > static_cast<std::size_t>(requested_size)) {
            return -linux_abi::kEinval;
        }
        if (groups.empty()) return 0;
        if (args[1] == 0) return -linux_abi::kEfault;
        const std::int64_t error =
            write_guest_bytes(args[1], groups.data(), groups.size() * sizeof(std::uint32_t));
        if (error != 0) return error;
        return static_cast<std::int64_t>(groups.size());
    }

    if (number == linux_abi::kSysSetgroups) {
        const std::int64_t requested_size = static_cast<std::int64_t>(args[0]);
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (euid != 0) return -linux_abi::kEperm;
        }
        if (requested_size < 0 ||
            requested_size > static_cast<std::int64_t>(kMaxGroups)) {
            return -linux_abi::kEinval;
        }
        if (requested_size > 0 && args[1] == 0) return -linux_abi::kEfault;
        std::vector<std::uint32_t> groups(static_cast<std::size_t>(requested_size));
        if (!groups.empty()) {
            const std::int64_t read_error = read_guest_bytes(
                args[1], groups.data(), groups.size() * sizeof(std::uint32_t));
            if (read_error != 0) return read_error;
            for (std::uint32_t group : groups) {
                if (group == kInvalidId) return -linux_abi::kEinval;
            }
        }
        std::lock_guard<std::mutex> lock(mutex);
        supplementary_groups = std::move(groups);
        return 0;
    }

    if (number == linux_abi::kSysGetpgid) {
        const std::int32_t requested = static_cast<std::int32_t>(args[0]);
        const std::int32_t self_pid = static_cast<std::int32_t>(::getpid());
        if (requested != 0 && requested != self_pid) return -linux_abi::kEsrch;
        std::lock_guard<std::mutex> lock(mutex);
        return static_cast<std::int64_t>(pgid);
    }

    if (number == linux_abi::kSysSetpgid) {
        const std::int32_t requested_pid = static_cast<std::int32_t>(args[0]);
        const std::int32_t requested_pgid = static_cast<std::int32_t>(args[1]);
        const std::int32_t self_pid = static_cast<std::int32_t>(::getpid());
        if (requested_pid != 0 && requested_pid != self_pid) return -linux_abi::kEsrch;
        if (requested_pgid != 0 && requested_pgid != self_pid) return -linux_abi::kEperm;
        std::lock_guard<std::mutex> lock(mutex);
        pgid = self_pid;
        return 0;
    }

    if (number == linux_abi::kSysGetsid) {
        const std::int32_t requested = static_cast<std::int32_t>(args[0]);
        const std::int32_t self_pid = static_cast<std::int32_t>(::getpid());
        if (requested != 0 && requested != self_pid) return -linux_abi::kEsrch;
        std::lock_guard<std::mutex> lock(mutex);
        return static_cast<std::int64_t>(sid);
    }

    if (number == linux_abi::kSysSetsid) {
        std::lock_guard<std::mutex> lock(mutex);
        const std::int32_t self_pid = static_cast<std::int32_t>(::getpid());
        if (pgid == self_pid) return -linux_abi::kEperm;
        pgid = self_pid;
        sid = self_pid;
        return self_pid;
    }

    if (number == linux_abi::kSysGetrlimit || number == linux_abi::kSysPrlimit64) {
        std::int32_t resource = 0;
        std::int32_t pid = 0;
        std::uint64_t new_limit_address = 0;
        std::uint64_t old_limit_address = 0;
        if (number == linux_abi::kSysGetrlimit) {
            resource = static_cast<std::int32_t>(args[0]);
            old_limit_address = args[1];
            if (old_limit_address == 0) return -linux_abi::kEfault;
        } else {
            pid = static_cast<std::int32_t>(args[0]);
            resource = static_cast<std::int32_t>(args[1]);
            new_limit_address = args[2];
            old_limit_address = args[3];
        }
        if (resource < 0 || resource >= linux_abi::kRlimitNlimits) {
            return -linux_abi::kEinval;
        }
        linux_abi::LinuxRlimit next{};
        if (new_limit_address != 0) {
            const std::int64_t read_error = read_guest(new_limit_address, next);
            if (read_error != 0) return read_error;
            if (next.rlim_cur > next.rlim_max) return -linux_abi::kEinval;
        }
        std::lock_guard<std::mutex> lock(mutex);
        if (number == linux_abi::kSysPrlimit64 && pid != 0 &&
            pid != static_cast<std::int32_t>(::getpid())) {
            return -linux_abi::kEsrch;
        }
        const linux_abi::LinuxRlimit previous = rlimits[resource];
        if (new_limit_address != 0) {
            const std::int64_t apply_error = apply_limit_locked(*this, resource, next);
            if (apply_error != 0) return apply_error;
        }
        if (old_limit_address != 0) {
            const std::int64_t write_error = write_guest(old_limit_address, previous);
            if (write_error != 0) return write_error;
        }
        return 0;
    }

    if (number == linux_abi::kSysSetrlimit) {
        const std::int32_t resource = static_cast<std::int32_t>(args[0]);
        if (resource < 0 || resource >= linux_abi::kRlimitNlimits) {
            return -linux_abi::kEinval;
        }
        linux_abi::LinuxRlimit next{};
        const std::int64_t read_error = read_guest(args[1], next);
        if (read_error != 0) return read_error;
        std::lock_guard<std::mutex> lock(mutex);
        return apply_limit_locked(*this, resource, next);
    }

    if (number == linux_abi::kSysGetrusage) {
        const std::int64_t who = static_cast<std::int32_t>(args[0]);
        if (args[1] == 0) return -linux_abi::kEfault;
        const int host_who = host_rusage_who(who);
        if (host_who == kInvalidRusageWho) return -linux_abi::kEinval;
        struct rusage host{};
        if (::getrusage(host_who, &host) != 0) return fail_host_errno(errno);
        linux_abi::LinuxRusage out{};
        fill_linux_rusage(host, out);
        return write_guest(args[1], out);
    }

    if (number == linux_abi::kSysTimes) {
        struct tms host{};
        const clock_t ticks = ::times(&host);
        if (ticks == static_cast<clock_t>(-1)) return fail_host_errno(errno);
        if (args[0] != 0) {
            linux_abi::LinuxTms out{};
            out.tms_utime = static_cast<std::int64_t>(host.tms_utime);
            out.tms_stime = static_cast<std::int64_t>(host.tms_stime);
            out.tms_cutime = static_cast<std::int64_t>(host.tms_cutime);
            out.tms_cstime = static_cast<std::int64_t>(host.tms_cstime);
            const std::int64_t write_error = write_guest(args[0], out);
            if (write_error != 0) return write_error;
        }
        return static_cast<std::int64_t>(ticks);
    }

    if (number == linux_abi::kSysGetcpu) {
        // One guest CPU (core 0) and NUMA node 0; the cache pointer is ignored.
        const std::uint32_t cpu = 0;
        const std::uint32_t node = 0;
        if (args[0] != 0) {
            const std::int64_t error = write_guest(args[0], cpu);
            if (error != 0) return error;
        }
        if (args[1] != 0) {
            const std::int64_t error = write_guest(args[1], node);
            if (error != 0) return error;
        }
        return 0;
    }

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
