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
/// fakes success: unsupported syscall numbers return `-ENOSYS` and are
/// counted in `unsupported_syscalls()`; implemented syscalls can also return
/// `-ENOSYS` for the unsupported forms listed below.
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
/// - readlinkat resolves synthetic /proc/self/cwd and /proc/self/fd/<n>
///   links (open descriptors return their virtual paths, pipes report
///   pipe:[inode]); host symlinks return their raw target without following
///   it (truncated to bufsiz); existing non-symlinks return -EINVAL;
/// - filesystem lifecycle and metadata v0 adds pipe2 (O_CLOEXEC and
///   O_NONBLOCK only; other flags and a null fd array fail with -EINVAL and
///   -EFAULT), mknodat (regular, FIFO and socket nodes in writable data;
///   device nodes return -EPERM and malformed types -EINVAL; on Darwin hosts
///   regular and socket nodes use open and bind fallbacks), symlinkat
///   (targets are stored raw and never followed by path lookup), linkat
///   (flags 0 only; AT_SYMLINK_FOLLOW and AT_EMPTY_PATH return -ENOSYS and
///   unknown flags -EINVAL), chdir/fchdir (guest cwd is the stored virtual
///   path; fchdir needs a directory descriptor; host-backed directories also
///   require host execute permission), statfs/fstatfs (120-byte
///   AArch64 struct; host-backed paths report host values with guest ST_*
///   flags mapped from Linux ST_* or Darwin MNT_*; synthetic directories use
///   app-data capacity; memfd reports
///   tmpfs magic and epoll anon-inode magic), truncate/ftruncate (host files
///   use host truncate; memfd resizes with zero fill and preserves offset),
///   fallocate (validates offset and length first with -EINVAL and -EFBIG;
///   accepts mode 0, KEEP_SIZE and PUNCH_HOLE|KEEP_SIZE, and returns
///   -EOPNOTSUPP for other modes or PUNCH_HOLE without KEEP_SIZE; host files
///   use host fallocate on Linux so pipe/device access errors stay host
///   errors, directories return -EBADF and sockets/epoll -ENODEV; memfd is
///   emulated; without host fallocate(2), mode 0 extends via ftruncate,
///   PUNCH_HOLE zeroes via pwrite, non-writable descriptors return -EBADF,
///   FIFOs -ESPIPE, other non-regular files -ENODEV and KEEP_SIZE host files
///   return -ENOSYS), fchmod/fchmodat/
///   fchmodat2 (the legacy fchmodat ignores its fourth argument; fchmodat2
///   accepts AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH; a symlink returns
///   -EOPNOTSUPP with AT_SYMLINK_NOFOLLOW and -ELOOP otherwise),
///   fchown/fchownat (AT_SYMLINK_NOFOLLOW uses lchown; memfd ownership changes
///   only to the caller's effective uid/gid unless root and clears setuid/
///   setgid bits on non-root changes), utimensat
///   (explicit times, UTIME_NOW, UTIME_OMIT, a NULL pathname as futimens,
///   AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH; socket descriptors return 0 and
///   epoll returns -EOPNOTSUPP), flock (host files, sockets and host-backed
///   directories use host flock; memfd, epoll and synthetic directories keep
///   local per-open-description state, so independent opens of synthetic
///   directories do not conflict), sync, fsync and fdatasync (memfd and
///   synthetic directories succeed as no-ops; sockets and epoll return
///   -EINVAL), and umask (starts at 0022 and masks guest creation modes for
///   openat, mkdirat and mknodat; created modes keep 07777 permission and
///   special bits and are normalized against the host umask). Memfd atime,
///   mtime and ctime update on read, write, truncate, fallocate, chmod, chown
///   and utimensat, and non-root writes, truncates, allocations and chown
///   clear its setuid/setgid bits. Open descriptors to /system, virtual devices and synthetic
///   directories reject metadata changes with -EROFS; path-based metadata
///   changes on /system check existence first and return -EROFS. Host socket
///   chmod/chown follow host calls; utimensat on a socket succeeds without
///   changing host metadata;
/// - sockets v0 covers AF_INET/AF_INET6 stream and datagram sockets through
///   host BSD sockets (socket, bind, listen, accept/accept4, connect, sendto,
///   recvfrom, sendmsg, recvmsg, getsockname, getpeername, setsockopt,
///   getsockopt, shutdown, read/write and O_NONBLOCK via fcntl) and AF_UNIX
///   socketpair. Supported
///   options are a narrow set (SO_REUSEADDR, SO_TYPE, SO_ERROR, SO_BROADCAST,
///   SO_SNDBUF/SO_RCVBUF, SO_KEEPALIVE, SO_LINGER, SO_REUSEPORT,
///   SO_RCVTIMEO/SO_SNDTIMEO, IP_TOS/IP_TTL, IPV6_V6ONLY, TCP_NODELAY,
///   TCP_MAXSEG and TCP_KEEPIDLE/KEEPINTVL/KEEPCNT where the host has them);
///   other options return -ENOPROTOOPT and unknown levels return -EOPNOTSUPP.
///   sendto/recvfrom accept MSG_OOB, MSG_PEEK, MSG_DONTROUTE, MSG_DONTWAIT,
///   MSG_EOR, MSG_MORE (send), MSG_NOSIGNAL, MSG_CONFIRM, MSG_WAITALL and
///   MSG_TRUNC (receive); other flags return -EINVAL. sendmsg/recvmsg read a
///   56-byte AArch64 msghdr with up to 1024 iovecs (total capped at
///   0x7ffff000 bytes) and an optional msg_name address (AF_INET/AF_INET6;
///   AF_UNIX sendmsg msg_name destinations return -ENOSYS and non-null
///   msg_name with msg_namelen=0 is treated as no destination; recvmsg reports
///   AF_UNIX source addresses when present), accept the same flags plus
///   MSG_CMSG_CLOEXEC (receive, ignored), report output msg_flags for
///   MSG_TRUNC/MSG_OOB/MSG_EOR/MSG_CTRUNC and write recvmsg msg_namelen
///   (preserved when msg_name is null) and msg_controllen=0; ancillary control
///   data is not implemented, so sendmsg with a non-empty msg_controllen
///   returns -EFAULT when msg_control is null and -ENOSYS otherwise, while
///   recvmsg ignores its control buffer. mmap on a socket fd returns -EPERM.
///   ioctl v0 handles FIOCLEX/FIONCLEX (per-descriptor FD_CLOEXEC; the
///   argument is ignored), FIONBIO (reads a 32-bit int; nonzero sets
///   O_NONBLOCK and zero clears it on the shared open file description, and
///   host files/sockets also receive host O_NONBLOCK) and FIONREAD (writes a
///   32-bit signed byte count: host regular files and memfd report size minus
///   offset, negative past the end; sockets and non-regular host files use
///   host FIONREAD; directories and /dev/null return -ENOTTY; /dev/random,
///   /dev/urandom and epoll return -EINVAL). The request uses its low 32 bits;
///   invalid fds return -EBADF before other checks. Unsupported requests
///   (including network-interface and terminal ioctls) return -ENOTTY, except
///   on epoll and the /dev/random and /dev/urandom descriptors where they
///   return -EINVAL. A null FIONBIO pointer returns -EFAULT, and FIONREAD returns
///   -EFAULT for a null output once the descriptor type has a count.
///   ppoll supports up to 1048576 pollfd entries: socket and
///   host-file descriptors wait on host poll(2), directory snapshots and
///   memfd report only requested read/write readiness bits (POLLIN,
///   POLLRDNORM, POLLOUT, POLLWRNORM), while POLLPRI and band bits wait for
///   the timeout; negative fds are ignored and invalid fds return POLLNVAL;
///   pselect6 supports up to 1024 descriptors with read, write and except
///   fd_sets and returns -EBADF for a descriptor not in the table. Both use
///   millisecond timeout rounding and validate a non-null signal mask argument
///   (8-byte sigset) but do not apply it because signal delivery is not
///   implemented; POLLRDHUP is mapped only where the host defines it. epoll
///   v0 provides epoll_create1/epoll_ctl/epoll_pwait: create accepts only
///   EPOLL_CLOEXEC and returns an anon_inode descriptor (fstat mode 0600,
///   readlink "anon_inode:[eventpoll]", read/write -EINVAL, lseek 0, mmap
///   -ENODEV); epoll_ctl supports ADD/MOD/DEL over sockets and pollable host
///   descriptors (regular files, directories and memfd return -EPERM;
///   targeting another epoll descriptor returns -EOPNOTSUPP and adding the
///   epoll descriptor to itself returns -EINVAL); event bits cover
///   EPOLLIN/PRI/OUT/ERR/HUP/RDNORM/RDBAND/WRNORM/WRBAND/RDHUP plus
///   EPOLLONESHOT and EPOLLET, while EPOLLEXCLUSIVE/EPOLLWAKEUP and unknown
///   bits return -EINVAL; EPOLLERR/EPOLLHUP are always reported; epoll_pwait
///   accepts up to 1048576 events, waits with host poll(2) and the same
///   millisecond timeout/signal-mask rules (mask validated, not applied), and
///   returns the 12-byte packed epoll_event; EPOLLONESHOT disables an entry
///   until MOD, EPOLLET reports once until a wait observes the descriptor not
///   ready or MOD resets it (events arriving while readiness stays asserted
///   are not distinguished), entries are keyed by guest fd and removed when
///   that fd closes or changes; a per-instance wakeup pipe wakes blocked waits
///   on epoll_ctl changes and descriptor closes, and epoll descriptors report
///   no readiness in ppoll/pselect6; AF_UNIX pathname bind/connect and AF_UNIX sendto/sendmsg
///   destinations return -ENOSYS directly; recvmsg still reports AF_UNIX
///   source addresses;
/// - process identity, credentials and limits v0: getuid/geteuid/getgid/
///   getegid, getresuid/getresgid, setuid/setgid, setreuid/setregid,
///   setresuid/setresgid, setfsuid/setfsgid, getgroups/setgroups,
///   getpgid/setpgid, getsid/setsid, getrlimit/setrlimit/prlimit64,
///   getrusage, times and getcpu. Credentials start from the host real and
///   effective IDs (saved IDs equal effective, supplementary groups empty);
///   they are virtual (uid 0 acts as root for credential checks). Saved-ID
///   transitions follow Linux (setresuid always sets fsuid to the new euid;
///   setreuid updates suid when the real ID is supplied or the new effective
///   ID differs from the old real ID, and also sets fsuid to the new euid;
///   group calls use the same rules), while setfsuid/setfsgid return the
///   previous fsuid/fsgid. The guest is one process/process-group/session
///   (pgid = sid = pid), so setsid returns -EPERM and setpgid accepts only
///   the self pgroup. Limits start from the host rlimits on Linux and from
///   synthetic defaults (NOFILE 1024/4096, STACK 8 MiB, others unlimited) on
///   other hosts. Only RLIMIT_NOFILE is enforced (descriptor creation fails
///   with -EMFILE); other limits are stored, reported and permission-checked.
///   getrusage uses host rusage (RUSAGE_SELF/CHILDREN, and RUSAGE_THREAD where
///   the host defines it); times uses host times(2); getcpu reports CPU 0,
///   node 0. prctl adds PR_SET/GET_DUMPABLE, PR_SET/GET_PDEATHSIG and
///   PR_SET/GET_NO_NEW_PRIVS (state only; no parent-death notification);
///   unknown options still return -ENOSYS. Guest credentials drive memfd
///   ownership creation and memfd chown checks; host-backed files keep host
///   ownership.
/// - signals v0 delivers handlers synchronously on the owner thread at
///   syscall boundaries (after the syscall result is computed). It covers
///   rt_sigaction, rt_sigprocmask, rt_sigpending, rt_sigsuspend,
///   rt_sigtimedwait, sigaltstack, kill, tkill, tgkill, rt_sigqueueinfo and
///   rt_tgsigqueueinfo (self-targeted queueinfo preserves the user's siginfo
///   payload including si_errno/si_pid/si_uid/si_value, accepts any si_code,
///   and only replaces si_signo; rt_sigqueueinfo accepts only the positive
///   self pid). Standard signals coalesce; realtime signals 32..64 queue FIFO
///   with per-record payloads. SIGKILL/SIGSTOP cannot be caught or blocked;
///   SIG_IGN discards at generation; SIGCONT resumes a stopped guest before
///   disposition handling even when ignored or blocked; default-ignore
///   (SIGCHLD, SIGCONT, SIGURG, SIGWINCH) and default-stop (SIGSTOP, SIGTSTP,
///   SIGTTIN, SIGTTOU) actions are emulated; other default actions set
///   terminated() with termination_signal(). A handled signal blocks itself
///   plus sa_mask (unless SA_NODEFER), restores the previous mask after the
///   handler, honors SA_RESETHAND and SA_SIGINFO, and passes a zeroed
///   ucontext/register frame with uc_stack and uc_sigmask. CAVEATS: the
///   handler is a direct host-ABI function call on the current host stack,
///   not a Linux rt_sigframe; rt_sigreturn is not dispatched; SA_ONSTACK
///   and the sigaltstack contents are stored and reported but the handler
///   does not switch stacks; mcontext registers are zero; SA_RESTART and
///   SA_RESTORER are stored but not interpreted. No syscall is restarted or
///   interrupted asynchronously by signal delivery (blocked ppoll/pselect6/
///   epoll_pwait/nanosleep still only validate signal masks; sigsuspend and
///   sigtimedwait observe pending signals, and sigtimedwait returns -EINTR
///   when an unblocked handled/fatal/stop signal outside its wait set arrives
///   so boundary delivery runs it; its timeout is clamped to the steady-clock
///   maximum). Host SIGPIPE on socket sends stays suppressed; EPIPE is not converted
///   into a guest SIGPIPE in v0. Once terminated() is set, the runtime must
///   stop the guest; the layer suppresses further handlers and queues no
///   more signals (kill returns -ESRCH);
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

    /// Set after a fatal default-action signal was delivered to the guest.
    /// The runtime must stop guest execution when this becomes true.
    bool terminated() const;
    std::int32_t termination_signal() const;

    /// Set when a default-stop signal (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU)
    /// stopped the guest, and cleared by SIGCONT.
    bool stopped() const;
    std::int32_t stop_signal() const;

private:
    std::unique_ptr<SyscallImpl> impl_;
};

}  // namespace peakarium::syscall
