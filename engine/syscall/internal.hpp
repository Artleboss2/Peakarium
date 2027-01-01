// SPDX-License-Identifier: GPL-2.0-or-later
// Private state and shared helpers for the syscall layer.
#pragma once

#include "linux_abi.hpp"
#include "syscall_layer.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>

namespace peakarium::syscall {

struct DirEntry {
    std::uint64_t ino = 0;
    std::uint8_t type = 0;
    std::string name;
};

enum class MountKind {
    SyntheticDir,
    HostData,
    HostSystem,
    Device,
};

struct ResolvedPath {
    MountKind kind = MountKind::SyntheticDir;
    std::filesystem::path host_path;
    std::string virtual_path;
    std::vector<std::string> entries;  // synthetic dirs only
    bool host_exists = false;
    bool host_is_dir = false;
    bool host_is_symlink = false;
};

/// One open file description. Duplicated descriptors share the same
/// shared_ptr, so offsets and flags are shared like Linux dup(2).
struct OpenFile {
    enum class Kind {
        HostFile,   // regular file, pipe or device backed by a host fd
        Directory,  // directory snapshot served by getdents64
        Memfd,      // anonymous in-memory file
        Socket,     // host socket descriptor
        Epoll,      // epoll instance with a guest interest list
    };

    struct EpollRegistration {
        int fd = -1;
        std::shared_ptr<OpenFile> target;
        std::uint32_t events = 0;
        std::uint64_t data = 0;
        bool oneshot_disabled = false;
        bool edge_ready = false;
    };

    Kind kind = Kind::HostFile;
    int host_fd = -1;
    bool owns_host_fd = false;
    std::uint64_t linux_flags = 0;
    std::string virtual_path;
    std::filesystem::path host_path;
    // HostSystem opens are read-only from the guest's point of view, even
    // when host permissions would allow metadata changes through the fd.
    bool read_only = false;
    // /dev/null, /dev/random and /dev/urandom are virtual device nodes; guest
    // metadata changes must not touch the host device files.
    bool device_node = false;

    // Directory snapshot (Directory kind).
    std::vector<DirEntry> dir_entries;
    std::size_t dir_index = 0;

    // Memfd contents and synthetic metadata (Memfd kind).
    std::vector<std::uint8_t> mem_data;
    std::size_t mem_pos = 0;
    std::uint32_t mem_mode = linux_abi::kSIfreg | 0600U;
    std::uint32_t mem_uid = 0;
    std::uint32_t mem_gid = 0;
    std::int64_t mem_atime_sec = 0;
    std::uint64_t mem_atime_nsec = 0;
    std::int64_t mem_mtime_sec = 0;
    std::uint64_t mem_mtime_nsec = 0;
    std::int64_t mem_ctime_sec = 0;
    std::uint64_t mem_ctime_nsec = 0;

    // Local flock state for descriptors without host-backed locking.
    int flock_mode = 0;

    // Epoll interest list and wakeup pipe (Epoll kind).
    std::vector<EpollRegistration> epoll_registrations;
    int epoll_wake_read = -1;
    int epoll_wake_write = -1;

    OpenFile() = default;
    ~OpenFile();
    OpenFile(const OpenFile&) = delete;
    OpenFile& operator=(const OpenFile&) = delete;
};

struct FutexWaiter {
    std::uint32_t bitset = linux_abi::kFutexBitsetMatchAny;
    bool woken = false;
};

struct FutexBucket {
    std::condition_variable cv;
    std::vector<std::shared_ptr<FutexWaiter>> waiters;
};

struct FutexKey {
    std::uint64_t address = 0;
    bool shared = false;

    bool operator<(const FutexKey& other) const {
        if (address != other.address) return address < other.address;
        return shared < other.shared;
    }
};

struct Mapping {
    std::uint64_t base = 0;
    std::uint64_t length = 0;
    std::uint64_t prot = 0;
    bool shared = false;
    bool anonymous = false;
};

struct SyscallImpl {
    std::string package_name;
    std::filesystem::path app_data_root;
    std::filesystem::path system_root;
    std::string cwd = "/";
    std::uint64_t page_size = 4096;
    std::uint32_t umask_value = 0022U;

    std::mutex mutex;

    // Descriptor table. 0, 1, 2 are duplicates of host stdin/stdout/stderr.
    std::map<int, std::shared_ptr<OpenFile>> fds;
    std::map<int, bool> fd_cloexec;

    // Guest allocations from mmap(2). Keyed by base address.
    std::map<std::uint64_t, Mapping> mappings;
    // Lazy brk region: one anonymous RW host mapping.
    std::uint64_t brk_base = 0;
    std::uint64_t brk_limit = 0;
    std::uint64_t brk_current = 0;
    static constexpr std::uint64_t kBrkSize = 64ULL * 1024ULL * 1024ULL;

    // Futex wait queues.
    std::map<FutexKey, FutexBucket> futex_buckets;

    // Process credentials and limits (virtual, initialized from host IDs).
    std::uint32_t uid = 0;
    std::uint32_t euid = 0;
    std::uint32_t suid = 0;
    std::uint32_t fsuid = 0;
    std::uint32_t gid = 0;
    std::uint32_t egid = 0;
    std::uint32_t sgid = 0;
    std::uint32_t fsgid = 0;
    std::vector<std::uint32_t> supplementary_groups;
    std::int32_t pgid = 0;
    std::int32_t sid = 0;
    std::array<linux_abi::LinuxRlimit, linux_abi::kRlimitNlimits> rlimits{};
    bool no_new_privs = false;
    std::int32_t dumpable = 1;
    std::int32_t pdeathsig = 0;

    // Signal and thread state (v0: one guest thread per layer). Signal
    // handlers are called directly on the owner thread at syscall returns;
    // no guest rt_sigframe or register context is built.
    std::thread::id owner_thread;
    std::array<linux_abi::LinuxSigaction, linux_abi::kNsig + 1> sigactions{};
    std::uint64_t sigmask = 0;
    std::uint64_t sigpending = 0;
    // Standard signals keep at most one queued siginfo; realtime signals
    // (32..64) keep a FIFO queue with per-record payloads. The pending bit is
    // set while the queue is non-empty.
    std::array<std::deque<linux_abi::LinuxSiginfo>, linux_abi::kNsig + 1> pending_info;
    std::condition_variable signal_cv;
    linux_abi::LinuxStack altstack{0, linux_abi::kSsDisable, 0, 0};
    bool terminated = false;
    std::int32_t termination_signal = 0;
    bool stopped = false;
    std::int32_t stop_signal = 0;
    char thread_name[16] = "peakarium";
    std::uint64_t clear_child_tid = 0;
    std::uint64_t robust_list_head = 0;
    std::uint64_t robust_list_len = 0;

    // Diagnostics.
    std::map<std::uint64_t, std::uint64_t> unsupported;

    // Syscall groups.
    std::int64_t handle_memory(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_files(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_file_meta(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_ioctl(const std::uint64_t* args);
    std::int64_t handle_process(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_process_meta(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_signal(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_sockets(std::uint64_t number, const std::uint64_t* args);
    std::int64_t handle_polling(std::uint64_t number, const std::uint64_t* args);
};

using Impl = SyscallImpl;

// Copies a fixed-size structure from/to guest memory. Guest pointers are host
// addresses in the runtime model; null is rejected with -EFAULT. v0 does not
// validate arbitrary pointers (see README/architecture notes).
template <typename T>
std::int64_t read_guest(std::uint64_t address, T& out) {
    if (address == 0) return -linux_abi::kEfault;
    std::memcpy(&out, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                sizeof(T));
    return 0;
}

template <typename T>
std::int64_t write_guest(std::uint64_t address, const T& value) {
    if (address == 0) return -linux_abi::kEfault;
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(T));
    return 0;
}

std::int64_t read_guest_bytes(std::uint64_t address, void* out, std::size_t count);
std::int64_t write_guest_bytes(std::uint64_t address, const void* data, std::size_t count);
int linux_errno_from_host(int error);
std::int64_t fail_host_errno(int error);
std::int64_t read_guest_cstring(std::uint64_t address, std::string& out);
std::int64_t align_up(std::uint64_t value, std::uint64_t alignment, std::uint64_t& out);
std::int64_t current_timespec(std::int32_t clock_id, linux_abi::LinuxTimespec& out);
std::int64_t validate_timespec(const linux_abi::LinuxTimespec& ts);
std::chrono::nanoseconds timespec_to_duration(const linux_abi::LinuxTimespec& ts);
linux_abi::LinuxTimespec duration_to_timespec(std::chrono::nanoseconds duration);
std::int64_t snapshot_directory(const std::filesystem::path& host,
                                std::vector<DirEntry>& entries);
void append_synthetic_entries(std::vector<DirEntry>& entries,
                              const std::vector<std::string>& names);
void fill_linux_stat_from_host(const struct stat& host, linux_abi::LinuxStat& out);
void fill_synthetic_stat(const std::string& virtual_path, bool is_dir,
                         linux_abi::LinuxStat& out);
// Initializes credentials, process group/session IDs and resource limits from
// the host process. Called once by the SyscallLayer constructor.
void initialize_process_state(Impl& impl);
// Delivers pending unblocked signals to the guest handler on the owner thread.
void deliver_pending_signals(Impl& impl);
// Shared path lookup wrappers for the file-metadata syscall group.
std::int64_t resolve_guest_path(Impl& impl, int dirfd, const std::string& raw,
                                bool allow_final_symlink, ResolvedPath& out);
std::int64_t writable_guest_path(Impl& impl, const std::string& raw,
                                 const ResolvedPath& resolved, bool allow_root);

// Descriptor table and open-file flag helpers shared by the syscall groups.
std::shared_ptr<OpenFile> lookup_fd(Impl& impl, int fd);
int install_fd(Impl& impl, std::shared_ptr<OpenFile> file, bool cloexec);
// Applies guest open status flags (O_APPEND/O_NONBLOCK) to the host descriptor
// when the file is backed by one, then stores the flags. The caller holds
// impl.mutex. Host failure leaves the stored flags unchanged.
std::int64_t apply_file_status_flags(OpenFile& file, std::uint64_t linux_flags);
// Removes epoll registrations for fd and wakes blocked epoll waits.
// The caller holds impl.mutex.
void epoll_on_fd_closed(Impl& impl, int fd);

}  // namespace peakarium::syscall
