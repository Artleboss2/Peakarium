// SPDX-License-Identifier: GPL-2.0-or-later
// Unit tests for the Peakarium Linux-personality syscall layer v0.

#include "internal.hpp"
#include "linux_abi.hpp"
#include "syscall_layer.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/resource.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace peakarium::syscall;
namespace abi = peakarium::syscall::linux_abi;

int g_failures = 0;
int g_checks = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(expr)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

void expect_eq(std::int64_t actual, std::int64_t expected, const char* what, int line) {
    ++g_checks;
    if (actual != expected) {
        std::fprintf(stderr, "FAIL %s:%d: %s (got %lld, want %lld)\n", __FILE__, line, what,
                     static_cast<long long>(actual), static_cast<long long>(expected));
        ++g_failures;
    }
}

#define CHECK_EQ(actual, expected) \
    expect_eq(static_cast<std::int64_t>(actual), static_cast<std::int64_t>(expected), \
              #actual " == " #expected, __LINE__)

std::uint64_t ptr_of(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

void write_host_file(const std::filesystem::path& path, const std::string& content) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string read_host_file(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream),
                       std::istreambuf_iterator<char>());
}

int hit_counter = 0;

struct TemporaryRoot {
    std::filesystem::path root;
    std::filesystem::path data;
    std::filesystem::path system;
    std::filesystem::path outside;
    std::string package = "com.example.probe";

    TemporaryRoot() {
        root = std::filesystem::temp_directory_path() /
               ("peakarium-syscall-" + std::to_string(::getpid()) + "-" +
                std::to_string(hit_counter++));
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
        data = root / "data";
        system = root / "system";
        outside = root / "outside";
        std::filesystem::create_directories(data, ec);
        std::filesystem::create_directories(system / "lib", ec);
        std::filesystem::create_directories(outside, ec);
    }

    ~TemporaryRoot() {
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }
};

struct Fixture {
    TemporaryRoot temp;
    std::unique_ptr<SyscallLayer> layer;

    Fixture() {
        SyscallConfig config;
        config.package_name = temp.package;
        config.app_data_dir = temp.data.string();
        config.guest_system_dir = temp.system.string();
        layer = std::make_unique<SyscallLayer>(config);
    }

    std::int64_t invoke(std::uint64_t number, std::initializer_list<std::uint64_t> values) {
        std::uint64_t args[6] = {0, 0, 0, 0, 0, 0};
        std::size_t i = 0;
        for (std::uint64_t value : values) {
            if (i < 6) args[i++] = value;
        }
        return layer->handle(number, args);
    }
};

std::int64_t open_at(Fixture& fixture, int dirfd, const char* path, std::uint64_t flags,
                     std::uint64_t mode = 0) {
    return fixture.invoke(abi::kSysOpenat, {static_cast<std::uint64_t>(static_cast<std::int64_t>(dirfd)),
                                             ptr_of(path), flags, mode});
}

std::string read_all(Fixture& fixture, const char* guest_path, std::int64_t& open_result) {
    const std::int64_t fd = open_at(fixture, abi::kAtFdcwd, guest_path, abi::kORdonly);
    open_result = fd;
    if (fd < 0) return {};
    std::string out;
    char buffer[256];
    for (;;) {
        const std::int64_t got =
            fixture.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer),
                                           sizeof(buffer)});
        if (got <= 0) {
            if (got < 0) open_result = got;
            break;
        }
        out.append(buffer, static_cast<std::size_t>(got));
    }
    fixture.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)});
    return out;
}

void test_configuration() {
    TemporaryRoot temp;
    SyscallConfig config{temp.package, temp.data.string(), temp.system.string()};
    SyscallLayer layer(config);
    std::uint64_t args[6] = {0};
    CHECK_EQ(layer.handle(abi::kSysGetpid, args), ::getpid());
    CHECK_EQ(layer.unsupported_total(), 0);

    bool threw = false;
    try {
        SyscallConfig bad{"bad/package", temp.data.string(), temp.system.string()};
        SyscallLayer invalid(bad);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    threw = false;
    try {
        SyscallConfig bad{temp.package, (temp.root / "missing").string(), temp.system.string()};
        SyscallLayer invalid(bad);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

void test_memory_wx() {
    Fixture f;
    const std::uint64_t rw = abi::kProtRead | abi::kProtWrite;
    const std::uint64_t anon = abi::kMapPrivate | abi::kMapAnonymous;
    const std::uint64_t nofd = ~std::uint64_t(0);

    const std::int64_t base = f.invoke(abi::kSysMmap, {0, 2 * 4096, rw, anon, nofd, 0});
    CHECK(base > 0);
    CHECK_EQ(base % 4096, 0);
    auto* memory = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(base));
    CHECK_EQ(memory[0], 0);
    CHECK_EQ(memory[8191], 0);
    memory[0] = 0xAB;
    memory[8191] = 0xCD;
    CHECK_EQ(memory[0], 0xAB);
    CHECK_EQ(memory[8191], 0xCD);

    // mprotect to read-only then back to read-write works.
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(base), 4096, abi::kProtRead}),
             0);
    CHECK_EQ(f.invoke(abi::kSysMprotect,
                      {static_cast<std::uint64_t>(base), 4096, abi::kProtRead | abi::kProtWrite}),
             0);

    // Never executable memory.
    const std::int64_t denied =
        f.invoke(abi::kSysMmap, {0, 4096, abi::kProtWrite | abi::kProtExec, anon, nofd, 0});
    CHECK_EQ(denied, -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysMmap, {0, 4096, abi::kProtExec, anon, nofd, 0}), -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysMprotect,
                      {static_cast<std::uint64_t>(base), 4096, abi::kProtRead | abi::kProtExec}),
             -abi::kEperm);
    // The failed mprotect left the page read-write.
    memory[10] = 0x55;
    CHECK_EQ(memory[10], 0x55);

    // Validation errors and unsupported forms.
    CHECK_EQ(f.invoke(abi::kSysMmap, {0, 0, rw, anon, nofd, 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMmap, {0, 4096, rw, abi::kMapPrivate, nofd, 0}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysMmap, {0, 4096, rw, anon | abi::kMapFixed, nofd, 0}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysMmap, {0, 4096, rw, anon, nofd, 1}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(base), 4096, rw}),
             0);  // valid no-op before partial unmap checks

    // Partial munmap splits the mapping; the unmapped page is no longer valid.
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(base) + 4096, 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMprotect,
                      {static_cast<std::uint64_t>(base) + 4096, 4096, abi::kProtRead}),
             -abi::kEnomem);
    CHECK_EQ(f.invoke(abi::kSysMprotect, {0x700000000000ULL, 4096, abi::kProtRead}),
             -abi::kEnomem);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(base), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {0x700000000000ULL, 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(base), 4096}),
             0);  // already unmapped: Linux returns 0
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(base) + 1, 4096}),
             -abi::kEinval);
}

void test_file_mmap_and_mremap() {
    Fixture f;
    const std::uint64_t rw = abi::kProtRead | abi::kProtWrite;
    const std::uint64_t nofd = ~std::uint64_t(0);
    std::string pattern(8192, '\0');
    for (std::size_t i = 0; i < pattern.size(); ++i) {
        pattern[i] = static_cast<char>((i % 251) + 1);
    }
    write_host_file(f.temp.data / "map.bin", pattern);
    const char* file_path = "/data/data/com.example.probe/map.bin";

    // File-backed private read-only mapping and offset handling.
    const std::int64_t fd = open_at(f, abi::kAtFdcwd, file_path, abi::kORdonly);
    CHECK(fd >= 3);
    const std::int64_t base = f.invoke(abi::kSysMmap,
                                       {0, 4096, abi::kProtRead, abi::kMapPrivate,
                                        static_cast<std::uint64_t>(fd), 0});
    CHECK(base > 0);
    CHECK_EQ(base % 4096, 0);
    const auto* mapped = reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(base));
    CHECK(std::memcmp(mapped, pattern.data(), 4096) == 0);
    const std::int64_t second = f.invoke(abi::kSysMmap,
                                         {0, 4096, abi::kProtRead, abi::kMapShared,
                                          static_cast<std::uint64_t>(fd), 4096});
    CHECK(second > 0);
    const auto* mapped_second =
        reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(second));
    CHECK(std::memcmp(mapped_second, pattern.data() + 4096, 4096) == 0);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead, abi::kMapPrivate,
                       static_cast<std::uint64_t>(fd), 1}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead, abi::kMapPrivate, nofd, 0}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead | abi::kProtExec, abi::kMapPrivate,
                       static_cast<std::uint64_t>(fd), 0}),
             -abi::kEperm);
    const std::int64_t dirfd = open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe",
                                       abi::kORdonly);
    CHECK(dirfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead, abi::kMapPrivate,
                       static_cast<std::uint64_t>(dirfd), 0}),
             -abi::kEnodev);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dirfd)});

    // A writable shared mapping needs a writable descriptor.
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, rw, abi::kMapShared,
                       static_cast<std::uint64_t>(fd), 0}),
             -abi::kEacces);

    // MAP_PRIVATE writes stay private; the file descriptor can be closed
    // while the mapping is still alive.
    const std::int64_t rw_fd = open_at(f, abi::kAtFdcwd, file_path, abi::kORdwr);
    CHECK(rw_fd >= 3);
    const std::int64_t private_rw = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapPrivate, static_cast<std::uint64_t>(rw_fd), 0});
    CHECK(private_rw > 0);
    auto* private_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(private_rw));
    private_bytes[0] = 'P';
    CHECK_EQ(private_bytes[0], 'P');
    char first = 0;
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(rw_fd), ptr_of(&first), 1, 0}),
             1);
    CHECK_EQ(first, pattern[0]);

    // MAP_SHARED writes reach the file and survive close(fd).
    const std::int64_t shared = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapShared, static_cast<std::uint64_t>(rw_fd), 0});
    CHECK(shared > 0);
    auto* shared_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(shared));
    CHECK_EQ(shared_bytes[1], static_cast<unsigned char>(pattern[1]));
    shared_bytes[1] = 'S';
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(rw_fd)});
    CHECK_EQ(shared_bytes[1], 'S');
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(fd), ptr_of(&first), 1, 1}),
             1);
    CHECK_EQ(first, 'S');
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)});

    // File-backed mappings cannot be moved by the anonymous-only mremap v0.
    CHECK_EQ(f.invoke(abi::kSysMremap,
                      {static_cast<std::uint64_t>(base), 4096, 8192, abi::kMremapMaymove, 0}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(base), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(second), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(private_rw), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(shared), 4096}), 0);

    // Memfd private mappings see a snapshot; shared memfd mappings are open.
    const std::int64_t memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("map"), 0});
    CHECK(memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {static_cast<std::uint64_t>(memfd), ptr_of("memfd-data"), 10}),
             10);
    const std::int64_t mem_mapping = f.invoke(
        abi::kSysMmap, {0, 4096, abi::kProtRead, abi::kMapPrivate,
                        static_cast<std::uint64_t>(memfd), 0});
    CHECK(mem_mapping > 0);
    const auto* mem_bytes =
        reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(mem_mapping));
    CHECK(std::memcmp(mem_bytes, "memfd-data", 10) == 0);
    CHECK_EQ(mem_bytes[10], 0);
    CHECK_EQ(mem_bytes[4095], 0);

    // Private memfd mappings are isolated snapshots: writes through the
    // mapping do not reach the memfd and later memfd writes are not seen.
    const std::int64_t mem_rw = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapPrivate,
                        static_cast<std::uint64_t>(memfd), 0});
    CHECK(mem_rw > 0);
    auto* mem_rw_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(mem_rw));
    mem_rw_bytes[0] = 'X';
    CHECK_EQ(f.invoke(abi::kSysPwrite64,
                      {static_cast<std::uint64_t>(memfd), ptr_of("Z"), 1, 1}),
             1);
    CHECK_EQ(mem_rw_bytes[0], 'X');
    CHECK_EQ(mem_rw_bytes[1], 'e');
    char memfd_head[2] = {0};
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(memfd), ptr_of(memfd_head), 2, 0}),
             2);
    CHECK_EQ(memfd_head[0], 'm');
    CHECK_EQ(memfd_head[1], 'Z');
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(memfd)});
    CHECK_EQ(reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(mem_mapping))[0],
             'm');
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(mem_mapping), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(mem_rw), 4096}), 0);
    const std::int64_t memfd2 = f.invoke(abi::kSysMemfdCreate, {ptr_of("shared"), 0});
    CHECK(memfd2 >= 3);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead, abi::kMapShared,
                       static_cast<std::uint64_t>(memfd2), 0}),
             -abi::kEnosys);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(memfd2)});

    // mremap: anonymous private grow (moves), shrink (in place).
    const std::int64_t anon_base = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapPrivate | abi::kMapAnonymous, nofd, 0});
    CHECK(anon_base > 0);
    auto* anon_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(anon_base));
    anon_bytes[0] = 0x11;
    anon_bytes[4095] = 0x22;
    CHECK_EQ(f.invoke(abi::kSysMremap,
                      {static_cast<std::uint64_t>(anon_base), 4096, 8192, 0}),
             -abi::kEnomem);
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(anon_base), 4096, rw}),
             0);
    const std::int64_t grown = f.invoke(
        abi::kSysMremap,
        {static_cast<std::uint64_t>(anon_base), 4096, 8192, abi::kMremapMaymove, 0});
    CHECK(grown > 0);
    CHECK_EQ(grown % 4096, 0);
    auto* grown_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(grown));
    CHECK_EQ(grown_bytes[0], 0x11);
    CHECK_EQ(grown_bytes[4095], 0x22);
    CHECK_EQ(grown_bytes[4096], 0);
    CHECK_EQ(grown_bytes[8191], 0);
    grown_bytes[8191] = 0x33;
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(anon_base), 4096, abi::kProtRead}),
             -abi::kEnomem);  // old mapping was moved away
    const std::int64_t shrunk = f.invoke(
        abi::kSysMremap, {static_cast<std::uint64_t>(grown), 8192, 4096, 0, 0});
    CHECK_EQ(shrunk, grown);
    CHECK_EQ(grown_bytes[4095], 0x22);
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(grown) + 4096, 4096, rw}),
             -abi::kEnomem);  // tail page was unmapped
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(grown), 4096}), 0);

    // mremap validation and unsupported forms.
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(grown), 4096, 8192,
                                        abi::kMremapMaymove, 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysMremap, {1, 4096, 8192, abi::kMremapMaymove, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(anon_base), 0, 8192,
                                        abi::kMremapMaymove, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(anon_base), 4096, 0,
                                        abi::kMremapMaymove, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(anon_base), 4096, 8192,
                                        abi::kMremapFixed, 0}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(anon_base), 4096, 8192,
                                        abi::kMremapDontunmap, 0}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysMremap, {static_cast<std::uint64_t>(anon_base), 4096, 8192,
                                        0x80, 0}),
             -abi::kEinval);

    // A PROT_NONE mapping keeps its bytes across a moving mremap.
    const std::int64_t hidden = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapPrivate | abi::kMapAnonymous, nofd, 0});
    CHECK(hidden > 0);
    reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(hidden))[0] = 0x5A;
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(hidden), 4096, abi::kProtNone}),
             0);
    const std::int64_t moved = f.invoke(
        abi::kSysMremap,
        {static_cast<std::uint64_t>(hidden), 4096, 8192, abi::kMremapMaymove, 0});
    CHECK(moved > 0);
    CHECK_EQ(f.invoke(abi::kSysMprotect,
                      {static_cast<std::uint64_t>(moved), 8192, abi::kProtRead}),
             0);
    const auto* hidden_bytes =
        reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(moved));
    CHECK_EQ(hidden_bytes[0], 0x5A);
    CHECK_EQ(hidden_bytes[8191], 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(moved), 8192}), 0);

    // Partial mremap splits the source mapping and moves only the named part.
    const std::int64_t split = f.invoke(
        abi::kSysMmap, {0, 8192, rw, abi::kMapPrivate | abi::kMapAnonymous, nofd, 0});
    CHECK(split > 0);
    auto* split_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(split));
    split_bytes[0] = 0x41;
    split_bytes[4096] = 0x42;
    const std::int64_t moved_part = f.invoke(
        abi::kSysMremap,
        {static_cast<std::uint64_t>(split), 4096, 8192, abi::kMremapMaymove, 0});
    CHECK(moved_part > 0);
    CHECK_EQ(reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(moved_part))[0], 0x41);
    CHECK_EQ(split_bytes[4096], 0x42);  // untouched tail stays at the old address
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(split) + 4096, 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(moved_part), 8192}), 0);

    // Shared anonymous mappings are refused by mremap v0.
    const std::int64_t shared_anon = f.invoke(
        abi::kSysMmap, {0, 4096, rw, abi::kMapShared | abi::kMapAnonymous, nofd, 0});
    CHECK(shared_anon > 0);
    CHECK_EQ(f.invoke(abi::kSysMremap,
                      {static_cast<std::uint64_t>(shared_anon), 4096, 8192,
                       abi::kMremapMaymove, 0}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(shared_anon), 4096}), 0);

    // mprotect splits records; re-protecting the whole range merges them again
    // so a following whole-mapping mremap sees one contiguous mapping.
    const std::int64_t merged = f.invoke(
        abi::kSysMmap, {0, 8192, rw, abi::kMapPrivate | abi::kMapAnonymous, nofd, 0});
    CHECK(merged > 0);
    auto* merged_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(merged));
    merged_bytes[0] = 0x61;
    merged_bytes[4096] = 0x62;
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(merged), 4096, abi::kProtRead}), 0);
    CHECK_EQ(f.invoke(abi::kSysMprotect, {static_cast<std::uint64_t>(merged), 4096, rw}), 0);
    const std::int64_t remapped = f.invoke(
        abi::kSysMremap,
        {static_cast<std::uint64_t>(merged), 8192, 12288, abi::kMremapMaymove, 0});
    CHECK(remapped > 0);
    const auto* remapped_bytes =
        reinterpret_cast<const unsigned char*>(static_cast<std::uintptr_t>(remapped));
    CHECK_EQ(remapped_bytes[0], 0x61);
    CHECK_EQ(remapped_bytes[4096], 0x62);
    CHECK_EQ(remapped_bytes[8192], 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(remapped), 12288}), 0);

    // Shrinking the first part of a bigger split mapping keeps the tail.
    const std::int64_t shrink_split = f.invoke(
        abi::kSysMmap, {0, 8192, rw, abi::kMapPrivate | abi::kMapAnonymous, nofd, 0});
    CHECK(shrink_split > 0);
    auto* shrink_bytes = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(shrink_split));
    shrink_bytes[0] = 0x71;
    shrink_bytes[4096] = 0x72;
    CHECK_EQ(f.invoke(abi::kSysMprotect,
                      {static_cast<std::uint64_t>(shrink_split), 4096, abi::kProtRead}), 0);
    const std::int64_t shrunk_part = f.invoke(
        abi::kSysMremap, {static_cast<std::uint64_t>(shrink_split), 4096, 4096, 0, 0});
    CHECK_EQ(shrunk_part, shrink_split);
    CHECK_EQ(shrink_bytes[0], 0x71);
    CHECK_EQ(shrink_bytes[4096], 0x72);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(shrink_split), 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysMunmap, {static_cast<std::uint64_t>(shrink_split) + 4096, 4096}), 0);
}

void test_brk() {
    Fixture f;
    const std::int64_t base = f.invoke(abi::kSysBrk, {0});
    CHECK(base > 0);
    CHECK_EQ(base % 4096, 0);
    CHECK_EQ(f.invoke(abi::kSysBrk, {static_cast<std::uint64_t>(base)}), base);
    CHECK_EQ(f.invoke(abi::kSysBrk, {static_cast<std::uint64_t>(base) + 8192}),
             base + 8192);
    CHECK_EQ(f.invoke(abi::kSysBrk, {0}), base + 8192);
    auto* memory = reinterpret_cast<unsigned char*>(static_cast<std::uintptr_t>(base));
    memory[0] = 0x7F;
    CHECK_EQ(memory[0], 0x7F);
    // A request outside the reserved brk region fails by returning the current break.
    CHECK_EQ(f.invoke(abi::kSysBrk,
                      {static_cast<std::uint64_t>(base) + 64ULL * 1024ULL * 1024ULL + 4096}),
             base + 8192);
    CHECK_EQ(f.invoke(abi::kSysBrk, {static_cast<std::uint64_t>(base) + 4096}), base + 4096);
    CHECK_EQ(f.invoke(abi::kSysBrk, {0}), base + 4096);
}

void test_virtual_paths() {
    Fixture f;
    write_host_file(f.temp.data / "in.txt", "hello world");
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");
    write_host_file(f.temp.outside / "secret.txt", "secret");
    std::error_code ec;
    std::filesystem::create_symlink(f.temp.outside / "secret.txt", f.temp.data / "escape-link",
                                    ec);
    CHECK(!ec);
    ec.clear();
    std::filesystem::create_symlink(f.temp.outside / "secret.txt", f.temp.system / "escape", ec);
    CHECK(!ec);

    const char* guest_in = "/data/data/com.example.probe/in.txt";
    std::int64_t open_result = 0;
    CHECK(read_all(f, guest_in, open_result) == "hello world");
    CHECK(open_result >= 3);

    // Re-open for descriptor-level checks.
    const std::int64_t fd = open_at(f, abi::kAtFdcwd, guest_in, abi::kORdonly);
    CHECK(fd >= 3);
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFstat, {static_cast<std::uint64_t>(fd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfreg);
    CHECK_EQ(stat_value.st_size, 11);
    char buffer[16] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 5}), 5);
    CHECK(std::memcmp(buffer, "hello", 5) == 0);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(fd), 6, 0}), 6);
    std::memset(buffer, 0, sizeof(buffer));
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 10}), 5);
    CHECK(std::strcmp(buffer, "world") == 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 10}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 1}),
             -abi::kEbadf);

    // Directory-relative open.
    const std::int64_t dirfd = open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe",
                                       abi::kORdonly | abi::kODirectory);
    CHECK(dirfd >= 3);
    const std::int64_t nested = open_at(f, static_cast<int>(dirfd), "in.txt", abi::kORdonly);
    CHECK(nested >= 3);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(nested), ptr_of(buffer), 5}), 5);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(nested)});
    CHECK_EQ(open_at(f, static_cast<int>(dirfd), "../com.example.probe/in.txt", abi::kORdonly),
             -abi::kEacces);
    CHECK_EQ(open_at(f, static_cast<int>(dirfd), "../../other/in.txt", abi::kORdonly),
             -abi::kEacces);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dirfd)});
    CHECK_EQ(open_at(f, 9999, "in.txt", abi::kORdonly), -abi::kEbadf);
    const std::int64_t regular =
        open_at(f, abi::kAtFdcwd, guest_in, abi::kORdonly);
    CHECK_EQ(open_at(f, static_cast<int>(regular), "child", abi::kORdonly), -abi::kEnotdir);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(regular)});

    // /system is mounted read-only.
    std::int64_t result = 0;
    const char* system_lib = "/system/lib/libfoo.so";
    CHECK(read_all(f, system_lib, result) == "system-lib");
    CHECK_EQ(open_at(f, abi::kAtFdcwd, system_lib, abi::kORdwr), -abi::kErofs);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/system/new.so",
                     abi::kORdonly | abi::kOCreat, 0644),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysMkdirat, {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                                         ptr_of("/system/newdir"), 0755}),
             -abi::kErofs);
    const char* old_system = "/system/lib/libfoo.so";
    const char* new_system = "/system/lib/renamed.so";
    CHECK_EQ(f.invoke(abi::kSysRenameat, {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                                          ptr_of(old_system),
                                          static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                                          ptr_of(new_system)}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat, {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                                          ptr_of(system_lib), 0}),
             -abi::kErofs);

    // Symlinks are never followed in guest mounts.
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe/escape-link",
                     abi::kORdonly),
             -abi::kEloop);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/system/escape", abi::kORdonly), -abi::kEloop);
    abi::LinuxStat link_stat{};
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe/escape-link"), ptr_of(&link_stat),
                       abi::kAtSymlinkNofollow}),
             0);
    CHECK_EQ(link_stat.st_mode & abi::kSIfmt, abi::kSIfLnk);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe/escape-link"), ptr_of(&link_stat), 0}),
             -abi::kEloop);

    // Paths cannot leave the allowed mounts.
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/etc/passwd", abi::kORdonly), -abi::kEnoent);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/data/data/other.pkg/in.txt", abi::kORdonly),
             -abi::kEnoent);
    CHECK_EQ(open_at(f, abi::kAtFdcwd,
                     "/data/data/com.example.probe/../../../../etc/passwd", abi::kORdonly),
             -abi::kEacces);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/system/../data/data/com.example.probe/in.txt",
                     abi::kORdonly),
             -abi::kEacces);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/data/data/pkg/../com.example.probe/in.txt",
                     abi::kORdonly),
             -abi::kEacces);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/proc/self/maps", abi::kORdonly), -abi::kEnoent);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "in.txt", abi::kORdonly), -abi::kEnoent);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, nullptr, abi::kORdonly), -abi::kEfault);

    // Trailing slash on a regular file.
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe/in.txt/", abi::kORdonly),
             -abi::kEnotdir);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, guest_in, abi::kOPath), -abi::kEinval);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, guest_in, 3), -abi::kEinval);

    // cwd.
    char cwd[8] = {0};
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {ptr_of(cwd), sizeof(cwd)}), 2);
    CHECK(std::strcmp(cwd, "/") == 0);
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {ptr_of(cwd), 1}), -abi::kErange);
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {0, sizeof(cwd)}), -abi::kEfault);

    // Device nodes.
    const std::int64_t nullfd = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdwr);
    CHECK(nullfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {static_cast<std::uint64_t>(nullfd), ptr_of("x"), 1}), 1);
    CHECK_EQ(f.invoke(abi::kSysFstat, {static_cast<std::uint64_t>(nullfd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfchr);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(nullfd)});
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/dev/null/", abi::kORdonly), -abi::kEnotdir);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, "/dev/unknown", abi::kORdonly), -abi::kEnoent);
}

void test_create_stat_dirs() {
    Fixture f;
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");
    const char* file_path = "/data/data/com.example.probe/new.txt";
    const std::int64_t fd =
        open_at(f, abi::kAtFdcwd, file_path,
                abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0644);
    CHECK(fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {static_cast<std::uint64_t>(fd), ptr_of("hello"), 5}), 5);
    CHECK_EQ(f.invoke(abi::kSysPwrite64,
                      {static_cast<std::uint64_t>(fd), ptr_of("!"), 1, 6}),
             1);
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFstat, {static_cast<std::uint64_t>(fd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_size, 7);
    char hole[2] = {0x7F, 0x7F};
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(fd), ptr_of(hole), 2, 5}),
             2);
    CHECK_EQ(static_cast<unsigned char>(hole[0]), 0);
    CHECK_EQ(hole[1], '!');
    CHECK_EQ(f.invoke(abi::kSysLseek,
                      {static_cast<std::uint64_t>(fd),
                       static_cast<std::uint64_t>(static_cast<std::int64_t>(-100)), 1}),
             -abi::kEinval);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)});
    CHECK(read_host_file(f.temp.data / "new.txt") == std::string("hello\0!", 7));

    // O_EXCL on an existing file and O_APPEND.
    CHECK_EQ(open_at(f, abi::kAtFdcwd, file_path, abi::kORdwr | abi::kOCreat | abi::kOExcl,
                     0644),
             -abi::kEexist);
    const std::int64_t append_fd =
        open_at(f, abi::kAtFdcwd, file_path, abi::kOWronly | abi::kOAppend);
    CHECK(append_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {static_cast<std::uint64_t>(append_fd), ptr_of(" world"), 6}),
             6);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(append_fd)});
    CHECK(read_host_file(f.temp.data / "new.txt") == std::string("hello\0! world", 13));

    // Directory creation and listing.
    const char* sub_path = "/data/data/com.example.probe/sub";
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(sub_path), 0755}),
             0);
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(sub_path), 0755}),
             -abi::kEexist);
    // Directory snapshots are taken when the directory is opened, so create
    // the child before opening the directory descriptor.
    write_host_file(f.temp.data / "sub" / "child.txt", "kid");
    const std::int64_t subfd = open_at(f, abi::kAtFdcwd, sub_path,
                                       abi::kORdonly | abi::kODirectory);
    CHECK(subfd >= 3);

    std::vector<unsigned char> dir_buffer(4096);
    const std::int64_t listed = f.invoke(abi::kSysGetdents64,
                                         {static_cast<std::uint64_t>(subfd),
                                          ptr_of(dir_buffer.data()), dir_buffer.size()});
    CHECK(listed > 0);
    std::vector<std::string> names;
    bool saw_regular_child = false;
    std::size_t offset = 0;
    while (offset + 19 <= static_cast<std::size_t>(listed)) {
        std::uint16_t record_length = 0;
        std::uint8_t type = 0;
        std::memcpy(&record_length, dir_buffer.data() + offset + 16, 2);
        type = dir_buffer[offset + 18];
        const std::string name(reinterpret_cast<const char*>(dir_buffer.data() + offset + 19));
        names.push_back(name);
        if (name == "child.txt" && type == abi::kDtReg) saw_regular_child = true;
        if (record_length == 0) break;
        offset += record_length;
    }
    CHECK(saw_regular_child);
    bool saw_dot = false;
    bool saw_dotdot = false;
    for (const auto& name : names) {
        if (name == ".") saw_dot = true;
        if (name == "..") saw_dotdot = true;
    }
    CHECK(saw_dot);
    CHECK(saw_dotdot);
    CHECK_EQ(f.invoke(abi::kSysGetdents64,
                      {static_cast<std::uint64_t>(subfd), ptr_of(dir_buffer.data()),
                       dir_buffer.size()}),
             0);
    // A single byte is too small for the next record when the directory is
    // rewound by reopening; fresh directory has entries and small buffer -> EINVAL.
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(subfd)});
    const std::int64_t subfd2 = open_at(f, abi::kAtFdcwd, sub_path,
                                        abi::kORdonly | abi::kODirectory);
    CHECK_EQ(f.invoke(abi::kSysGetdents64,
                      {static_cast<std::uint64_t>(subfd2), ptr_of(dir_buffer.data()), 4}),
             -abi::kEinval);
    char one = 0;
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(subfd2), ptr_of(&one), 1}),
             -abi::kEisdir);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(subfd2)});

    // Stat variants.
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(file_path), ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfreg);
    CHECK_EQ(stat_value.st_size, 13);
    const std::int64_t check_fd = open_at(f, abi::kAtFdcwd, file_path, abi::kORdonly);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(check_fd), ptr_of(""), ptr_of(&stat_value),
                       abi::kAtEmptyPath}),
             0);
    CHECK_EQ(stat_value.st_size, 13);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(check_fd), ptr_of(""), ptr_of(&stat_value), 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(check_fd), ptr_of("x"), ptr_of(&stat_value),
                       abi::kAtEmptyPath}),
             -abi::kEnotdir);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(check_fd)});
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe/missing"), ptr_of(&stat_value), 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(file_path), 0, 0}),
             -abi::kEfault);

    // O_DIRECTORY and directory write errors.
    CHECK_EQ(open_at(f, abi::kAtFdcwd, file_path, abi::kORdonly | abi::kODirectory),
             -abi::kEnotdir);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, sub_path, abi::kOWronly), -abi::kEisdir);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, sub_path, abi::kORdonly | abi::kOCreat | abi::kOExcl),
             -abi::kEexist);
    const std::int64_t regular_fd = open_at(f, abi::kAtFdcwd, file_path, abi::kORdonly);
    CHECK_EQ(f.invoke(abi::kSysGetdents64,
                      {static_cast<std::uint64_t>(regular_fd), ptr_of(dir_buffer.data()),
                       dir_buffer.size()}),
             -abi::kEnotdir);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(regular_fd)});

    // Rename, renameat2 NOREPLACE, unlink.
    const char* renamed_path = "/data/data/com.example.probe/renamed.txt";
    CHECK_EQ(f.invoke(abi::kSysRenameat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(file_path),
                       static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(renamed_path)}),
             0);
    CHECK(std::filesystem::exists(f.temp.data / "renamed.txt"));
    CHECK(!std::filesystem::exists(f.temp.data / "new.txt"));
    const std::int64_t dirfd = open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe",
                                       abi::kORdonly | abi::kODirectory);
    CHECK_EQ(f.invoke(abi::kSysRenameat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(renamed_path), static_cast<std::uint64_t>(dirfd),
                       ptr_of("sub/child.txt"), abi::kRenameNoreplace}),
             -abi::kEexist);
    CHECK_EQ(f.invoke(abi::kSysRenameat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(renamed_path), static_cast<std::uint64_t>(dirfd),
                       ptr_of("sub/moved.txt"), abi::kRenameNoreplace}),
             0);
    CHECK(!std::filesystem::exists(f.temp.data / "renamed.txt"));
    CHECK(std::filesystem::exists(f.temp.data / "sub" / "moved.txt"));
    CHECK_EQ(f.invoke(abi::kSysRenameat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(file_path), static_cast<std::uint64_t>(dirfd),
                       ptr_of("sub/x.txt"), 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysRenameat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe/sub/moved.txt"),
                       static_cast<std::uint64_t>(dirfd), ptr_of("sub/x.txt"),
                       abi::kRenameExchange}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("sub/moved.txt"), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("sub/child.txt"),
                       abi::kAtRemovedir}),
             -abi::kEnotdir);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("sub/child.txt"), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("sub"), abi::kAtRemovedir}),
             0);

    // Non-empty directory cannot be removed.
    CHECK_EQ(f.invoke(abi::kSysMkdirat, {static_cast<std::uint64_t>(dirfd), ptr_of("keep"), 0755}),
             0);
    const std::int64_t keep_file =
        open_at(f, static_cast<int>(dirfd), "keep/file", abi::kOCreat | abi::kORdwr, 0644);
    CHECK(keep_file >= 3);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(keep_file)});
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("keep"), abi::kAtRemovedir}),
             -abi::kEnotempty);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("keep/file"), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(dirfd), ptr_of("keep"), abi::kAtRemovedir}),
             0);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dirfd)});

    // Mount roots cannot be removed or replaced.
    CHECK_EQ(f.invoke(abi::kSysUnlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe"), 0}),
             -abi::kEbusy);
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/data/data/com.example.probe"), 0755}),
             -abi::kEexist);

    // faccessat.
    CHECK_EQ(f.invoke(abi::kSysFaccessat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(sub_path), abi::kFok, 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysFaccessat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/system/lib/libfoo.so"), abi::kRok, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFaccessat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/system/lib/libfoo.so"), abi::kWok, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFaccessat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/system/lib/libfoo.so"), abi::kFok, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFaccessat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/system/lib/libfoo.so"), 8, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFaccessat2,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/system/lib/libfoo.so"), abi::kFok, 0x10000}),
             -abi::kEinval);
}

void test_readlinkat() {
    Fixture f;
    write_host_file(f.temp.data / "in.txt", "hello world");
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");
    std::error_code symlink_error;
    std::filesystem::create_symlink("libfoo.so", f.temp.system / "lib" / "link.so",
                                    symlink_error);
    CHECK(!symlink_error);

    const std::int64_t file_fd = open_at(f, abi::kAtFdcwd,
                                         "/data/data/com.example.probe/in.txt", abi::kORdonly);
    CHECK(file_fd >= 3);
    const std::int64_t dirfd = open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe",
                                       abi::kORdonly);
    CHECK(dirfd >= 3);
    const std::int64_t nested_fd = open_at(f, static_cast<int>(dirfd), "in.txt", abi::kORdonly);
    CHECK(nested_fd >= 3);
    const std::int64_t nullfd = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly);
    CHECK(nullfd >= 3);
    const std::int64_t memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("probe"), 0});
    CHECK(memfd >= 3);

    char buffer[256];
    auto read_link = [&](int relative_dirfd, const char* path, std::size_t size) -> std::int64_t {
        std::memset(buffer, 0x5A, sizeof buffer);
        return f.invoke(abi::kSysReadlinkat,
                        {static_cast<std::uint64_t>(static_cast<std::int64_t>(relative_dirfd)),
                         ptr_of(path), ptr_of(buffer), static_cast<std::uint64_t>(size)});
    };
    auto expect_link = [&](int relative_dirfd, const char* path, const std::string& expected) {
        const std::int64_t result = read_link(relative_dirfd, path, sizeof buffer);
        CHECK_EQ(result, static_cast<std::int64_t>(expected.size()));
        CHECK(result >= 0 &&
              std::memcmp(buffer, expected.data(), static_cast<std::size_t>(result)) == 0);
        CHECK(result >= 0 && result < static_cast<std::int64_t>(sizeof buffer) &&
              buffer[result] == 0x5A);  // readlinkat does not append a NUL byte
    };

    expect_link(abi::kAtFdcwd, "/proc/self/cwd", "/");
    expect_link(abi::kAtFdcwd, "/proc/self/fd/0", "/dev/stdin");
    expect_link(abi::kAtFdcwd, "/proc/self/fd/1", "/dev/stdout");
    expect_link(abi::kAtFdcwd, "/proc/self/fd/2", "/dev/stderr");

    // Truncation copies only the first bytes and does not NUL-terminate.
    const std::string file_path = "/data/data/com.example.probe/in.txt";
    const std::string file_link = "/proc/self/fd/" + std::to_string(file_fd);
    const std::int64_t truncated = read_link(abi::kAtFdcwd, file_link.c_str(), 5);
    CHECK_EQ(truncated, 5);
    CHECK(std::memcmp(buffer, "/data", 5) == 0);
    CHECK_EQ(buffer[5], 0x5A);

    // Full virtual paths for files, directories, devices and memfds.
    expect_link(abi::kAtFdcwd, file_link.c_str(), file_path);
    const std::string dir_link = "/proc/self/fd/" + std::to_string(dirfd);
    expect_link(abi::kAtFdcwd, dir_link.c_str(), "/data/data/com.example.probe");
    const std::string nested_link = "/proc/self/fd/" + std::to_string(nested_fd);
    expect_link(abi::kAtFdcwd, nested_link.c_str(), file_path);
    const std::string null_link = "/proc/self/fd/" + std::to_string(nullfd);
    expect_link(abi::kAtFdcwd, null_link.c_str(), "/dev/null");
    const std::string memfd_link = "/proc/self/fd/" + std::to_string(memfd);
    expect_link(abi::kAtFdcwd, memfd_link.c_str(), "/memfd:probe");

    // Relative path through a root directory descriptor.
    const std::int64_t rootfd = open_at(f, abi::kAtFdcwd, "/", abi::kORdonly | abi::kODirectory);
    CHECK(rootfd >= 3);
    const std::string relative_link = "proc/self/fd/" + std::to_string(file_fd);
    expect_link(static_cast<int>(rootfd), relative_link.c_str(), file_path);
    // dup shares the open file description, so the fd link is the same.
    const std::int64_t dupfd = f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(file_fd)});
    CHECK(dupfd >= 3);
    const std::string dup_link = "/proc/self/fd/" + std::to_string(dupfd);
    expect_link(abi::kAtFdcwd, dup_link.c_str(), file_path);

    // Error cases.
    CHECK_EQ(read_link(abi::kAtFdcwd, file_link.c_str(), 0), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of(file_link.c_str()), 0, 16}),
             -abi::kEfault);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/data/data/com.example.probe/in.txt", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/data/data/com.example.probe", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/dev/null", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/data/data/com.example.probe/missing", 64),
             -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/fd/9999", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/fd/abc", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/fd/", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, (file_link + "/").c_str(), 64), -abi::kEnotdir);
    CHECK_EQ(read_link(abi::kAtFdcwd, (file_link + "/.").c_str(), 64), -abi::kEnotdir);
    CHECK_EQ(read_link(abi::kAtFdcwd, (file_link + "/..").c_str(), 64), -abi::kEnotdir);
    CHECK_EQ(read_link(abi::kAtFdcwd, (file_link + "/x").c_str(), 64), -abi::kEnotdir);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/cwd/", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/cwd/.", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/cwd/..", 64), -abi::kEinval);
    const std::string dir_link_slash = dir_link + "/";
    const std::string dir_link_dot = dir_link + "/.";
    const std::string dir_link_dotdot = dir_link + "/..";
    CHECK_EQ(read_link(abi::kAtFdcwd, dir_link_slash.c_str(), 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, dir_link_dot.c_str(), 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, dir_link_dotdot.c_str(), 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, (dir_link + "/in.txt").c_str(), 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, (dir_link + "/missing").c_str(), 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/cwd/data", 64), -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/cwd/missing", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/fd/9999/.", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/fd/abc/x", 64), -abi::kEnoent);
    // bufsiz is a signed 32-bit int on Linux; negative and oversized values
    // (whose low 32 bits are zero or negative) are EINVAL.
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/proc/self/cwd"), ptr_of(buffer), 0xffffffffULL}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/proc/self/cwd"), ptr_of(buffer), 0x80000000ULL}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       ptr_of("/proc/self/cwd"), ptr_of(buffer), 0x100000000ULL}),
             -abi::kEinval);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/exe", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/proc/self/maps", 64), -abi::kEnoent);
    CHECK_EQ(read_link(abi::kAtFdcwd, "", 64), -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                       0, ptr_of(buffer), 64}),
             -abi::kEfault);
    CHECK_EQ(read_link(9999, "x", 64), -abi::kEbadf);
    CHECK_EQ(read_link(static_cast<int>(file_fd), "x", 64), -abi::kEnotdir);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/system/lib/link.so", 64), 9);
    CHECK(std::memcmp(buffer, "libfoo.so", 9) == 0);
    CHECK_EQ(read_link(abi::kAtFdcwd, "/system/lib/link.so/child", 64), -abi::kEloop);
    CHECK_EQ(f.layer->unsupported_total(), 0);

    // Closing the descriptor removes its proc link; a duplicate keeps it.
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(file_fd)});
    CHECK_EQ(read_link(abi::kAtFdcwd, file_link.c_str(), 64), -abi::kEnoent);
    const std::int64_t dup_result = read_link(abi::kAtFdcwd, dup_link.c_str(), 64);
    CHECK_EQ(dup_result, static_cast<std::int64_t>(file_path.size()));
    CHECK(dup_result >= 0 &&
          std::memcmp(buffer, file_path.data(), static_cast<std::size_t>(dup_result)) == 0);
    CHECK(dup_result >= 0 && buffer[dup_result] == 0x5A);
}

void test_memfd_dup_fcntl_iovec() {
    Fixture f;
    const std::int64_t fd = f.invoke(abi::kSysMemfdCreate, {ptr_of("test"), 1});
    CHECK(fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(fd), abi::kFGetfd, 0}),
             abi::kFdCloexec);
    CHECK_EQ(f.invoke(abi::kSysMemfdCreate, {ptr_of("bad"), 2}), -abi::kEinval);

    CHECK_EQ(f.invoke(abi::kSysWrite, {static_cast<std::uint64_t>(fd), ptr_of("abcdef"), 6}), 6);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(fd), 0, 0}), 0);
    char buffer[32] = {0};
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(fd), ptr_of(buffer), 3, 2}),
             3);
    CHECK(std::memcmp(buffer, "cde", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 2}), 2);
    CHECK(std::memcmp(buffer, "ab", 2) == 0);

    // dup shares the open file description (offset and flags).
    const std::int64_t dupfd = f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(fd)});
    CHECK(dupfd >= 3 && dupfd != fd);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(dupfd), abi::kFGetfd, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(dupfd), ptr_of(buffer), 2}), 2);
    CHECK(std::memcmp(buffer, "cd", 2) == 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(dupfd), ptr_of(buffer), 2}), 2);
    CHECK(std::memcmp(buffer, "ef", 2) == 0);

    // writev appends "ghij", readv reads the whole content back.
    char a[] = "gh";
    char b[] = "ij";
    abi::LinuxIovec write_vectors[2] = {{ptr_of(a), 2}, {ptr_of(b), 2}};
    CHECK_EQ(f.invoke(abi::kSysWritev, {static_cast<std::uint64_t>(dupfd),
                                        ptr_of(write_vectors), 2}),
             4);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(dupfd), 0, 0}), 0);
    char part1[3] = {0};
    char part2[16] = {0};
    abi::LinuxIovec read_vectors[2] = {{ptr_of(part1), 3}, {ptr_of(part2), sizeof(part2)}};
    CHECK_EQ(f.invoke(abi::kSysReadv, {static_cast<std::uint64_t>(dupfd),
                                       ptr_of(read_vectors), 2}),
             10);
    CHECK(std::memcmp(part1, "abc", 3) == 0);
    CHECK(std::string(part2, 7) == "defghij");
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFstat, {static_cast<std::uint64_t>(dupfd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfreg);
    CHECK_EQ(stat_value.st_size, 10);

    // dup3 and F_DUPFD_CLOEXEC.
    CHECK_EQ(f.invoke(abi::kSysDup3, {static_cast<std::uint64_t>(dupfd), 50, abi::kOCloexec}),
             50);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {50, abi::kFGetfd, 0}), abi::kFdCloexec);
    CHECK_EQ(f.invoke(abi::kSysDup3, {50, 50, 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysDup3, {50, 51, 2}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysDup3, {9999, 52, 0}), -abi::kEbadf);
    const std::int64_t high = f.invoke(abi::kSysFcntl, {50, abi::kFDupfdCloexec, 0});
    CHECK(high >= 3);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(high), abi::kFGetfd, 0}),
             abi::kFdCloexec);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {50, abi::kFGetfl, 0}) & abi::kOAccmode, abi::kORdwr);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {50, abi::kFSetfl, abi::kONonblock}), 0);
    CHECK(f.invoke(abi::kSysFcntl, {50, abi::kFGetfl, 0}) & abi::kONonblock);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {50, 999, 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {9999, abi::kFGetfd, 0}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(dupfd), 0, 2}), 10);
    f.invoke(abi::kSysClose, {50});
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(high)});
    CHECK_EQ(f.invoke(abi::kSysRead, {static_cast<std::uint64_t>(fd), ptr_of(buffer), 1}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(dupfd), 0, 0}), 0);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dupfd)});
}

void test_ioctl() {
    Fixture f;
    write_host_file(f.temp.data / "ioctl.txt", "0123456789");
    const char* file_path = "/data/data/com.example.probe/ioctl.txt";
    const std::int64_t fd = open_at(f, abi::kAtFdcwd, file_path, abi::kORdonly);
    CHECK(fd >= 3);
    auto ioctl_call = [&](int target, std::uint64_t request, std::uint64_t argument) {
        return f.invoke(abi::kSysIoctl,
                        {static_cast<std::uint64_t>(static_cast<std::int64_t>(target)),
                         request, argument});
    };
    auto flags_of = [&](int target) {
        return f.invoke(abi::kSysFcntl,
                        {static_cast<std::uint64_t>(target), abi::kFGetfl, 0});
    };
    auto cloexec_of = [&](int target) {
        return f.invoke(abi::kSysFcntl,
                        {static_cast<std::uint64_t>(target), abi::kFGetfd, 0});
    };

    // FIONREAD on a regular file reports size - offset as a signed 32-bit int;
    // positions past the end reproduce Linux's negative count.
    std::int32_t count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 10);
    char first[4] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(fd), ptr_of(first), 3}),
             3);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 7);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(fd), 20, 0}), 20);
    count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, -10);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionread, 0), -abi::kEfault);

    // FIONBIO drives the shared O_NONBLOCK flag and validates its pointer.
    std::int32_t on = 1;
    std::int32_t off = 0;
    CHECK_EQ(flags_of(static_cast<int>(fd)) & abi::kONonblock, 0);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(fd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionbio, 0), -abi::kEfault);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(flags_of(static_cast<int>(fd)) & abi::kONonblock, 0);
    // A negative int is still nonzero, and high request bits are ignored.
    std::int32_t negative = -1;
    CHECK_EQ(ioctl_call(static_cast<int>(fd),
                        0x100000000ULL | abi::kIoctlFionbio, ptr_of(&negative)),
             0);
    CHECK((flags_of(static_cast<int>(fd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionbio, ptr_of(&off)), 0);

    // FIONBIO on a dup changes the shared open file description.
    const std::int64_t dupfd = f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(fd)});
    CHECK(dupfd >= 3);
    CHECK_EQ(ioctl_call(static_cast<int>(dupfd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(fd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(dupfd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(flags_of(static_cast<int>(fd)) & abi::kONonblock, 0);

    // FIOCLEX/FIONCLEX change FD_CLOEXEC on one descriptor, ignore the
    // argument, and do not touch a dup.
    CHECK_EQ(cloexec_of(static_cast<int>(fd)), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFioclex, 0), 0);
    CHECK_EQ(cloexec_of(static_cast<int>(fd)), abi::kFdCloexec);
    CHECK_EQ(ioctl_call(static_cast<int>(dupfd), abi::kIoctlFioclex, 0), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), abi::kIoctlFionclex, 0), 0);
    CHECK_EQ(cloexec_of(static_cast<int>(fd)), 0);
    CHECK_EQ(cloexec_of(static_cast<int>(dupfd)), abi::kFdCloexec);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dupfd)});

    // Memfd follows the regular-file size - offset rule.
    const std::int64_t memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("ioctl"), 0});
    CHECK(memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(memfd), ptr_of("abcdef"), 6}),
             6);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(memfd), 2, 0}), 2);
    count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 4);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(memfd), 20, 0}), 20);
    count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, -14);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFionread, 0), -abi::kEfault);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(memfd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), abi::kIoctlFioclex, 0), 0);
    CHECK_EQ(cloexec_of(static_cast<int>(memfd)), abi::kFdCloexec);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), 0xdeadbeef, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(memfd), 0, 0), -abi::kEnotty);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(memfd)});

    // Directory: no read-ahead count, flag requests still work.
    const std::int64_t dirfd = open_at(f, abi::kAtFdcwd,
                                       "/data/data/com.example.probe",
                                       abi::kORdonly | abi::kODirectory);
    CHECK(dirfd >= 3);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), abi::kIoctlFionread, ptr_of(&count)),
             -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), abi::kIoctlFionread, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(dirfd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), 0xdeadbeef, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(dirfd), 0, 0), -abi::kEnotty);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(dirfd)});

    // Epoll: FIONREAD is EINVAL (before pointer checks), FIONBIO applies.
    const std::int64_t epfd = f.invoke(abi::kSysEpollCreate1, {0});
    CHECK(epfd >= 3);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFionread, ptr_of(&count)),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFionread, 0), -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFionbio, 0), -abi::kEfault);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(epfd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), abi::kIoctlFioclex, 0), 0);
    CHECK_EQ(cloexec_of(static_cast<int>(epfd)), abi::kFdCloexec);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), 0xdeadbeef, 0), -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(epfd), 0, 0), -abi::kEinval);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(epfd)});

    // Devices follow Linux probe results for FIONREAD.
    const std::int64_t nullfd = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdwr);
    CHECK(nullfd >= 3);
    count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), abi::kIoctlFionread, ptr_of(&count)),
             -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), abi::kIoctlFionread, 0), -abi::kEnotty);
    CHECK_EQ(count, -7);  // the output is not written on error
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(static_cast<int>(nullfd)) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), 0xdeadbeef, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(nullfd), 0, 0), -abi::kEnotty);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(nullfd)});
    const std::int64_t urandomfd =
        open_at(f, abi::kAtFdcwd, "/dev/urandom", abi::kORdonly);
    CHECK(urandomfd >= 3);
    CHECK_EQ(ioctl_call(static_cast<int>(urandomfd), abi::kIoctlFionread,
                        ptr_of(&count)),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(urandomfd), abi::kIoctlFionread, 0),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(urandomfd), 0xdeadbeef, 0),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(urandomfd), 0, 0), -abi::kEinval);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(urandomfd)});
    const std::int64_t randomfd =
        open_at(f, abi::kAtFdcwd, "/dev/random", abi::kORdonly);
    CHECK(randomfd >= 3);
    count = -7;
    CHECK_EQ(ioctl_call(static_cast<int>(randomfd), abi::kIoctlFionread,
                        ptr_of(&count)),
             -abi::kEinval);
    CHECK_EQ(count, -7);
    CHECK_EQ(ioctl_call(static_cast<int>(randomfd), abi::kIoctlFionread, 0),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(randomfd), 0xdeadbeef, 0),
             -abi::kEinval);
    CHECK_EQ(ioctl_call(static_cast<int>(randomfd), 0, 0), -abi::kEinval);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(randomfd)});

    // Socket read-ahead uses the host socket's FIONREAD.
    int pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of("hello"), 5}),
             5);
    count = -7;
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 5);
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionread, 0), -abi::kEfault);
    count = -7;
    CHECK_EQ(ioctl_call(pair[0], abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 0);
    char two[2] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(two), 2}),
             2);
    count = -7;
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 3);
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionbio, ptr_of(&on)), 0);
    CHECK((flags_of(pair[1]) & abi::kONonblock) != 0);
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionbio, 0), -abi::kEfault);
    char rest[4] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(rest), 3}),
             3);
    CHECK(std::memcmp(rest, "llo", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(rest), 1}),
             -abi::kEagain);
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFionbio, ptr_of(&off)), 0);
    CHECK_EQ(flags_of(pair[1]) & abi::kONonblock, 0);
    CHECK_EQ(ioctl_call(pair[1], abi::kIoctlFioclex, 99), 0);
    CHECK_EQ(cloexec_of(pair[1]), abi::kFdCloexec);
    CHECK_EQ(ioctl_call(pair[1], 0xdeadbeef, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(pair[1], 0, 0), -abi::kEnotty);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])});
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])});

    // A queued UDP datagram reports its size through the host socket ioctl.
    auto make_v4 = [](std::uint16_t port, unsigned char a, unsigned char b,
                      unsigned char c, unsigned char d) {
        std::array<unsigned char, 16> out{};
        out[0] = 2;
        out[1] = 0;
        out[2] = static_cast<unsigned char>(port >> 8);
        out[3] = static_cast<unsigned char>(port & 0xff);
        out[4] = a;
        out[5] = b;
        out[6] = c;
        out[7] = d;
        return out;
    };
    auto make_udp = [&]() {
        return static_cast<int>(f.invoke(
            abi::kSysSocket,
            {abi::kAfInet, abi::kSockDgram, 0}));
    };
    const int udp_rx = make_udp();
    CHECK(udp_rx >= 3);
    auto udp_address = make_v4(0, 127, 0, 0, 1);
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(udp_rx), ptr_of(udp_address.data()),
                       udp_address.size()}),
             0);
    std::uint32_t address_length = static_cast<std::uint32_t>(udp_address.size());
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(udp_rx), ptr_of(udp_address.data()),
                       ptr_of(&address_length)}),
             0);
    const int udp_tx = make_udp();
    CHECK(udp_tx >= 3);
    CHECK_EQ(f.invoke(abi::kSysSendto,
                      {static_cast<std::uint64_t>(udp_tx), ptr_of("abcdefgh"), 8, 0,
                       ptr_of(udp_address.data()), udp_address.size()}),
             8);
    count = -7;
    CHECK_EQ(ioctl_call(udp_rx, abi::kIoctlFionread, ptr_of(&count)), 0);
    CHECK_EQ(count, 8);
    CHECK_EQ(ioctl_call(udp_rx, 0xdeadbeef, 0), -abi::kEnotty);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(udp_tx)});
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(udp_rx)});

    // Unknown requests are ENOTTY; bad descriptors win over all other checks.
    CHECK_EQ(ioctl_call(static_cast<int>(fd), 0xdeadbeef, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(static_cast<int>(fd), 0, 0), -abi::kEnotty);
    CHECK_EQ(ioctl_call(9999, abi::kIoctlFioclex, 0), -abi::kEbadf);
    CHECK_EQ(ioctl_call(9999, abi::kIoctlFionread, 0), -abi::kEbadf);
    CHECK_EQ(ioctl_call(9999, abi::kIoctlFionbio, 0), -abi::kEbadf);
    CHECK_EQ(ioctl_call(9999, 0xdeadbeef, 0), -abi::kEbadf);
    f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(fd)});
}

void test_pipe_nodes_links() {
    Fixture f;
    const std::string base = "/data/data/com.example.probe";
    auto dirfd_arg = [](int fd) {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(fd));
    };

    // pipe2 flags, descriptor state, data flow, synthetic readlink and EOF.
    int pipe_fds[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysPipe2, {ptr_of(pipe_fds), 0x3}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysPipe2, {0, 0}), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysPipe2, {ptr_of(pipe_fds), 0}), 0);
    const int pipe_read = pipe_fds[0];
    const int pipe_write = pipe_fds[1];
    CHECK(pipe_read >= 3 && pipe_write >= 3 && pipe_read != pipe_write);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {dirfd_arg(pipe_read), abi::kFGetfd, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {dirfd_arg(pipe_read), abi::kFGetfl, 0}),
             abi::kORdonly);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {dirfd_arg(pipe_write), abi::kFGetfl, 0}),
             abi::kOWronly);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(pipe_write), ptr_of("hello"), 5}), 5);
    char pipe_buffer[16] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(pipe_read), ptr_of(pipe_buffer), 16}),
             5);
    CHECK(std::memcmp(pipe_buffer, "hello", 5) == 0);
    CHECK_EQ(f.invoke(abi::kSysLseek, {dirfd_arg(pipe_read), 0, 0}), -abi::kEspipe);
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(pipe_read), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfifo);
    char link_buffer[64] = {0};
    const std::string pipe_link = "/proc/self/fd/" + std::to_string(pipe_read);
    const std::int64_t pipe_link_length =
        f.invoke(abi::kSysReadlinkat,
                 {dirfd_arg(abi::kAtFdcwd), ptr_of(pipe_link.c_str()),
                  ptr_of(link_buffer), sizeof(link_buffer)});
    CHECK(pipe_link_length > 7);
    CHECK(std::string(link_buffer, static_cast<std::size_t>(pipe_link_length))
              .rfind("pipe:[", 0) == 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(pipe_write)}), 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(pipe_read), ptr_of(pipe_buffer), 16}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(pipe_read)}), 0);

    CHECK_EQ(f.invoke(abi::kSysPipe2,
                      {ptr_of(pipe_fds), abi::kOCloexec | abi::kONonblock}),
             0);
    const int nb_read = pipe_fds[0];
    const int nb_write = pipe_fds[1];
    CHECK_EQ(f.invoke(abi::kSysFcntl, {dirfd_arg(nb_read), abi::kFGetfd, 0}),
             abi::kFdCloexec);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {dirfd_arg(nb_write), abi::kFGetfd, 0}),
             abi::kFdCloexec);
    CHECK((f.invoke(abi::kSysFcntl, {dirfd_arg(nb_read), abi::kFGetfl, 0}) &
           abi::kONonblock) != 0);
    CHECK((f.invoke(abi::kSysFcntl, {dirfd_arg(nb_write), abi::kFGetfl, 0}) &
           abi::kONonblock) != 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(nb_read), ptr_of(pipe_buffer), 1}),
             -abi::kEagain);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(nb_write), ptr_of("x"), 1}), 1);
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(nb_read), ptr_of(pipe_buffer), 1}), 1);
    CHECK_EQ(pipe_buffer[0], 'x');
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(nb_read)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(nb_write)}), 0);

    // Guest umask masks creation modes for open, mkdir and mknodat.
    CHECK_EQ(f.invoke(abi::kSysUmask, {0022}), 0022);
    CHECK_EQ(f.invoke(abi::kSysUmask, {0077}), 0022);
    const std::string masked_path = base + "/masked.txt";
    const std::int64_t masked_fd = open_at(f, abi::kAtFdcwd, masked_path.c_str(),
                                           abi::kORdwr | abi::kOCreat, 0666);
    CHECK(masked_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(masked_fd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & 0777U, 0600U);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(masked_fd)}), 0);
    const std::string masked_dir = base + "/masked_dir";
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(masked_dir.c_str()), 0777}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(masked_dir.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & 0777U, 0700U);
    CHECK_EQ(f.invoke(abi::kSysUmask, {0}), 0077);
    const std::string open_mode_path = base + "/open_mode.txt";
    const std::int64_t open_mode_fd =
        open_at(f, abi::kAtFdcwd, open_mode_path.c_str(),
                abi::kORdwr | abi::kOCreat, 0666);
    CHECK(open_mode_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(open_mode_fd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & 0777U, 0666U);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(open_mode_fd)}), 0);
    const std::string special_open_path = base + "/special_open.txt";
    const std::int64_t special_open_fd =
        open_at(f, abi::kAtFdcwd, special_open_path.c_str(),
                abi::kORdwr | abi::kOCreat, 04755);
    CHECK(special_open_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(special_open_fd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & 07777U, 04755U);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(special_open_fd)}), 0);
    const std::string special_dir_path = base + "/special_dir";
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(special_dir_path.c_str()),
                       01777}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(special_dir_path.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & 07777U, 01777U);
    CHECK_EQ(f.invoke(abi::kSysUmask, {0022}), 0);

    // mknodat creates regular, FIFO and socket nodes in writable data only.
    const std::string fifo_path = base + "/node.fifo";
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(fifo_path.c_str()),
                       abi::kSIfifo | 0666, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(fifo_path.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfifo);
    CHECK_EQ(stat_value.st_mode & 0777U, 0644U);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(fifo_path.c_str()),
                       abi::kSIfifo | 0600, 0}),
             -abi::kEexist);
    const std::string node_regular = base + "/node.regular";
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_regular.c_str()),
                       abi::kSIfreg | 0660, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_regular.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfreg);
    CHECK_EQ(stat_value.st_mode & 0777U, 0640U);
    const std::string node_plain = base + "/node.plain";
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_plain.c_str()), 0600, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_plain.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfreg);
    const std::string node_socket = base + "/node.sock";
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_socket.c_str()),
                       abi::kSIfsock | 0600, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(node_socket.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfsock);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/node.chr").c_str()),
                       abi::kSIfchr | 0600, 0}),
             -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/node.blk").c_str()),
                       0060000U | 0600, 0}),
             -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/node.bad").c_str()),
                       0030000U | 0600, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/missing/node").c_str()),
                       abi::kSIfifo | 0600, 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/node.fifo"),
                       abi::kSIfifo | 0600, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysMknodat,
                      {dirfd_arg(abi::kAtFdcwd), 0, abi::kSIfifo | 0600, 0}),
             -abi::kEfault);

    // symlinkat creates links; readlinkat returns the raw target without
    // following it, and normal path lookup still refuses symlinks.
    const std::string target_path = base + "/target.txt";
    const std::string symlink_path = base + "/link";
    write_host_file(f.temp.data / "target.txt", "target-data");
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of("target.txt"), dirfd_arg(abi::kAtFdcwd),
                       ptr_of(symlink_path.c_str())}),
             0);
    std::error_code symlink_ec;
    const std::filesystem::path host_link_target =
        std::filesystem::read_symlink(f.temp.data / "link", symlink_ec);
    CHECK(!symlink_ec);
    CHECK(host_link_target == std::filesystem::path("target.txt"));
    char target_buffer[64];
    std::memset(target_buffer, 0x5A, sizeof(target_buffer));
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str()),
                       ptr_of(target_buffer), sizeof(target_buffer)}),
             10);
    CHECK(std::memcmp(target_buffer, "target.txt", 10) == 0);
    CHECK_EQ(target_buffer[10], 0x5A);
    std::memset(target_buffer, 0x5A, sizeof(target_buffer));
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str()),
                       ptr_of(target_buffer), 4}),
             4);
    CHECK(std::memcmp(target_buffer, "targ", 4) == 0);
    CHECK_EQ(target_buffer[4], 0x5A);
    CHECK_EQ(f.invoke(abi::kSysReadlinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str()), 0, 64}),
             -abi::kEfault);
    CHECK_EQ(open_at(f, abi::kAtFdcwd, symlink_path.c_str(), abi::kORdonly),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str()),
                       ptr_of(&stat_value), abi::kAtSymlinkNofollow}),
             0);
    CHECK_EQ(stat_value.st_mode & abi::kSIfmt, abi::kSIfLnk);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str()),
                       ptr_of(&stat_value), 0}),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of("target.txt"), dirfd_arg(abi::kAtFdcwd),
                       ptr_of(symlink_path.c_str())}),
             -abi::kEexist);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of(""), dirfd_arg(abi::kAtFdcwd),
                       ptr_of((base + "/empty_link").c_str())}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of("target.txt"), dirfd_arg(abi::kAtFdcwd),
                       ptr_of("")}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {0, dirfd_arg(abi::kAtFdcwd), ptr_of(symlink_path.c_str())}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of("target.txt"), dirfd_arg(abi::kAtFdcwd), 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysSymlinkat,
                      {ptr_of("target.txt"), dirfd_arg(abi::kAtFdcwd),
                       ptr_of("/system/newlink")}),
             -abi::kErofs);

    // linkat creates hard links in writable data and rejects unsupported flags.
    const std::string hard_path = base + "/hard.txt";
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of(hard_path.c_str()), 0}),
             0);
    CHECK(read_host_file(f.temp.data / "hard.txt") == std::string("target-data"));
    abi::LinuxStat target_stat{};
    abi::LinuxStat hard_stat{};
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       ptr_of(&target_stat), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(hard_path.c_str()),
                       ptr_of(&hard_stat), 0}),
             0);
    CHECK_EQ(target_stat.st_ino, hard_stat.st_ino);
    CHECK_EQ(target_stat.st_dev, hard_stat.st_dev);
    CHECK_EQ(hard_stat.st_size, 11);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of(hard_path.c_str()), 0}),
             -abi::kEexist);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/missing").c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/hard2").c_str()), 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/hard2").c_str()), 0x10}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/hard2").c_str()),
                       abi::kAtSymlinkFollow}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/hard2").c_str()),
                       abi::kAtEmptyPath}),
             -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(""),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/hard3").c_str()),
                       abi::kAtEmptyPath}),
             -abi::kEnosys);
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/lib/libfoo.so"),
                       dirfd_arg(abi::kAtFdcwd), ptr_of((base + "/system_hard").c_str()),
                       0}),
             -abi::kExdev);
    CHECK_EQ(f.invoke(abi::kSysLinkat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(target_path.c_str()),
                       dirfd_arg(abi::kAtFdcwd), ptr_of("/system/newhard"), 0}),
             -abi::kErofs);
}

void test_chdir_modes_owners() {
    Fixture f;
    const std::string base = "/data/data/com.example.probe";
    auto dirfd_arg = [](int fd) {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(fd));
    };
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");

    // chdir/fchdir update getcwd and relative resolution.
    const std::string sub_path = base + "/sub";
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(sub_path.c_str()), 0755}),
             0);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of(sub_path.c_str())}), 0);
    char cwd_buffer[256] = {0};
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {ptr_of(cwd_buffer), sizeof(cwd_buffer)}),
             static_cast<std::int64_t>(sub_path.size() + 1));
    CHECK(std::string(cwd_buffer) == sub_path);
    const std::int64_t relative_fd =
        open_at(f, abi::kAtFdcwd, "rel.txt", abi::kORdwr | abi::kOCreat, 0600);
    CHECK(relative_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(relative_fd), ptr_of("rel"), 3}), 3);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(relative_fd)}), 0);
    CHECK(read_host_file(f.temp.data / "sub" / "rel.txt") == std::string("rel"));
    std::error_code symlink_ec;
    std::filesystem::create_symlink("rel.txt", f.temp.data / "sub" / "slink", symlink_ec);
    CHECK(!symlink_ec);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of("slink")}), -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of("rel.txt")}), -abi::kEnotdir);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of("/dev/null")}), -abi::kEnotdir);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of((base + "/missing").c_str())}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysChdir, {0}), -abi::kEfault);
    const std::int64_t rootfd =
        open_at(f, abi::kAtFdcwd, "/", abi::kORdonly | abi::kODirectory);
    const std::int64_t subfd =
        open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe/sub",
                abi::kORdonly | abi::kODirectory);
    const std::int64_t relfd = open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe/sub/rel.txt",
                                       abi::kORdonly);
    CHECK(rootfd >= 3 && subfd >= 3 && relfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFchdir, {dirfd_arg(rootfd)}), 0);
    std::memset(cwd_buffer, 0, sizeof(cwd_buffer));
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {ptr_of(cwd_buffer), sizeof(cwd_buffer)}), 2);
    CHECK(std::string(cwd_buffer) == std::string("/"));
    CHECK_EQ(f.invoke(abi::kSysFchdir, {dirfd_arg(subfd)}), 0);
    std::memset(cwd_buffer, 0, sizeof(cwd_buffer));
    CHECK_EQ(f.invoke(abi::kSysGetcwd, {ptr_of(cwd_buffer), sizeof(cwd_buffer)}),
             static_cast<std::int64_t>(sub_path.size() + 1));
    CHECK(std::string(cwd_buffer) == sub_path);
    CHECK_EQ(f.invoke(abi::kSysFchdir, {dirfd_arg(relfd)}), -abi::kEnotdir);
    CHECK_EQ(f.invoke(abi::kSysFchdir, {9999}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of("/")}), 0);
    if (::geteuid() != 0) {
        const std::string noexec_path = base + "/noexec";
        CHECK_EQ(f.invoke(abi::kSysMkdirat,
                          {dirfd_arg(abi::kAtFdcwd), ptr_of(noexec_path.c_str()), 0755}),
                 0);
        const std::int64_t noexec_fd =
            open_at(f, abi::kAtFdcwd, noexec_path.c_str(), abi::kORdonly | abi::kODirectory);
        CHECK(noexec_fd >= 3);
        CHECK_EQ(f.invoke(abi::kSysFchmodat,
                          {dirfd_arg(abi::kAtFdcwd), ptr_of(noexec_path.c_str()), 0, 0}),
                 0);
        CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of(noexec_path.c_str())}), -abi::kEacces);
        CHECK_EQ(f.invoke(abi::kSysFchdir, {dirfd_arg(noexec_fd)}), -abi::kEacces);
        CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(noexec_fd), 0755}), 0);
        CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of(noexec_path.c_str())}), 0);
        CHECK_EQ(f.invoke(abi::kSysChdir, {ptr_of("/")}), 0);
        CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(noexec_fd)}), 0);
    }

    // fchmod/fchmodat/fchmodat2 on host files, directories, memfd and read-only
    // or synthetic objects.
    const std::string mode_path = base + "/mode.txt";
    write_host_file(f.temp.data / "mode.txt", "mode");
    const std::int64_t mode_fd =
        open_at(f, abi::kAtFdcwd, mode_path.c_str(), abi::kORdwr);
    CHECK(mode_fd >= 3);
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(mode_fd), 0640}), 0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(mode_fd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_mode & 07777U, 0640U);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {9999, 0640}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFchmodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()), 0600, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()), 0644, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysNewfstatat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()),
                       ptr_of(&stat_value), 0}),
             0);
    CHECK_EQ(stat_value.st_mode & 07777U, 0644U);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(mode_fd), ptr_of(""), 0600, abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(mode_fd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_mode & 07777U, 0600U);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()), 0600, 0x40}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFchmodat,
                      {dirfd_arg(mode_fd), ptr_of(""), 0600, 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd),
                       ptr_of((base + "/missing_mode").c_str()), 0600, 0}),
             -abi::kEnoent);
    const std::string mode_link = base + "/modelink";
    std::filesystem::create_symlink("mode.txt", f.temp.data / "modelink", symlink_ec);
    CHECK(!symlink_ec);
    CHECK_EQ(f.invoke(abi::kSysFchmodat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_link.c_str()), 0600, 0}),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_link.c_str()), 0600,
                       abi::kAtSymlinkNofollow}),
             -abi::kEopnotsupp);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_link.c_str()), 0600, 0}),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(rootfd), 0755}), -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(subfd), 0750}), 0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(subfd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_mode & 0777U, 0750U);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/"), 0755, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/dev/null"), 0600, 0}),
             -abi::kErofs);
    const std::int64_t devnull = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly);
    CHECK(devnull >= 3);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(devnull), 0600}), -abi::kErofs);
    const std::int64_t sys_fd =
        open_at(f, abi::kAtFdcwd, "/system/lib/libfoo.so", abi::kORdonly);
    CHECK(sys_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(sys_fd), 0644}), -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/lib/libfoo.so"),
                       0644, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/lib/missing"),
                       0644, 0}),
             -abi::kEnoent);
    const std::int64_t mode_memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("mode"), 0});
    CHECK(mode_memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(mode_memfd), 0640}), 0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(mode_memfd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode, abi::kSIfreg | 0640U);
    CHECK_EQ(f.invoke(abi::kSysFchmodat2,
                      {dirfd_arg(mode_memfd), ptr_of(""), 0600, abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(mode_memfd), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_mode & 07777U, 0600U);
    const std::int64_t mode_epoll = f.invoke(abi::kSysEpollCreate1, {0});
    CHECK(mode_epoll >= 3);
    CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(mode_epoll), 0600}),
             -abi::kEopnotsupp);

    // fchown/fchownat: no-op ownership requests, per-kind checks and errors.
    CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(mode_fd), 0xffffffffULL, 0xffffffffULL}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFchown, {9999, 0xffffffffULL, 0xffffffffULL}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()),
                       0xffffffffULL, 0xffffffffULL, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(mode_fd), ptr_of(""), 0xffffffffULL,
                       0xffffffffULL, abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(mode_fd), ptr_of(""), 0xffffffffULL,
                       0xffffffffULL, 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_path.c_str()),
                       0xffffffffULL, 0xffffffffULL, 0x40}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), 0, 0xffffffffULL,
                       0xffffffffULL, 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_link.c_str()),
                       0xffffffffULL, 0xffffffffULL, 0}),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(mode_link.c_str()),
                       0xffffffffULL, 0xffffffffULL, abi::kAtSymlinkNofollow}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(sys_fd), 0xffffffffULL, 0xffffffffULL}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/lib/libfoo.so"),
                       0xffffffffULL, 0xffffffffULL, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/system/lib/missing"),
                       0xffffffffULL, 0xffffffffULL, 0}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(devnull), 0xffffffffULL, 0xffffffffULL}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/dev/null"),
                       0xffffffffULL, 0xffffffffULL, 0}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(rootfd), 0xffffffffULL, 0xffffffffULL}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFchown,
                      {dirfd_arg(mode_memfd), 0xffffffffULL, 0xffffffffULL}),
             0);
    if (::geteuid() != 0) {
        const std::uint64_t other_uid = static_cast<std::uint64_t>(::geteuid()) + 12345ULL;
        CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(mode_memfd), other_uid, 0xffffffffULL}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(mode_fd), other_uid, 0xffffffffULL}),
                 -abi::kEperm);
    }
    CHECK_EQ(f.invoke(abi::kSysFchown, {dirfd_arg(mode_epoll), 0xffffffffULL, 0xffffffffULL}),
             -abi::kEopnotsupp);
    CHECK_EQ(f.invoke(abi::kSysFchownat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of("/"), 0xffffffffULL,
                       0xffffffffULL, 0}),
             -abi::kErofs);

    const std::int64_t fds_to_close[] = {rootfd, subfd, relfd, mode_fd, devnull,
                                         sys_fd, mode_memfd, mode_epoll};
    for (std::int64_t fd : fds_to_close) {
        if (fd >= 3) f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(fd))});
    }
}

void test_truncate_fallocate_flock() {
    Fixture f;
    const std::string base = "/data/data/com.example.probe";
    auto dirfd_arg = [](int fd) {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(fd));
    };
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");

    // ftruncate and truncate on host files and memfd.
    const std::string trunc_path = base + "/trunc.txt";
    const std::int64_t fd = open_at(f, abi::kAtFdcwd, trunc_path.c_str(),
                                    abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0600);
    CHECK(fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(fd), ptr_of("abcdef"), 6}), 6);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(fd), 3}), 0);
    CHECK_EQ(f.invoke(abi::kSysLseek, {dirfd_arg(fd), 0, 0}), 0);
    char buffer[16] = {0};
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(fd), ptr_of(buffer), sizeof(buffer)}), 3);
    CHECK(std::memcmp(buffer, "abc", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(fd), ptr_of(buffer), sizeof(buffer)}), 0);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(fd), 5}), 0);
    CHECK_EQ(f.invoke(abi::kSysLseek, {dirfd_arg(fd), 0, 0}), 0);
    std::memset(buffer, 0x7F, sizeof(buffer));
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(fd), ptr_of(buffer), sizeof(buffer)}), 5);
    CHECK(std::memcmp(buffer, "abc\0\0", 5) == 0);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(fd), static_cast<std::uint64_t>(-1)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {9999, 0}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(fd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {ptr_of(trunc_path.c_str()), 2}), 0);
    CHECK(read_host_file(f.temp.data / "trunc.txt") == std::string("ab"));
    CHECK_EQ(f.invoke(abi::kSysTruncate,
                      {ptr_of(trunc_path.c_str()), static_cast<std::uint64_t>(-1)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysTruncate,
                      {ptr_of((base + "/missing_trunc").c_str()), 2}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {ptr_of("/system/lib/libfoo.so"), 2}),
             -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {ptr_of("/system/lib/missing"), 2}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {ptr_of("/"), 2}), -abi::kEisdir);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {ptr_of("/dev/null"), 2}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysTruncate, {0, 2}), -abi::kEfault);
    std::error_code symlink_ec;
    std::filesystem::create_symlink("trunc.txt", f.temp.data / "trunclink", symlink_ec);
    CHECK(!symlink_ec);
    CHECK_EQ(f.invoke(abi::kSysTruncate,
                      {ptr_of((base + "/trunclink").c_str()), 2}),
             -abi::kEloop);

    const std::int64_t sys_fd =
        open_at(f, abi::kAtFdcwd, "/system/lib/libfoo.so", abi::kORdonly);
    CHECK(sys_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(sys_fd), 0}), -abi::kErofs);
    int sock_pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(sock_pair)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(sock_pair[0]), 0}), -abi::kEinval);
    int trunc_pipe[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysPipe2, {ptr_of(trunc_pipe), 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(trunc_pipe[0]), 0}),
             -abi::kEinval);
    const std::int64_t trunc_dir =
        open_at(f, abi::kAtFdcwd, base.c_str(), abi::kORdonly | abi::kODirectory);
    CHECK(trunc_dir >= 3);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(static_cast<int>(trunc_dir)), 0}),
             -abi::kEinval);
    const std::int64_t trunc_epoll = f.invoke(abi::kSysEpollCreate1, {0});
    CHECK(trunc_epoll >= 3);
    CHECK_EQ(f.invoke(abi::kSysFtruncate,
                      {dirfd_arg(static_cast<int>(trunc_epoll)), 0}),
             -abi::kEinval);

    const std::int64_t memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("trunc"), 0});
    CHECK(memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(static_cast<int>(memfd)),
                                       ptr_of("abcdef"), 6}),
             6);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(static_cast<int>(memfd)), 3}), 0);
    CHECK_EQ(f.invoke(abi::kSysLseek, {dirfd_arg(static_cast<int>(memfd)), 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysRead, {dirfd_arg(static_cast<int>(memfd)),
                                      ptr_of(buffer), 8}),
             3);
    CHECK(std::memcmp(buffer, "abc", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(static_cast<int>(memfd)), 6}), 0);
    abi::LinuxStat stat_value{};
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_size, 6);
    std::memset(buffer, 0x7F, sizeof(buffer));
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(buffer), 3, 3}),
             3);
    CHECK_EQ(buffer[0], 0);
    CHECK_EQ(buffer[1], 0);
    CHECK_EQ(buffer[2], 0);

    // fallocate modes on host files and memfd, plus validation and other kinds.
    const std::string falloc_path = base + "/falloc.bin";
    const std::int64_t ffd = open_at(f, abi::kAtFdcwd, falloc_path.c_str(),
                                     abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0600);
    CHECK(ffd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(ffd), ptr_of("hello"), 5}), 5);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0, 4096, 4096}), 0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(ffd), ptr_of(&stat_value)}), 0);
    CHECK(stat_value.st_size >= 8192);
    const std::int64_t sized_before = stat_value.st_size;
    CHECK_EQ(f.invoke(abi::kSysPread64, {dirfd_arg(ffd), ptr_of(buffer), 4, 4096}), 4);
    CHECK_EQ(buffer[0], 0);
    CHECK_EQ(buffer[3], 0);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(ffd), abi::kFallacKeepSize, 8192, 4096}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(ffd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_size, sized_before);
    CHECK_EQ(f.invoke(abi::kSysPwrite64, {dirfd_arg(ffd), ptr_of("HELLO"), 5, 0}), 5);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(ffd), abi::kFallacKeepSize | abi::kFallacPunchHole,
                       1, 3}),
             0);
    CHECK_EQ(f.invoke(abi::kSysPread64, {dirfd_arg(ffd), ptr_of(buffer), 5, 0}), 5);
    CHECK(std::memcmp(buffer, "H\0\0\0O", 5) == 0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(ffd), ptr_of(&stat_value)}), 0);
    CHECK_EQ(stat_value.st_size, sized_before);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), abi::kFallacPunchHole, 0, 1}),
             -abi::kEopnotsupp);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0x80, 0, 1}),
             -abi::kEopnotsupp);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0x80, 0, 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0, 0, 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0, 0, static_cast<std::uint64_t>(-1)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), 0, static_cast<std::uint64_t>(-1), 1}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(ffd), 0, 0x7fffffffffffffffULL, 2}),
             -abi::kEfbig);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {9999, 0, 0, 1}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(ffd), abi::kFallacKeepSize, 0, 1}), 0);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(sys_fd), 0, 0, 1}), -abi::kErofs);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(sock_pair[0]), 0, 0, 1}),
             -abi::kEnodev);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(trunc_pipe[0]), 0, 0, 1}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(trunc_pipe[1]), 0, 0, 1}),
             -abi::kEspipe);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(trunc_pipe[0]), abi::kFallacKeepSize, 0, 1}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(static_cast<int>(trunc_dir)), 0, 0, 1}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(static_cast<int>(trunc_epoll)), 0, 0, 1}),
             -abi::kEnodev);
    const std::int64_t devnull = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdwr);
    const std::int64_t devnull_ro = open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly);
    CHECK(devnull >= 3 && devnull_ro >= 3);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(static_cast<int>(devnull)), 0, 0, 1}),
             -abi::kEnodev);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(static_cast<int>(devnull_ro)), 0, 0, 1}),
             -abi::kEbadf);
    const std::int64_t falloc_ro = open_at(f, abi::kAtFdcwd, falloc_path.c_str(), abi::kORdonly);
    CHECK(falloc_ro >= 3);
    CHECK_EQ(f.invoke(abi::kSysFallocate, {dirfd_arg(falloc_ro), abi::kFallacKeepSize, 0, 1}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(static_cast<int>(memfd)), 0, 8, 4}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_size, 12);
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(buffer), 4, 8}),
             4);
    CHECK_EQ(buffer[0], 0);
    CHECK_EQ(buffer[3], 0);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(static_cast<int>(memfd)), abi::kFallacKeepSize, 20, 4}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(&stat_value)}),
             0);
    CHECK_EQ(stat_value.st_size, 12);
    CHECK_EQ(f.invoke(abi::kSysPwrite64,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of("abcdef"), 6, 0}),
             6);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(static_cast<int>(memfd)),
                       abi::kFallacKeepSize | abi::kFallacPunchHole, 2, 2}),
             0);
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {dirfd_arg(static_cast<int>(memfd)), ptr_of(buffer), 6, 0}),
             6);
    CHECK(std::memcmp(buffer, "ab\0\0ef", 6) == 0);
    CHECK_EQ(f.invoke(abi::kSysFallocate,
                      {dirfd_arg(static_cast<int>(memfd)), abi::kFallacPunchHole, 0, 1}),
             -abi::kEopnotsupp);
    if (::geteuid() != 0) {
        CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(static_cast<int>(memfd)), 04755}), 0);
        CHECK_EQ(f.invoke(abi::kSysPwrite64,
                          {dirfd_arg(static_cast<int>(memfd)), ptr_of("z"), 1, 0}),
                 1);
        CHECK_EQ(f.invoke(abi::kSysFstat,
                          {dirfd_arg(static_cast<int>(memfd)), ptr_of(&stat_value)}),
                 0);
        CHECK_EQ(stat_value.st_mode & 07777U, 0755U);
        CHECK_EQ(f.invoke(abi::kSysFchmod, {dirfd_arg(static_cast<int>(memfd)), 04600}), 0);
        CHECK_EQ(f.invoke(abi::kSysFtruncate, {dirfd_arg(static_cast<int>(memfd)), 1}), 0);
        CHECK_EQ(f.invoke(abi::kSysFstat,
                          {dirfd_arg(static_cast<int>(memfd)), ptr_of(&stat_value)}),
                 0);
        CHECK_EQ(stat_value.st_mode & 07777U, 0600U);
    }
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(ffd)}), 0);

    // flock validation, conflicts, dup sharing, blocking wake and other kinds.
    const std::string flock_path = base + "/flock.txt";
    write_host_file(f.temp.data / "flock.txt", "lock");
    const std::int64_t lock1 = open_at(f, abi::kAtFdcwd, flock_path.c_str(), abi::kORdwr);
    const std::int64_t lock2 = open_at(f, abi::kAtFdcwd, flock_path.c_str(), abi::kORdwr);
    CHECK(lock1 >= 3 && lock2 >= 3 && lock1 != lock2);
    auto flock_call = [&](std::int64_t target, std::int64_t operation) {
        return f.invoke(abi::kSysFlock,
                        {static_cast<std::uint64_t>(target),
                         static_cast<std::uint64_t>(operation)});
    };
    CHECK_EQ(flock_call(lock1, 0), -abi::kEinval);
    CHECK_EQ(flock_call(lock1, abi::kFlockSh | abi::kFlockEx), -abi::kEinval);
    CHECK_EQ(flock_call(lock1, abi::kFlockNb), -abi::kEinval);
    CHECK_EQ(flock_call(lock1, abi::kFlockUn | abi::kFlockSh), -abi::kEinval);
    CHECK_EQ(flock_call(lock1, 0x10), -abi::kEinval);
    CHECK_EQ(flock_call(9999, abi::kFlockEx | abi::kFlockNb), -abi::kEbadf);
    CHECK_EQ(flock_call(lock1, abi::kFlockEx | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(lock2, abi::kFlockEx | abi::kFlockNb), -abi::kEagain);
    CHECK_EQ(flock_call(lock2, abi::kFlockSh | abi::kFlockNb), -abi::kEagain);
    CHECK_EQ(flock_call(lock1, abi::kFlockUn | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(lock2, abi::kFlockSh | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(lock1, abi::kFlockSh | abi::kFlockNb), 0);
    const std::int64_t lock_dup = f.invoke(abi::kSysDup, {dirfd_arg(static_cast<int>(lock1))});
    CHECK(lock_dup >= 3);
    CHECK_EQ(flock_call(lock_dup, abi::kFlockEx | abi::kFlockNb), -abi::kEagain);
    CHECK_EQ(flock_call(lock2, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(lock_dup, abi::kFlockEx | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(lock2, abi::kFlockSh | abi::kFlockNb), -abi::kEagain);
    CHECK_EQ(flock_call(lock1, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(lock2, abi::kFlockSh | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(lock2, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(lock1, abi::kFlockEx | abi::kFlockNb), 0);
    std::thread unlocker([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const std::uint64_t args[6] = {dirfd_arg(static_cast<int>(lock1)),
                                       static_cast<std::uint64_t>(abi::kFlockUn), 0, 0, 0,
                                       0};
        f.layer->handle(abi::kSysFlock, args);
    });
    const auto wait_start = std::chrono::steady_clock::now();
    CHECK_EQ(flock_call(lock2, abi::kFlockEx), 0);
    const auto wait_elapsed = std::chrono::steady_clock::now() - wait_start;
    CHECK(wait_elapsed >= std::chrono::milliseconds(5));
    CHECK(wait_elapsed < std::chrono::seconds(2));
    unlocker.join();
    CHECK_EQ(flock_call(lock2, abi::kFlockUn), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(lock_dup))}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(lock1))}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(lock2))}), 0);

    const std::string flock_dir = base + "/flockdir";
    CHECK_EQ(f.invoke(abi::kSysMkdirat,
                      {dirfd_arg(abi::kAtFdcwd), ptr_of(flock_dir.c_str()), 0755}),
             0);
    const std::int64_t dir_lock1 = open_at(f, abi::kAtFdcwd, flock_dir.c_str(),
                                           abi::kORdonly | abi::kODirectory);
    const std::int64_t dir_lock2 = open_at(f, abi::kAtFdcwd, flock_dir.c_str(),
                                           abi::kORdonly | abi::kODirectory);
    CHECK(dir_lock1 >= 3 && dir_lock2 >= 3);
    CHECK_EQ(flock_call(dir_lock1, abi::kFlockEx | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(dir_lock2, abi::kFlockEx | abi::kFlockNb), -abi::kEagain);
    CHECK_EQ(flock_call(dir_lock1, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(dir_lock2, abi::kFlockSh | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(dir_lock2, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(static_cast<int>(memfd), abi::kFlockEx | abi::kFlockNb), 0);
    const std::int64_t memfd_dup =
        f.invoke(abi::kSysDup, {dirfd_arg(static_cast<int>(memfd))});
    CHECK(memfd_dup >= 3);
    CHECK_EQ(flock_call(memfd_dup, abi::kFlockUn), 0);
    CHECK_EQ(flock_call(static_cast<int>(memfd), abi::kFlockUn), 0);
    CHECK_EQ(flock_call(9999, 0), -abi::kEbadf);
    CHECK_EQ(flock_call(static_cast<int>(trunc_epoll), abi::kFlockEx | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(static_cast<int>(trunc_epoll), abi::kFlockUn), 0);
    const std::int64_t synthetic_dir =
        open_at(f, abi::kAtFdcwd, "/", abi::kORdonly | abi::kODirectory);
    CHECK(synthetic_dir >= 3);
    CHECK_EQ(flock_call(static_cast<int>(synthetic_dir), abi::kFlockEx | abi::kFlockNb), 0);
    CHECK_EQ(flock_call(static_cast<int>(synthetic_dir), abi::kFlockUn), 0);

    const std::int64_t to_close[] = {sys_fd, sock_pair[0], sock_pair[1], trunc_pipe[0],
                                     trunc_pipe[1], static_cast<int>(trunc_dir),
                                     static_cast<int>(trunc_epoll), static_cast<int>(memfd),
                                     static_cast<int>(memfd_dup), static_cast<int>(devnull),
                                     static_cast<int>(devnull_ro), falloc_ro,
                                     static_cast<int>(dir_lock1), static_cast<int>(dir_lock2),
                                     static_cast<int>(synthetic_dir)};
    for (std::int64_t target : to_close) {
        if (target >= 3) f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(target))});
    }
}

void test_sync_statfs_utimes() {
    Fixture f;
    const std::string base = "/data/data/com.example.probe";
    auto dirfd_arg = [](int fd) {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(fd));
    };
    write_host_file(f.temp.system / "lib" / "libfoo.so", "system-lib");
    write_host_file(f.temp.data / "meta.txt", "meta");

    // sync, fsync and fdatasync across file kinds.
    const std::string sync_path = base + "/sync.bin";
    const std::int64_t sync_fd = open_at(f, abi::kAtFdcwd, sync_path.c_str(),
                                         abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0600);
    CHECK(sync_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysWrite, {dirfd_arg(sync_fd), ptr_of("s"), 1}), 1);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(sync_fd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(sync_fd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysSync, {}), 0);
    const std::int64_t sync_memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("sync"), 0});
    CHECK(sync_memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(static_cast<int>(sync_memfd))}), 0);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(static_cast<int>(sync_memfd))}), 0);
    const std::int64_t sync_dir =
        open_at(f, abi::kAtFdcwd, base.c_str(), abi::kORdonly | abi::kODirectory);
    const std::int64_t sync_root =
        open_at(f, abi::kAtFdcwd, "/", abi::kORdonly | abi::kODirectory);
    CHECK(sync_dir >= 3 && sync_root >= 3);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(static_cast<int>(sync_dir))}), 0);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(static_cast<int>(sync_dir))}), 0);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(static_cast<int>(sync_root))}), 0);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(static_cast<int>(sync_root))}), 0);
    int sync_pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(sync_pair)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(sync_pair[0])}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(sync_pair[0])}), -abi::kEinval);
    const std::int64_t sync_epoll = f.invoke(abi::kSysEpollCreate1, {0});
    CHECK(sync_epoll >= 3);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(static_cast<int>(sync_epoll))}),
             -abi::kEinval);
    int sync_pipe[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysPipe2, {ptr_of(sync_pipe), 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysFsync, {dirfd_arg(sync_pipe[0])}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {dirfd_arg(sync_pipe[0])}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysFsync, {9999}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFdatasync, {9999}), -abi::kEbadf);

    // statfs/fstatfs fields, synthetic types and validation.
    const std::string statfs_path = base + "/meta.txt";
    abi::LinuxStatfs fs_value{};
    CHECK_EQ(f.invoke(abi::kSysStatfs, {ptr_of(statfs_path.c_str()), ptr_of(&fs_value)}),
             0);
    CHECK(fs_value.f_bsize > 0);
    CHECK(fs_value.f_frsize > 0);
    CHECK(fs_value.f_namelen > 0);
    CHECK_EQ(f.invoke(abi::kSysStatfs, {ptr_of("/"), ptr_of(&fs_value)}), 0);
    CHECK(fs_value.f_bsize > 0);
    CHECK_EQ(f.invoke(abi::kSysStatfs,
                      {ptr_of("/system/lib/libfoo.so"), ptr_of(&fs_value)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysStatfs, {ptr_of("/dev/null"), ptr_of(&fs_value)}), 0);
    const std::int64_t meta_fd = open_at(f, abi::kAtFdcwd, statfs_path.c_str(), abi::kORdonly);
    CHECK(meta_fd >= 3);
    abi::LinuxStatfs fs_path{};
    abi::LinuxStatfs fs_fd{};
    CHECK_EQ(f.invoke(abi::kSysStatfs, {ptr_of(statfs_path.c_str()), ptr_of(&fs_path)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstatfs, {dirfd_arg(meta_fd), ptr_of(&fs_fd)}), 0);
    CHECK_EQ(fs_fd.f_type, fs_path.f_type);
    CHECK_EQ(fs_fd.f_bsize, fs_path.f_bsize);
    CHECK_EQ(fs_fd.f_frsize, fs_path.f_frsize);
    CHECK_EQ(fs_fd.f_namelen, fs_path.f_namelen);
    CHECK_EQ(f.invoke(abi::kSysFstatfs,
                      {dirfd_arg(static_cast<int>(sync_dir)), ptr_of(&fs_fd)}),
             0);
    CHECK(fs_fd.f_bsize > 0);
    CHECK_EQ(f.invoke(abi::kSysFstatfs,
                      {dirfd_arg(static_cast<int>(sync_root)), ptr_of(&fs_fd)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstatfs,
                      {dirfd_arg(static_cast<int>(sync_memfd)), ptr_of(&fs_fd)}),
             0);
    CHECK_EQ(fs_fd.f_type, abi::kTmpfsMagic);
    CHECK_EQ(fs_fd.f_namelen, 255);
    CHECK(fs_fd.f_frsize > 0);
    CHECK_EQ(f.invoke(abi::kSysFstatfs,
                      {dirfd_arg(static_cast<int>(sync_epoll)), ptr_of(&fs_fd)}),
             0);
    CHECK_EQ(fs_fd.f_type, abi::kAnonInodeMagic);
    CHECK_EQ(fs_fd.f_namelen, 255);
    CHECK(fs_fd.f_bsize > 0);
    CHECK_EQ(f.invoke(abi::kSysFstatfs,
                      {dirfd_arg(sync_pair[0]), ptr_of(&fs_fd)}),
             0);
    CHECK(fs_fd.f_bsize > 0);
    CHECK_EQ(f.invoke(abi::kSysStatfs,
                      {ptr_of((base + "/missing_statfs").c_str()), ptr_of(&fs_value)}),
             -abi::kEnoent);
    CHECK_EQ(f.invoke(abi::kSysStatfs,
                      {ptr_of("/system/lib/missing"), ptr_of(&fs_value)}),
             -abi::kEnoent);
    std::error_code symlink_ec;
    std::filesystem::create_symlink("meta.txt", f.temp.data / "statfslink", symlink_ec);
    CHECK(!symlink_ec);
    CHECK_EQ(f.invoke(abi::kSysStatfs,
                      {ptr_of((base + "/statfslink").c_str()), ptr_of(&fs_value)}),
             -abi::kEloop);
    CHECK_EQ(f.invoke(abi::kSysStatfs, {0, ptr_of(&fs_value)}), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysStatfs, {ptr_of(statfs_path.c_str()), 0}), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysFstatfs, {9999, ptr_of(&fs_value)}), -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysFstatfs, {dirfd_arg(meta_fd), 0}), -abi::kEfault);

    // utimensat: explicit times, fd operations, OMIT/NOW, symlinks and errors.
    const std::string times_path = base + "/times.txt";
    write_host_file(f.temp.data / "times.txt", "times");
    auto utimes = [&](std::int64_t dirfd, const char* path,
                      const abi::LinuxTimespec* times, std::uint64_t flags) {
        return f.invoke(abi::kSysUtimensat,
                        {static_cast<std::uint64_t>(dirfd), ptr_of(path), ptr_of(times),
                         flags});
    };
    auto stat_path = [&](const char* path, abi::LinuxStat& out) {
        return f.invoke(abi::kSysNewfstatat,
                        {dirfd_arg(abi::kAtFdcwd), ptr_of(path), ptr_of(&out), 0});
    };
    auto stat_nofollow = [&](const char* path, abi::LinuxStat& out) {
        return f.invoke(abi::kSysNewfstatat,
                        {dirfd_arg(abi::kAtFdcwd), ptr_of(path), ptr_of(&out),
                         abi::kAtSymlinkNofollow});
    };
    abi::LinuxTimespec times[2] = {{100, 123456789}, {200, 987654321}};
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), times, 0), 0);
    abi::LinuxStat time_stat{};
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    CHECK_EQ(time_stat.st_atime_sec, 100);
    CHECK_EQ(time_stat.st_atime_nsec, 123456789U);
    CHECK_EQ(time_stat.st_mtime_sec, 200);
    CHECK_EQ(time_stat.st_mtime_nsec, 987654321U);
    const std::int64_t time_fd =
        open_at(f, abi::kAtFdcwd, times_path.c_str(), abi::kORdonly);
    CHECK(time_fd >= 3);
    abi::LinuxTimespec second_times[2] = {{110, 1}, {210, 2}};
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(time_fd), ptr_of(""), ptr_of(second_times),
                       abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(time_fd), ptr_of(&time_stat)}), 0);
    CHECK_EQ(time_stat.st_atime_sec, 110);
    CHECK_EQ(time_stat.st_mtime_sec, 210);
    abi::LinuxTimespec nullpath_times[2] = {{120, 3}, {220, 4}};
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(time_fd), 0, ptr_of(nullpath_times), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(time_fd), ptr_of(&time_stat)}), 0);
    CHECK_EQ(time_stat.st_atime_sec, 120);
    CHECK_EQ(time_stat.st_mtime_sec, 220);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(time_fd), ptr_of(""), 0, abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat, {dirfd_arg(time_fd), ptr_of(&time_stat)}), 0);
    CHECK(time_stat.st_atime_sec > 1000000);
    CHECK(time_stat.st_mtime_sec > 1000000);
    const abi::LinuxTimespec omit_atime[2] = {{0, abi::kUtimeOmit}, {300, 5}};
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    const std::int64_t keep_atime_sec = time_stat.st_atime_sec;
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), omit_atime, 0), 0);
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    CHECK_EQ(time_stat.st_atime_sec, keep_atime_sec);
    CHECK_EQ(time_stat.st_mtime_sec, 300);
    CHECK_EQ(time_stat.st_mtime_nsec, 5U);
    const abi::LinuxTimespec omit_both[2] = {{11, abi::kUtimeOmit},
                                              {11, abi::kUtimeOmit}};
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), omit_both, 0), 0);
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    CHECK_EQ(time_stat.st_atime_sec, keep_atime_sec);
    CHECK_EQ(time_stat.st_mtime_sec, 300);
    const abi::LinuxTimespec now_atime[2] = {{0, abi::kUtimeNow}, {400, 7}};
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), now_atime, 0), 0);
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    CHECK(time_stat.st_atime_sec > 1000000);
    CHECK_EQ(time_stat.st_mtime_sec, 400);
    CHECK_EQ(time_stat.st_mtime_nsec, 7U);
    abi::LinuxTimespec bad_times[2] = {{1, 1000000000}, {2, 0}};
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), bad_times, 0), -abi::kEinval);
    bad_times[0].tv_nsec = -1;
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), bad_times, 0), -abi::kEinval);
    CHECK_EQ(utimes(abi::kAtFdcwd, times_path.c_str(), times, 0x40), -abi::kEinval);
    CHECK_EQ(utimes(abi::kAtFdcwd, (base + "/missing_times").c_str(), times, 0),
             -abi::kEnoent);
    CHECK_EQ(utimes(9999, "", times, abi::kAtEmptyPath), -abi::kEbadf);
    CHECK_EQ(utimes(abi::kAtFdcwd, "", times, 0), -abi::kEnoent);

    const std::string time_link = base + "/timelink";
    std::filesystem::create_symlink("times.txt", f.temp.data / "timelink", symlink_ec);
    CHECK(!symlink_ec);
    const abi::LinuxTimespec link_times[2] = {{500, 1}, {600, 2}};
    CHECK_EQ(utimes(abi::kAtFdcwd, time_link.c_str(), link_times, 0), -abi::kEloop);
    CHECK_EQ(utimes(abi::kAtFdcwd, time_link.c_str(), link_times,
                    abi::kAtSymlinkNofollow),
             0);
    abi::LinuxStat link_stat{};
    CHECK_EQ(stat_nofollow(time_link.c_str(), link_stat), 0);
    CHECK_EQ(link_stat.st_mtime_sec, 600);
    CHECK_EQ(link_stat.st_mtime_nsec, 2U);
    CHECK_EQ(stat_path(times_path.c_str(), time_stat), 0);
    CHECK_EQ(time_stat.st_mtime_sec, 400);
    CHECK_EQ(utimes(abi::kAtFdcwd, "/system/lib/libfoo.so", times, 0), -abi::kErofs);
    CHECK_EQ(utimes(abi::kAtFdcwd, "/system/lib/missing", times, 0), -abi::kEnoent);
    CHECK_EQ(utimes(abi::kAtFdcwd, "/", times, 0), -abi::kErofs);
    CHECK_EQ(utimes(abi::kAtFdcwd, "/dev/null", times, 0), -abi::kErofs);
    const std::int64_t sys_times_fd =
        open_at(f, abi::kAtFdcwd, "/system/lib/libfoo.so", abi::kORdonly);
    CHECK(sys_times_fd >= 3);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(sys_times_fd)), ptr_of(""),
                       ptr_of(times), abi::kAtEmptyPath}),
             -abi::kErofs);
    const std::int64_t times_memfd = f.invoke(abi::kSysMemfdCreate, {ptr_of("times"), 0});
    CHECK(times_memfd >= 3);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(""),
                       ptr_of(link_times), abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&time_stat)}),
             0);
    CHECK_EQ(time_stat.st_atime_sec, 500);
    CHECK_EQ(time_stat.st_mtime_sec, 600);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(""),
                       ptr_of(omit_both), abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&time_stat)}),
             0);
    CHECK_EQ(time_stat.st_atime_sec, 500);
    CHECK_EQ(time_stat.st_mtime_sec, 600);
    CHECK_EQ(f.invoke(abi::kSysPwrite64,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of("x"), 1, 0}),
             1);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&time_stat)}),
             0);
    CHECK_EQ(time_stat.st_atime_sec, 500);
    CHECK(time_stat.st_mtime_sec > 1000000);
    CHECK(time_stat.st_ctime_sec > 1000000);
    char times_byte = 0;
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&times_byte), 1, 0}),
             1);
    CHECK_EQ(times_byte, 'x');
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&time_stat)}),
             0);
    CHECK(time_stat.st_atime_sec > 1000000);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(""), 0,
                       abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {dirfd_arg(static_cast<int>(times_memfd)), ptr_of(&time_stat)}),
             0);
    CHECK(time_stat.st_atime_sec > 1000000);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(sync_epoll)), ptr_of(""),
                       ptr_of(times), abi::kAtEmptyPath}),
             -abi::kEopnotsupp);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(sync_pair[0]), ptr_of(""), ptr_of(times),
                       abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(sync_dir)), ptr_of(""),
                       ptr_of(times), abi::kAtEmptyPath}),
             0);
    CHECK_EQ(f.invoke(abi::kSysUtimensat,
                      {dirfd_arg(static_cast<int>(sync_root)), ptr_of(""),
                       ptr_of(times), abi::kAtEmptyPath}),
             -abi::kErofs);

    const std::int64_t to_close[] = {sync_fd, static_cast<int>(sync_memfd),
                                     static_cast<int>(sync_dir),
                                     static_cast<int>(sync_root), sync_pair[0],
                                     sync_pair[1], static_cast<int>(sync_epoll),
                                     sync_pipe[0], sync_pipe[1], meta_fd, time_fd,
                                     static_cast<int>(sys_times_fd),
                                     static_cast<int>(times_memfd)};
    for (std::int64_t target : to_close) {
        if (target >= 3) f.invoke(abi::kSysClose, {dirfd_arg(static_cast<int>(target))});
    }
}

void test_time_random_process() {
    Fixture f;
    const std::int64_t pid = f.invoke(abi::kSysGetpid, {});
    CHECK(pid > 0);
    CHECK_EQ(f.invoke(abi::kSysGetpid, {}), ::getpid());
    CHECK(f.invoke(abi::kSysGetppid, {}) > 0);
    CHECK_EQ(f.invoke(abi::kSysGettid, {}), pid);
    CHECK_EQ(f.invoke(abi::kSysSchedYield, {}), 0);
    CHECK_EQ(f.invoke(abi::kSysSetTidAddress, {0x1234}), pid);
    CHECK_EQ(f.invoke(abi::kSysSetRobustList, {0x2000, 24}), 0);
    CHECK_EQ(f.invoke(abi::kSysSetRobustList, {0x2000, 8}), -abi::kEinval);

    std::uint64_t mask = 0;
    CHECK_EQ(f.invoke(abi::kSysSchedGetaffinity, {0, 8, ptr_of(&mask)}), 8);
    CHECK_EQ(mask, 1);
    CHECK_EQ(f.invoke(abi::kSysSchedGetaffinity, {0, 4, ptr_of(&mask)}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSchedGetaffinity, {999999, 8, ptr_of(&mask)}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysSchedGetaffinity, {0, 8, 0}), -abi::kEfault);

    abi::LinuxTimespec ts1{};
    abi::LinuxTimespec ts2{};
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockRealtime, ptr_of(&ts1)}), 0);
    CHECK(ts1.tv_sec > 1000000000);
    CHECK(ts1.tv_nsec >= 0 && ts1.tv_nsec < 1000000000);
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockMonotonic, ptr_of(&ts1)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockMonotonic, ptr_of(&ts2)}), 0);
    CHECK(ts2.tv_sec > ts1.tv_sec ||
          (ts2.tv_sec == ts1.tv_sec && ts2.tv_nsec >= ts1.tv_nsec));
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockBoottime, ptr_of(&ts1)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockMonotonicRaw, ptr_of(&ts1)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {99, ptr_of(&ts1)}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysClockGettime, {abi::kClockMonotonic, 0}), -abi::kEfault);

    abi::LinuxTimespec res{};
    CHECK_EQ(f.invoke(abi::kSysClockGetres, {abi::kClockMonotonic, ptr_of(&res)}), 0);
    CHECK(res.tv_sec == 0 && res.tv_nsec > 0);
    CHECK_EQ(f.invoke(abi::kSysClockGetres, {77, ptr_of(&res)}), -abi::kEinval);

    abi::LinuxTimespec sleep_for{0, 1000000};  // 1 ms
    CHECK_EQ(f.invoke(abi::kSysNanosleep, {ptr_of(&sleep_for), 0}), 0);
    abi::LinuxTimespec bad_sleep{-1, 0};
    CHECK_EQ(f.invoke(abi::kSysNanosleep, {ptr_of(&bad_sleep), 0}), -abi::kEinval);
    abi::LinuxTimespec bad_nsec{0, 2000000000};
    CHECK_EQ(f.invoke(abi::kSysNanosleep, {ptr_of(&bad_nsec), 0}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysClockNanosleep,
                      {abi::kClockMonotonic, 0, ptr_of(&sleep_for), 0}),
             0);
    abi::LinuxTimespec past{0, 0};
    CHECK_EQ(f.invoke(abi::kSysClockNanosleep,
                      {abi::kClockMonotonic, abi::kTimerAbstime, ptr_of(&past), 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysClockNanosleep,
                      {abi::kClockMonotonic, 0x10, ptr_of(&sleep_for), 0}),
             -abi::kEinval);

    abi::LinuxTimeval tv{};
    abi::LinuxTimezone tz{1, 1};
    CHECK_EQ(f.invoke(abi::kSysGettimeofday, {ptr_of(&tv), ptr_of(&tz)}), 0);
    CHECK(tv.tv_sec > 1000000000);
    CHECK(tv.tv_usec >= 0 && tv.tv_usec < 1000000);
    CHECK(tz.tz_minuteswest == 0 && tz.tz_dsttime == 0);

    unsigned char random_bytes[32] = {0};
    CHECK_EQ(f.invoke(abi::kSysGetrandom, {ptr_of(random_bytes), sizeof(random_bytes), 0}),
             32);
    CHECK_EQ(f.invoke(abi::kSysGetrandom, {ptr_of(random_bytes), 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysGetrandom, {ptr_of(random_bytes), 4, 8}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysGetrandom, {0, 4, 0}), -abi::kEfault);

    abi::LinuxUtsname uts{};
    CHECK_EQ(f.invoke(abi::kSysUname, {ptr_of(&uts)}), 0);
    CHECK(std::strcmp(uts.sysname, "Linux") == 0);
    CHECK(std::strcmp(uts.nodename, "peakarium") == 0);
    CHECK(std::strcmp(uts.machine, "aarch64") == 0);
    CHECK(std::strstr(uts.release, "peakarium") != nullptr);
    CHECK_EQ(f.invoke(abi::kSysUname, {0}), -abi::kEfault);

    char name[16] = "probe-name";
    char read_name[16] = {0};
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetName, ptr_of(name)}), 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetName, ptr_of(read_name)}), 0);
    CHECK(std::strcmp(read_name, "probe-name") == 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {999, 0}), -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetName, 0}), -abi::kEfault);
}

void test_process_identity_limits() {
    Fixture f;
    const std::int64_t initial_uid = static_cast<std::int64_t>(::getuid());
    const std::int64_t initial_euid = static_cast<std::int64_t>(::geteuid());
    const std::int64_t initial_gid = static_cast<std::int64_t>(::getgid());
    const std::int64_t initial_egid = static_cast<std::int64_t>(::getegid());
    const std::int64_t pid = static_cast<std::int64_t>(::getpid());

    CHECK_EQ(f.invoke(abi::kSysGetuid, {}), initial_uid);
    CHECK_EQ(f.invoke(abi::kSysGeteuid, {}), initial_euid);
    CHECK_EQ(f.invoke(abi::kSysGetgid, {}), initial_gid);
    CHECK_EQ(f.invoke(abi::kSysGetegid, {}), initial_egid);

    std::uint32_t ruid = 0;
    std::uint32_t euid = 0;
    std::uint32_t suid = 0;
    std::uint32_t rgid = 0;
    std::uint32_t egid = 0;
    std::uint32_t sgid = 0;
    CHECK_EQ(f.invoke(abi::kSysGetresuid, {ptr_of(&ruid), ptr_of(&euid), ptr_of(&suid)}), 0);
    CHECK_EQ(ruid, initial_uid);
    CHECK_EQ(euid, initial_euid);
    CHECK_EQ(suid, initial_euid);
    CHECK_EQ(f.invoke(abi::kSysGetresgid, {ptr_of(&rgid), ptr_of(&egid), ptr_of(&sgid)}), 0);
    CHECK_EQ(rgid, initial_gid);
    CHECK_EQ(egid, initial_egid);
    CHECK_EQ(sgid, initial_egid);
    CHECK_EQ(f.invoke(abi::kSysGetresuid, {0, ptr_of(&euid), ptr_of(&suid)}),
             -abi::kEfault);

    const std::uint64_t other = 123456789ULL;
    if (::geteuid() != 0) {
        CHECK_EQ(f.invoke(abi::kSysSetuid, {other}), -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetgid, {other}), -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetreuid, {other, static_cast<std::uint64_t>(-1)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetreuid, {static_cast<std::uint64_t>(-1), other}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetresuid,
                          {other, static_cast<std::uint64_t>(-1),
                           static_cast<std::uint64_t>(-1)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetresuid,
                          {static_cast<std::uint64_t>(-1), other,
                           static_cast<std::uint64_t>(-1)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetresuid,
                          {static_cast<std::uint64_t>(-1),
                           static_cast<std::uint64_t>(-1), other}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetregid, {other, static_cast<std::uint64_t>(-1)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysSetresgid,
                          {static_cast<std::uint64_t>(-1), other,
                           static_cast<std::uint64_t>(-1)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysGetuid, {}), initial_uid);
        CHECK_EQ(f.invoke(abi::kSysGeteuid, {}), initial_euid);
    }
    CHECK_EQ(f.invoke(abi::kSysSetuid, {static_cast<std::uint64_t>(initial_euid)}), 0);
    CHECK_EQ(f.invoke(abi::kSysSetgid, {static_cast<std::uint64_t>(initial_egid)}), 0);
    CHECK_EQ(f.invoke(abi::kSysSetreuid,
                      {static_cast<std::uint64_t>(-1), static_cast<std::uint64_t>(-1)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysSetresuid,
                      {static_cast<std::uint64_t>(-1), static_cast<std::uint64_t>(-1),
                       static_cast<std::uint64_t>(-1)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysSetresgid,
                      {static_cast<std::uint64_t>(-1), static_cast<std::uint64_t>(-1),
                       static_cast<std::uint64_t>(-1)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysGeteuid, {}), initial_euid);

    const std::int64_t previous_fsuid =
        f.invoke(abi::kSysSetfsuid, {static_cast<std::uint64_t>(initial_euid)});
    CHECK_EQ(previous_fsuid, initial_euid);
    if (::geteuid() != 0) {
        CHECK_EQ(f.invoke(abi::kSysSetfsuid, {other}), initial_euid);
        CHECK_EQ(f.invoke(abi::kSysSetfsgid, {other}), initial_egid);
        CHECK_EQ(f.invoke(abi::kSysGeteuid, {}), initial_euid);
    } else {
        CHECK_EQ(f.invoke(abi::kSysSetfsuid, {other}), initial_euid);
        CHECK_EQ(f.invoke(abi::kSysSetresuid,
                          {static_cast<std::uint64_t>(-1),
                           static_cast<std::uint64_t>(-1),
                           static_cast<std::uint64_t>(-1)}),
                 0);
        CHECK_EQ(f.invoke(abi::kSysSetfsuid,
                          {static_cast<std::uint64_t>(initial_euid)}),
                 initial_euid);
        CHECK_EQ(f.invoke(abi::kSysSetfsuid, {other}), initial_euid);
        CHECK_EQ(f.invoke(abi::kSysSetreuid,
                          {static_cast<std::uint64_t>(-1),
                           static_cast<std::uint64_t>(-1)}),
                 0);
        CHECK_EQ(f.invoke(abi::kSysSetfsuid,
                          {static_cast<std::uint64_t>(initial_euid)}),
                 initial_euid);
    }

    CHECK_EQ(f.invoke(abi::kSysGetgroups, {0, 0}), 0);
    std::uint32_t group_buffer = 0;
    CHECK_EQ(f.invoke(abi::kSysGetgroups, {1, ptr_of(&group_buffer)}), 0);
    CHECK_EQ(f.invoke(abi::kSysGetgroups, {static_cast<std::uint64_t>(-1), 0}),
             -abi::kEinval);
    if (::geteuid() == 0) {
        const std::uint32_t only_group = static_cast<std::uint32_t>(initial_gid);
        CHECK_EQ(f.invoke(abi::kSysSetgroups, {1, ptr_of(&only_group)}), 0);
        CHECK_EQ(f.invoke(abi::kSysGetgroups, {0, 0}), 1);
        CHECK_EQ(f.invoke(abi::kSysGetgroups, {1, ptr_of(&group_buffer)}), 1);
        CHECK_EQ(group_buffer, only_group);
        CHECK_EQ(f.invoke(abi::kSysSetgroups, {0, 0}), 0);
    } else {
        CHECK_EQ(f.invoke(abi::kSysSetgroups, {1, ptr_of(&group_buffer)}), -abi::kEperm);
    }

    CHECK_EQ(f.invoke(abi::kSysGetpgid, {0}), pid);
    CHECK_EQ(f.invoke(abi::kSysGetpgid, {static_cast<std::uint64_t>(pid)}), pid);
    CHECK_EQ(f.invoke(abi::kSysGetpgid, {999999}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysSetpgid, {0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysSetpgid, {static_cast<std::uint64_t>(pid),
                                         static_cast<std::uint64_t>(pid)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysSetpgid, {0, 999999}), -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysSetpgid, {999999, 0}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysGetsid, {0}), pid);
    CHECK_EQ(f.invoke(abi::kSysGetsid, {static_cast<std::uint64_t>(pid)}), pid);
    CHECK_EQ(f.invoke(abi::kSysGetsid, {999999}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysSetsid, {}), -abi::kEperm);

    abi::LinuxRlimit old_nofile{};
    CHECK_EQ(f.invoke(abi::kSysGetrlimit,
                      {abi::kRlimitNofile, ptr_of(&old_nofile)}),
             0);
    CHECK(old_nofile.rlim_cur <= old_nofile.rlim_max);
    CHECK_EQ(f.invoke(abi::kSysGetrlimit, {99, ptr_of(&old_nofile)}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysGetrlimit, {abi::kRlimitNofile, 0}), -abi::kEfault);
    abi::LinuxRlimit invalid_limit{5, 4};
    CHECK_EQ(f.invoke(abi::kSysSetrlimit,
                      {abi::kRlimitCpu, ptr_of(&invalid_limit)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSetrlimit, {99, ptr_of(&invalid_limit)}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSetrlimit, {abi::kRlimitCpu, 0}), -abi::kEfault);
    abi::LinuxRlimit limit_query{};
    CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                      {999999, abi::kRlimitCpu, 0, ptr_of(&limit_query)}),
             -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                      {0, 99, 0, ptr_of(&limit_query)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                      {0, abi::kRlimitCpu, ptr_of(&invalid_limit), 0}),
             -abi::kEinval);

    if (old_nofile.rlim_max >= 6) {
        abi::LinuxRlimit limited{6, old_nofile.rlim_max};
        abi::LinuxRlimit previous{};
        CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                          {0, abi::kRlimitNofile, ptr_of(&limited), ptr_of(&previous)}),
                 0);
        CHECK_EQ(previous.rlim_cur, old_nofile.rlim_cur);
        CHECK_EQ(previous.rlim_max, old_nofile.rlim_max);
        int opened[3] = {-1, -1, -1};
        for (int i = 0; i < 3; ++i) {
            opened[i] =
                static_cast<int>(open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly));
            CHECK(opened[i] >= 0);
        }
        CHECK_EQ(open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly), -abi::kEmfile);
        CHECK_EQ(f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(opened[0])}),
                 -abi::kEmfile);
        for (int i = 0; i < 3; ++i) {
            if (opened[i] >= 0) {
                f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(opened[i])});
            }
        }
        abi::LinuxRlimit restore{old_nofile.rlim_cur, old_nofile.rlim_max};
        CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                          {0, abi::kRlimitNofile, ptr_of(&restore), 0}),
                 0);
        abi::LinuxRlimit after{};
        CHECK_EQ(f.invoke(abi::kSysGetrlimit,
                          {abi::kRlimitNofile, ptr_of(&after)}),
                 0);
        CHECK_EQ(after.rlim_cur, old_nofile.rlim_cur);
        CHECK_EQ(after.rlim_max, old_nofile.rlim_max);
    }

    abi::LinuxRlimit cpu_limit{};
    CHECK_EQ(f.invoke(abi::kSysGetrlimit, {abi::kRlimitCpu, ptr_of(&cpu_limit)}), 0);
    if (::geteuid() != 0 && cpu_limit.rlim_max != abi::kRlimInfinity) {
        abi::LinuxRlimit raised{cpu_limit.rlim_cur, cpu_limit.rlim_max + 1};
        CHECK_EQ(f.invoke(abi::kSysSetrlimit,
                          {abi::kRlimitCpu, ptr_of(&raised)}),
                 -abi::kEperm);
        CHECK_EQ(f.invoke(abi::kSysPrlimit64,
                          {0, abi::kRlimitCpu, ptr_of(&raised), 0}),
                 -abi::kEperm);
    }

    abi::LinuxRusage usage{};
    CHECK_EQ(f.invoke(abi::kSysGetrusage,
                      {static_cast<std::uint64_t>(abi::kRusageSelf), ptr_of(&usage)}),
             0);
    CHECK(usage.ru_utime.tv_sec >= 0);
    CHECK(usage.ru_utime.tv_usec >= 0 && usage.ru_utime.tv_usec < 1000000);
    CHECK(usage.ru_stime.tv_sec >= 0);
    CHECK_EQ(f.invoke(abi::kSysGetrusage,
                      {static_cast<std::uint64_t>(abi::kRusageChildren),
                       ptr_of(&usage)}),
             0);
#if defined(RUSAGE_THREAD)
    CHECK_EQ(f.invoke(abi::kSysGetrusage,
                      {static_cast<std::uint64_t>(abi::kRusageThread), ptr_of(&usage)}),
             0);
#endif
    CHECK_EQ(f.invoke(abi::kSysGetrusage, {123, ptr_of(&usage)}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysGetrusage,
                      {static_cast<std::uint64_t>(abi::kRusageSelf), 0}),
             -abi::kEfault);

    abi::LinuxTms tms{};
    const std::int64_t ticks = f.invoke(abi::kSysTimes, {ptr_of(&tms)});
    CHECK(ticks >= 0);
    CHECK(tms.tms_utime >= 0 && tms.tms_stime >= 0);
    CHECK(tms.tms_cutime >= 0 && tms.tms_cstime >= 0);
    CHECK(f.invoke(abi::kSysTimes, {0}) >= 0);

    std::uint32_t cpu = 99;
    std::uint32_t node = 99;
    CHECK_EQ(f.invoke(abi::kSysGetcpu, {ptr_of(&cpu), ptr_of(&node), 0}), 0);
    CHECK_EQ(cpu, 0);
    CHECK_EQ(node, 0);
    CHECK_EQ(f.invoke(abi::kSysGetcpu, {0, 0, 0}), 0);

    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetDumpable, 0, 0, 0, 0}), 1);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetDumpable, 0, 0, 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetDumpable, 0, 0, 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetDumpable, 2, 0, 0, 0}), -abi::kEinval);
    std::int32_t death_signal = -1;
    CHECK_EQ(f.invoke(abi::kSysPrctl,
                      {abi::kPrGetPdeathsig, ptr_of(&death_signal), 0, 0, 0}),
             0);
    CHECK_EQ(death_signal, 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl,
                      {abi::kPrSetPdeathsig, abi::kSigterm, 0, 0, 0}),
             0);
    CHECK_EQ(f.invoke(abi::kSysPrctl,
                      {abi::kPrGetPdeathsig, ptr_of(&death_signal), 0, 0, 0}),
             0);
    CHECK_EQ(death_signal, abi::kSigterm);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetPdeathsig, 65, 0, 0, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetPdeathsig, 0, 0, 0, 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetNoNewPrivs, 0, 0, 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetNoNewPrivs, 1, 0, 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrGetNoNewPrivs, 0, 0, 0, 0}), 1);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetNoNewPrivs, 0, 0, 0, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetNoNewPrivs, 1, 1, 0, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysPrctl, {abi::kPrSetNoNewPrivs, 1, 0, 0, 0}), 0);
}

void test_futex() {
    Fixture f;
    std::uint32_t word = 0;
    const std::uint64_t address = ptr_of(&word);
    const std::uint64_t wait_op = abi::kFutexWait | abi::kFutexPrivateFlag;
    const std::uint64_t wake_op = abi::kFutexWake | abi::kFutexPrivateFlag;

    auto futex = [&](std::uint64_t uaddr, std::uint64_t op, std::uint64_t val,
                     std::uint64_t timeout, std::uint64_t val3) {
        return f.invoke(abi::kSysFutex, {uaddr, op, val, timeout, 0, val3});
    };

    CHECK_EQ(futex(address, wait_op, 1, 0, 0xffffffff), -abi::kEagain);
    abi::LinuxTimespec zero{0, 0};
    CHECK_EQ(futex(address, wait_op, 0, ptr_of(&zero), 0xffffffff), -abi::kEtimeout);
    CHECK_EQ(futex(address + 1, wait_op, 0, 0, 0), -abi::kEinval);
    CHECK_EQ(futex(0, wait_op, 0, 0, 0), -abi::kEinval);
    CHECK_EQ(futex(address, abi::kFutexWaitBitset | abi::kFutexPrivateFlag, 0, 0, 0),
             -abi::kEinval);
    CHECK_EQ(futex(address, abi::kFutexWakeBitset | abi::kFutexPrivateFlag, 0, 0, 0),
             -abi::kEinval);
    CHECK_EQ(futex(address, wake_op, 1, 0, 0), 0);
    CHECK_EQ(futex(address, wake_op, 0, 0, 0), 0);
    CHECK_EQ(futex(address, 3 | abi::kFutexPrivateFlag, 0, 0, 0), -abi::kEnosys);
    CHECK_EQ(f.layer->futex_waiter_count(), 0);

    abi::LinuxTimespec relative{0, 10000000};  // 10 ms
    const auto start = std::chrono::steady_clock::now();
    CHECK_EQ(futex(address, wait_op, 0, ptr_of(&relative), 0), -abi::kEtimeout);
    CHECK(std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(5));

    // Real cross-thread wait and wake.
    std::uint32_t shared_word = 5;
    abi::LinuxTimespec safety{2, 0};
    std::int64_t wait_result = -999;
    std::thread waiter([&] {
        const std::uint64_t args[6] = {ptr_of(&shared_word), wait_op, 5, ptr_of(&safety), 0,
                                       0xffffffff};
        wait_result = f.layer->handle(abi::kSysFutex, args);
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (f.layer->futex_waiter_count() == 0 &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK_EQ(f.layer->futex_waiter_count(), 1);
    CHECK_EQ(futex(ptr_of(&shared_word), wake_op, 1, 0, 0), 1);
    waiter.join();
    CHECK_EQ(wait_result, 0);
    CHECK_EQ(f.layer->futex_waiter_count(), 0);

    // WAIT_BITSET: a non-matching WAKE_BITSET leaves the waiter asleep.
    std::uint32_t bitset_word = 9;
    std::int64_t bitset_result = -999;
    struct timespec host_now {};
    ::clock_gettime(CLOCK_MONOTONIC, &host_now);
    abi::LinuxTimespec absolute_timeout{static_cast<std::int64_t>(host_now.tv_sec) + 3,
                                        static_cast<std::int64_t>(host_now.tv_nsec)};
    std::thread bitset_waiter([&] {
        const std::uint64_t args[6] = {ptr_of(&bitset_word),
                                       abi::kFutexWaitBitset | abi::kFutexPrivateFlag, 9,
                                       ptr_of(&absolute_timeout), 0, 0x4};
        bitset_result = f.layer->handle(abi::kSysFutex, args);
    });
    const auto deadline2 = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (f.layer->futex_waiter_count() == 0 &&
           std::chrono::steady_clock::now() < deadline2) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK_EQ(f.layer->futex_waiter_count(), 1);
    CHECK_EQ(futex(ptr_of(&bitset_word), abi::kFutexWakeBitset | abi::kFutexPrivateFlag, 1, 0,
                   0x1),
             0);
    CHECK_EQ(f.layer->futex_waiter_count(), 1);
    CHECK_EQ(futex(ptr_of(&bitset_word), abi::kFutexWakeBitset | abi::kFutexPrivateFlag, 1, 0,
                   0x4),
             1);
    bitset_waiter.join();
    CHECK_EQ(bitset_result, 0);
    CHECK_EQ(f.layer->futex_waiter_count(), 0);
}

struct SignalCapture {
    int simple_hits = 0;
    int siginfo_hits = 0;
    int last_signal = 0;
    int last_code = 0;
    int last_errno = 0;
    int last_pid = 0;
    std::uint32_t last_uid = 0;
    std::uint64_t last_value = 0;
    std::uint64_t mask_during = 0;
    std::uint64_t uc_sigmask = 0;
    std::uint64_t uc_stack_size = 0;
    std::int32_t uc_stack_flags = -1;
    std::int64_t mask_query_result = -999;
    SyscallLayer* layer = nullptr;
};

SignalCapture* g_capture = nullptr;

void capture_simple_handler(int signal) {
    if (g_capture == nullptr) return;
    ++g_capture->simple_hits;
    g_capture->last_signal = signal;
}

void capture_siginfo_handler(int signal, abi::LinuxSiginfo* info,
                             abi::LinuxUcontext* ucontext) {
    if (g_capture == nullptr) return;
    ++g_capture->siginfo_hits;
    g_capture->last_signal = signal;
    if (info != nullptr) {
        g_capture->last_code = info->si_code;
        g_capture->last_errno = info->si_errno;
        g_capture->last_pid = info->payload.queue.si_pid;
        g_capture->last_uid = info->payload.queue.si_uid;
        g_capture->last_value = info->payload.queue.si_value;
    }
    if (ucontext != nullptr) {
        g_capture->uc_sigmask = ucontext->uc_sigmask;
        g_capture->uc_stack_size = ucontext->uc_stack.ss_size;
        g_capture->uc_stack_flags = ucontext->uc_stack.ss_flags;
    }
    if (g_capture->layer != nullptr) {
        std::uint64_t mask = 0;
        const std::uint64_t args[6] = {
            static_cast<std::uint64_t>(abi::kSigBlock), 0, ptr_of(&mask), 8, 0, 0};
        g_capture->mask_query_result = g_capture->layer->handle(abi::kSysRtSigprocmask, args);
        g_capture->mask_during = mask;
    }
}

std::uint64_t handler_address(void (*handler)(int)) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(handler));
}

std::uint64_t siginfo_handler_address(void (*handler)(int, abi::LinuxSiginfo*,
                                                      abi::LinuxUcontext*)) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(handler));
}

void test_signals() {
    Fixture f;
    abi::LinuxSigaction action{};
    action.sa_handler = 0x1234;
    action.sa_flags = abi::kSaRestart | abi::kSaSiginfo;
    action.sa_restorer = 0x5678;
    action.sa_mask = 0x10;
    abi::LinuxSigaction old_action{};
    CHECK_EQ(f.invoke(abi::kSysRtSigaction,
                      {10, ptr_of(&action), ptr_of(&old_action), 8}),
             0);
    CHECK_EQ(old_action.sa_handler, 0);
    abi::LinuxSigaction queried{};
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {10, 0, ptr_of(&queried), 8}), 0);
    CHECK_EQ(queried.sa_handler, 0x1234);
    CHECK_EQ(queried.sa_flags, action.sa_flags);
    CHECK_EQ(queried.sa_restorer, 0x5678);
    CHECK_EQ(queried.sa_mask, 0x10);

    abi::LinuxSigaction replacement{};
    replacement.sa_handler = 0x9999;
    CHECK_EQ(f.invoke(abi::kSysRtSigaction,
                      {10, ptr_of(&replacement), ptr_of(&old_action), 8}),
             0);
    CHECK_EQ(old_action.sa_handler, 0x1234);
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {10, ptr_of(&action), ptr_of(&queried), 4}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {0, ptr_of(&action), 0, 8}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {65, ptr_of(&action), 0, 8}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {abi::kSigkill, ptr_of(&action), 0, 8}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {abi::kSigstop, ptr_of(&action), 0, 8}),
             -abi::kEinval);
    // Querying the ignored action of SIGKILL is allowed.
    CHECK_EQ(f.invoke(abi::kSysRtSigaction, {abi::kSigkill, 0, ptr_of(&queried), 8}), 0);

    std::uint64_t old_mask = 0xFFFF;
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, 0, ptr_of(&old_mask), 8}),
             0);
    CHECK_EQ(old_mask, 0);
    const std::uint64_t incoming =
        (1ULL << 2) | (1ULL << (abi::kSigkill - 1)) | (1ULL << (abi::kSigstop - 1));
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, ptr_of(&incoming), 0, 8}),
             0);
    std::uint64_t current_mask = 0;
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, 0, ptr_of(&current_mask), 8}),
             0);
    CHECK_EQ(current_mask, 1ULL << 2);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigSetmask, ptr_of(&incoming), ptr_of(&old_mask), 8}),
             0);
    CHECK_EQ(old_mask, 1ULL << 2);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask, {abi::kSigBlock, 0, ptr_of(&current_mask), 8}), 0);
    CHECK_EQ(current_mask, 1ULL << 2);
    const std::uint64_t none = 0;
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigSetmask, ptr_of(&none), 0, 8}),
             0);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigUnblock, ptr_of(&incoming), 0, 8}),
             0);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask, {99, ptr_of(&incoming), 0, 8}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask, {abi::kSigBlock, 0, 0, 4}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask, {abi::kSigBlock, 0, 0, 8}), 0);
}

void test_signal_delivery() {
    Fixture f;
    SignalCapture capture{};
    capture.layer = f.layer.get();
    g_capture = &capture;
    const std::uint64_t upid = static_cast<std::uint64_t>(::getpid());
    const std::int64_t initial_uid = static_cast<std::int64_t>(::getuid());
    const std::uint64_t no_id = static_cast<std::uint64_t>(-1);

    auto set_action = [&](int signal, std::uint64_t handler, std::uint64_t flags,
                          std::uint64_t mask) {
        abi::LinuxSigaction action{};
        action.sa_handler = handler;
        action.sa_flags = flags;
        action.sa_mask = mask;
        return f.invoke(abi::kSysRtSigaction, {static_cast<std::uint64_t>(signal),
                                                ptr_of(&action), 0, 8});
    };
    auto query_mask = [&]() {
        std::uint64_t mask = 0;
        f.invoke(abi::kSysRtSigprocmask,
                 {static_cast<std::uint64_t>(abi::kSigBlock), 0, ptr_of(&mask), 8});
        return mask;
    };

    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr1),
                        handler_address(&capture_simple_handler), 0, 0),
             0);
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, 1);
    CHECK_EQ(capture.last_signal, abi::kSigusr1);
    CHECK_EQ(query_mask(), 0);
    CHECK_EQ(f.invoke(abi::kSysTkill, {upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, 2);
    CHECK_EQ(f.invoke(abi::kSysTgkill, {upid, upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, 3);
    CHECK_EQ(f.invoke(abi::kSysTgkill, {upid, upid, 0}), 0);
    CHECK_EQ(capture.simple_hits, 3);
    CHECK_EQ(f.invoke(abi::kSysTgkill, {upid, 999999, abi::kSigusr1}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysTkill, {999999, abi::kSigusr1}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysTkill, {0, abi::kSigusr1}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysTgkill, {0, upid, abi::kSigusr1}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysKill, {999999, abi::kSigusr1}), -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, 999}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, no_id}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysKill, {0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysKill, {no_id, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysKill, {(0ULL - upid), abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, 4);
    CHECK_EQ(f.invoke(abi::kSysKill, {static_cast<std::uint64_t>(-999999LL), 0}),
             -abi::kEsrch);

    const std::uint64_t usr1_bit = 1ULL << (abi::kSigusr1 - 1);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, ptr_of(&usr1_bit), 0, 8}),
             0);
    const int before_blocked = capture.simple_hits;
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, before_blocked);
    std::uint64_t pending_set = 0;
    CHECK_EQ(f.invoke(abi::kSysRtSigpending, {ptr_of(&pending_set), 8}), 0);
    CHECK((pending_set & usr1_bit) != 0);
    CHECK_EQ(f.invoke(abi::kSysRtSigpending, {0, 8}), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRtSigpending, {ptr_of(&pending_set), 4}), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigUnblock, ptr_of(&usr1_bit), 0, 8}),
             0);
    CHECK_EQ(capture.simple_hits, before_blocked + 1);
    CHECK_EQ(f.invoke(abi::kSysRtSigpending, {ptr_of(&pending_set), 8}), 0);
    CHECK_EQ(pending_set & usr1_bit, 0);

    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr1), abi::kSigIgn, 0, 0), 0);
    const int before_ignored = capture.simple_hits;
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, before_ignored);
    CHECK_EQ(f.invoke(abi::kSysRtSigpending, {ptr_of(&pending_set), 8}), 0);
    CHECK_EQ(pending_set & usr1_bit, 0);

    alignas(16) unsigned char alt_memory[16384] = {};
    abi::LinuxStack stack{};
    stack.ss_sp = ptr_of(alt_memory);
    stack.ss_flags = 0;
    stack.ss_size = sizeof(alt_memory);
    abi::LinuxStack previous_stack{};
    previous_stack.ss_flags = 123;
    CHECK_EQ(f.invoke(abi::kSysSigaltstack,
                      {ptr_of(&stack), ptr_of(&previous_stack)}),
             0);
    CHECK_EQ(previous_stack.ss_flags, abi::kSsDisable);
    CHECK_EQ(f.invoke(abi::kSysSigaltstack, {0, ptr_of(&previous_stack)}), 0);
    CHECK_EQ(previous_stack.ss_sp, ptr_of(alt_memory));
    CHECK_EQ(previous_stack.ss_size, sizeof(alt_memory));
    CHECK_EQ(previous_stack.ss_flags, 0);

    capture.siginfo_hits = 0;
    capture.mask_during = 0;
    capture.mask_query_result = -999;
    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr2),
                        siginfo_handler_address(&capture_siginfo_handler),
                        abi::kSaSiginfo | abi::kSaOnstack | abi::kSaRestart, usr1_bit),
             0);
    CHECK_EQ(f.invoke(abi::kSysTgkill, {upid, upid, abi::kSigusr2}), 0);
    CHECK_EQ(capture.siginfo_hits, 1);
    CHECK_EQ(capture.last_signal, abi::kSigusr2);
    CHECK_EQ(capture.last_code, abi::kSiTkill);
    CHECK_EQ(capture.last_pid, upid);
    CHECK_EQ(capture.last_uid, initial_uid);
    CHECK_EQ(capture.uc_sigmask, 0);
    CHECK_EQ(capture.uc_stack_size, sizeof(alt_memory));
    CHECK_EQ(capture.uc_stack_flags, 0);
    CHECK_EQ(capture.mask_query_result, 0);
    CHECK((capture.mask_during & usr1_bit) != 0);
    CHECK((capture.mask_during & (1ULL << (abi::kSigusr2 - 1))) != 0);
    CHECK_EQ(query_mask(), 0);

    capture.siginfo_hits = 0;
    capture.mask_during = 0;
    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr2),
                        siginfo_handler_address(&capture_siginfo_handler),
                        abi::kSaSiginfo | abi::kSaNodefer, 0),
             0);
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, abi::kSigusr2}), 0);
    CHECK_EQ(capture.siginfo_hits, 1);
    CHECK_EQ(capture.mask_during, 0);
    CHECK_EQ(query_mask(), 0);

    capture.simple_hits = 0;
    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr1),
                        handler_address(&capture_simple_handler), abi::kSaResethand, 0),
             0);
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, abi::kSigusr1}), 0);
    CHECK_EQ(capture.simple_hits, 1);
    abi::LinuxSigaction queried_action{};
    CHECK_EQ(f.invoke(abi::kSysRtSigaction,
                      {abi::kSigusr1, 0, ptr_of(&queried_action), 8}),
             0);
    CHECK_EQ(queried_action.sa_handler, abi::kSigDfl);

    const int rt1 = 34;
    const int rt2 = 35;
    CHECK_EQ(set_action(rt1, siginfo_handler_address(&capture_siginfo_handler),
                        abi::kSaSiginfo, 0),
             0);
    CHECK_EQ(set_action(rt2, siginfo_handler_address(&capture_siginfo_handler),
                        abi::kSaSiginfo, 0),
             0);
    capture.siginfo_hits = 0;
    capture.last_code = 99;
    capture.last_pid = 0;
    capture.last_uid = 0;
    capture.last_value = 0;
    abi::LinuxSiginfo sent{};
    sent = abi::LinuxSiginfo{};
    sent.si_code = abi::kSiQueue;
    sent.si_errno = 77;
    sent.payload.queue.si_pid = 1234;
    sent.payload.queue.si_uid = 5678;
    sent.payload.queue.si_value = 0x123456789abcdef0ULL;
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo, {upid, static_cast<std::uint64_t>(rt1),
                                                 ptr_of(&sent)}),
             0);
    CHECK_EQ(capture.siginfo_hits, 1);
    CHECK_EQ(capture.last_signal, rt1);
    CHECK_EQ(capture.last_code, abi::kSiQueue);
    CHECK_EQ(capture.last_errno, 77);
    CHECK_EQ(capture.last_pid, 1234);
    CHECK_EQ(capture.last_uid, 5678);
    CHECK_EQ(capture.last_value, sent.payload.queue.si_value);
    sent.si_code = 0;
    sent.si_errno = 88;
    sent.payload.queue.si_pid = 4321;
    sent.payload.queue.si_uid = 8765;
    sent.payload.queue.si_value = 0x55aa55aaULL;
    capture.siginfo_hits = 0;
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo, {upid, static_cast<std::uint64_t>(rt1),
                                                 ptr_of(&sent)}),
             0);
    CHECK_EQ(capture.siginfo_hits, 1);
    CHECK_EQ(capture.last_code, 0);
    CHECK_EQ(capture.last_errno, 88);
    CHECK_EQ(capture.last_pid, 4321);
    CHECK_EQ(capture.last_uid, 8765);
    CHECK_EQ(capture.last_value, sent.payload.queue.si_value);
    sent.si_code = abi::kSiQueue;
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo,
                      {999999, static_cast<std::uint64_t>(rt1), ptr_of(&sent)}),
             -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo,
                      {0, static_cast<std::uint64_t>(rt1), ptr_of(&sent)}),
             -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo,
                      {upid, static_cast<std::uint64_t>(rt1), 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo, {upid, 999, ptr_of(&sent)}), -abi::kEinval);
    sent = abi::LinuxSiginfo{};
    sent.si_code = abi::kSiQueue;
    sent.payload.queue.si_pid = 111;
    sent.payload.queue.si_uid = 222;
    sent.payload.queue.si_value = 0xabcdefULL;
    capture.siginfo_hits = 0;
    capture.last_pid = 0;
    capture.last_uid = 0;
    capture.last_value = 0;
    CHECK_EQ(f.invoke(abi::kSysRtTgsigqueueinfo,
                      {upid, upid, static_cast<std::uint64_t>(rt2), ptr_of(&sent)}),
             0);
    CHECK_EQ(capture.siginfo_hits, 1);
    CHECK_EQ(capture.last_signal, rt2);
    CHECK_EQ(capture.last_code, abi::kSiQueue);
    CHECK_EQ(capture.last_pid, 111);
    CHECK_EQ(capture.last_uid, 222);
    CHECK_EQ(capture.last_value, sent.payload.queue.si_value);
    CHECK_EQ(f.invoke(abi::kSysRtTgsigqueueinfo,
                      {upid, 999999, static_cast<std::uint64_t>(rt2), ptr_of(&sent)}),
             -abi::kEsrch);
    CHECK_EQ(f.invoke(abi::kSysRtTgsigqueueinfo,
                      {0, upid, static_cast<std::uint64_t>(rt2), ptr_of(&sent)}),
             -abi::kEinval);

    const int rt3 = 37;
    const std::uint64_t rt3_bit = 1ULL << (rt3 - 1);
    CHECK_EQ(set_action(rt3, siginfo_handler_address(&capture_siginfo_handler),
                        abi::kSaSiginfo, 0),
             0);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, ptr_of(&rt3_bit), 0, 8}),
             0);
    capture.siginfo_hits = 0;
    abi::LinuxSiginfo first_payload{};
    first_payload.si_code = abi::kSiQueue;
    first_payload.si_errno = 11;
    first_payload.payload.queue.si_pid = 21;
    first_payload.payload.queue.si_uid = 31;
    first_payload.payload.queue.si_value = 0x11111111ULL;
    abi::LinuxSiginfo second_payload{};
    second_payload.si_code = abi::kSiQueue;
    second_payload.si_errno = 12;
    second_payload.payload.queue.si_pid = 22;
    second_payload.payload.queue.si_uid = 32;
    second_payload.payload.queue.si_value = 0x22222222ULL;
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo,
                      {upid, static_cast<std::uint64_t>(rt3), ptr_of(&first_payload)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysRtSigqueueinfo,
                      {upid, static_cast<std::uint64_t>(rt3), ptr_of(&second_payload)}),
             0);
    abi::LinuxSiginfo popped_info{};
    abi::LinuxTimespec immediate_timeout{0, 0};
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt3_bit), ptr_of(&popped_info),
                       ptr_of(&immediate_timeout), 8}),
             rt3);
    CHECK_EQ(popped_info.payload.queue.si_value, 0x11111111ULL);
    CHECK_EQ(popped_info.si_errno, 11);
    CHECK_EQ(popped_info.payload.queue.si_pid, 21);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt3_bit), ptr_of(&popped_info),
                       ptr_of(&immediate_timeout), 8}),
             rt3);
    CHECK_EQ(popped_info.payload.queue.si_value, 0x22222222ULL);
    CHECK_EQ(popped_info.si_errno, 12);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt3_bit), ptr_of(&popped_info),
                       ptr_of(&immediate_timeout), 8}),
             -abi::kEagain);
    CHECK_EQ(capture.siginfo_hits, 0);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigUnblock, ptr_of(&rt3_bit), 0, 8}),
             0);

    const std::uint64_t rt1_bit = 1ULL << (rt1 - 1);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, ptr_of(&rt1_bit), 0, 8}),
             0);
    capture.siginfo_hits = 0;
    CHECK_EQ(f.invoke(abi::kSysKill, {upid, static_cast<std::uint64_t>(rt1)}), 0);
    CHECK_EQ(capture.siginfo_hits, 0);
    abi::LinuxSiginfo wait_info{};
    abi::LinuxTimespec zero_timeout{0, 0};
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt1_bit), ptr_of(&wait_info), ptr_of(&zero_timeout), 8}),
             rt1);
    CHECK_EQ(wait_info.si_signo, rt1);
    CHECK_EQ(wait_info.si_code, abi::kSiUser);
    CHECK_EQ(wait_info.payload.queue.si_pid, upid);
    CHECK_EQ(wait_info.payload.queue.si_uid, initial_uid);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt1_bit), ptr_of(&wait_info), ptr_of(&zero_timeout), 8}),
             -abi::kEagain);
    const std::uint64_t kill_bit = 1ULL << (abi::kSigkill - 1);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&kill_bit), 0, ptr_of(&zero_timeout), 8}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait, {0, 0, ptr_of(&zero_timeout), 8}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt1_bit), 0, ptr_of(&zero_timeout), 4}),
             -abi::kEinval);
    abi::LinuxTimespec negative_timeout{-1, 0};
    CHECK_EQ(f.invoke(abi::kSysRtSigtimedwait,
                      {ptr_of(&rt1_bit), 0, ptr_of(&negative_timeout), 8}),
             -abi::kEinval);

    const int timed_signal = 36;
    const std::uint64_t timed_bit = 1ULL << (timed_signal - 1);
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigBlock, ptr_of(&timed_bit), 0, 8}),
             0);
    std::atomic<bool> timed_sender_started{false};
    std::thread timed_sender([&] {
        timed_sender_started.store(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        std::uint64_t kill_args[6] = {static_cast<std::uint64_t>(upid),
                                      static_cast<std::uint64_t>(timed_signal), 0, 0,
                                      0, 0};
        f.layer->handle(abi::kSysKill, kill_args);
    });
    while (!timed_sender_started.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    abi::LinuxTimespec wait_timeout{2, 0};
    const auto timed_start = std::chrono::steady_clock::now();
    const std::int64_t timed_result = f.invoke(
        abi::kSysRtSigtimedwait,
        {ptr_of(&timed_bit), 0, ptr_of(&wait_timeout), 8});
    const auto timed_elapsed = std::chrono::steady_clock::now() - timed_start;
    timed_sender.join();
    CHECK_EQ(timed_result, timed_signal);
    CHECK(timed_elapsed >= std::chrono::milliseconds(5));
    const std::uint64_t unblock_bits = rt1_bit | timed_bit;
    CHECK_EQ(f.invoke(abi::kSysRtSigprocmask,
                      {abi::kSigUnblock, ptr_of(&unblock_bits), 0, 8}),
             0);

    capture.simple_hits = 0;
    CHECK_EQ(set_action(static_cast<int>(abi::kSigusr1),
                        handler_address(&capture_simple_handler), 0, 0),
             0);
    std::atomic<bool> suspend_sender_started{false};
    std::thread suspend_sender([&] {
        suspend_sender_started.store(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        std::uint64_t kill_args[6] = {static_cast<std::uint64_t>(upid), abi::kSigusr1, 0,
                                      0, 0, 0};
        f.layer->handle(abi::kSysKill, kill_args);
    });
    while (!suspend_sender_started.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const std::uint64_t empty_set = 0;
    const auto suspend_start = std::chrono::steady_clock::now();
    const std::int64_t suspend_result =
        f.invoke(abi::kSysRtSigsuspend, {ptr_of(&empty_set), 8});
    const auto suspend_elapsed = std::chrono::steady_clock::now() - suspend_start;
    suspend_sender.join();
    CHECK_EQ(suspend_result, -abi::kEintr);
    CHECK(suspend_elapsed >= std::chrono::milliseconds(5));
    CHECK_EQ(capture.simple_hits, 1);
    CHECK_EQ(query_mask(), 0);
    CHECK_EQ(f.invoke(abi::kSysRtSigsuspend, {0, 8}), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRtSigsuspend, {ptr_of(&empty_set), 4}), -abi::kEinval);

    abi::LinuxStack small_stack{};
    small_stack.ss_sp = ptr_of(alt_memory);
    small_stack.ss_size = 100;
    small_stack.ss_flags = 0;
    CHECK_EQ(f.invoke(abi::kSysSigaltstack, {ptr_of(&small_stack), 0}), -abi::kEnomem);
    abi::LinuxStack bad_stack = stack;
    bad_stack.ss_flags = abi::kSsOnstack;
    CHECK_EQ(f.invoke(abi::kSysSigaltstack, {ptr_of(&bad_stack), 0}), -abi::kEinval);
    abi::LinuxStack disable_stack{};
    disable_stack.ss_flags = abi::kSsDisable;
    abi::LinuxStack old_disable{};
    CHECK_EQ(f.invoke(abi::kSysSigaltstack,
                      {ptr_of(&disable_stack), ptr_of(&old_disable)}),
             0);
    CHECK_EQ(old_disable.ss_size, sizeof(alt_memory));
    CHECK_EQ(f.invoke(abi::kSysSigaltstack, {0, ptr_of(&old_disable)}), 0);
    CHECK_EQ(old_disable.ss_flags, abi::kSsDisable);
    CHECK_EQ(old_disable.ss_sp, 0);
    CHECK_EQ(old_disable.ss_size, 0);

    {
        Fixture ignored_f;
        const std::uint64_t ignored_pid =
            static_cast<std::uint64_t>(::getpid());
        CHECK_EQ(ignored_f.invoke(abi::kSysKill, {ignored_pid, abi::kSigchld}), 0);
        CHECK(!ignored_f.layer->terminated());
        CHECK(!ignored_f.layer->stopped());
        std::uint64_t ignored_pending = 1;
        CHECK_EQ(ignored_f.invoke(abi::kSysRtSigpending,
                                  {ptr_of(&ignored_pending), 8}),
                 0);
        CHECK_EQ(ignored_pending, 0);
    }
    {
        Fixture stop_f;
        const std::uint64_t stop_pid = static_cast<std::uint64_t>(::getpid());
        CHECK_EQ(stop_f.invoke(abi::kSysKill, {stop_pid, abi::kSigstop}), 0);
        CHECK(stop_f.layer->stopped());
        CHECK_EQ(stop_f.layer->stop_signal(), abi::kSigstop);
        CHECK(!stop_f.layer->terminated());
        CHECK_EQ(stop_f.invoke(abi::kSysKill, {stop_pid, abi::kSigcont}), 0);
        CHECK(!stop_f.layer->stopped());
        CHECK_EQ(stop_f.layer->stop_signal(), 0);
        CHECK(!stop_f.layer->terminated());
        abi::LinuxSigaction ignore_cont{};
        ignore_cont.sa_handler = abi::kSigIgn;
        CHECK_EQ(stop_f.invoke(abi::kSysRtSigaction,
                               {abi::kSigcont, ptr_of(&ignore_cont), 0, 8}),
                 0);
        CHECK_EQ(stop_f.invoke(abi::kSysKill, {stop_pid, abi::kSigstop}), 0);
        CHECK(stop_f.layer->stopped());
        CHECK_EQ(stop_f.invoke(abi::kSysKill, {stop_pid, abi::kSigcont}), 0);
        CHECK(!stop_f.layer->stopped());
        CHECK_EQ(stop_f.layer->stop_signal(), 0);
        CHECK(!stop_f.layer->terminated());
    }
    {
        Fixture term_f;
        const std::uint64_t term_pid = static_cast<std::uint64_t>(::getpid());
        CHECK_EQ(term_f.invoke(abi::kSysKill, {term_pid, abi::kSigterm}), 0);
        CHECK(term_f.layer->terminated());
        CHECK_EQ(term_f.layer->termination_signal(), abi::kSigterm);
        CHECK_EQ(term_f.invoke(abi::kSysKill, {term_pid, abi::kSigusr1}), -abi::kEsrch);
    }
    {
        Fixture kill_f;
        const std::uint64_t kill_pid = static_cast<std::uint64_t>(::getpid());
        CHECK_EQ(kill_f.invoke(abi::kSysKill, {kill_pid, abi::kSigkill}), 0);
        CHECK(kill_f.layer->terminated());
        CHECK_EQ(kill_f.layer->termination_signal(), abi::kSigkill);
    }
    {
        Fixture wait_f;
        const std::uint64_t wait_pid = static_cast<std::uint64_t>(::getpid());
        const std::uint64_t wait_bit = 1ULL << (abi::kSigrtmin + 2 - 1);
        std::atomic<bool> sender_started{false};
        std::thread sender([&] {
            sender_started.store(true);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            std::uint64_t kill_args[6] = {wait_pid, abi::kSigterm, 0, 0, 0, 0};
            wait_f.layer->handle(abi::kSysKill, kill_args);
        });
        while (!sender_started.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        abi::LinuxTimespec wait_timeout{2, 0};
        const auto wait_start = std::chrono::steady_clock::now();
        const std::int64_t wait_result = wait_f.invoke(
            abi::kSysRtSigtimedwait, {ptr_of(&wait_bit), 0, ptr_of(&wait_timeout), 8});
        const auto wait_elapsed = std::chrono::steady_clock::now() - wait_start;
        sender.join();
        CHECK_EQ(wait_result, -abi::kEintr);
        CHECK(wait_elapsed >= std::chrono::milliseconds(5));
        CHECK(wait_elapsed < std::chrono::seconds(1));
        CHECK(wait_f.layer->terminated());
        CHECK_EQ(wait_f.layer->termination_signal(), abi::kSigterm);
    }
    g_capture = nullptr;
}

void test_poll_select() {
    Fixture f;
    auto ppoll = [&](std::uint64_t fds_address, std::uint64_t nfds,
                     std::uint64_t timeout_address, std::uint64_t sigmask_address,
                     std::uint64_t sigsetsize) {
        return f.invoke(abi::kSysPpoll,
                        {fds_address, nfds, timeout_address, sigmask_address, sigsetsize});
    };
    auto pselect6 = [&](std::uint64_t nfds, std::uint64_t read_address,
                        std::uint64_t write_address, std::uint64_t except_address,
                        std::uint64_t timeout_address, std::uint64_t sig_address) {
        return f.invoke(abi::kSysPselect6,
                        {nfds, read_address, write_address, except_address,
                         timeout_address, sig_address});
    };
    auto set_bit = [](std::array<unsigned char, 128>& bits, int fd) {
        bits[static_cast<std::size_t>(fd / 8)] |=
            static_cast<unsigned char>(1U << (fd % 8));
    };
    auto has_bit = [](const std::array<unsigned char, 128>& bits, int fd) {
        return (bits[static_cast<std::size_t>(fd / 8)] &
                static_cast<unsigned char>(1U << (fd % 8))) != 0;
    };
    const abi::LinuxTimespec zero_timeout{0, 0};
    abi::LinuxTimespec short_timeout{0, 20000000};  // 20 ms

    // Invalid, negative and mixed pollfd entries.
    abi::LinuxPollfd invalid_entries[2] = {
        {9999, abi::kPollIn, 0x7777},
        {-1, abi::kPollIn, 0x7777},
    };
    CHECK_EQ(ppoll(ptr_of(invalid_entries), 2, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(invalid_entries[0].revents, abi::kPollNval);
    CHECK_EQ(invalid_entries[1].revents, 0);
    CHECK_EQ(ppoll(0, 1, ptr_of(&zero_timeout), 0, 0), -abi::kEfault);
    CHECK_EQ(ppoll(0, abi::kMaxPollFds + 1, ptr_of(&zero_timeout), 0, 0), -abi::kEinval);
    abi::LinuxTimespec negative_timeout{-1, 0};
    CHECK_EQ(ppoll(0, 0, ptr_of(&negative_timeout), 0, 0), -abi::kEinval);
    abi::LinuxTimespec bad_nsec_timeout{0, 1000000000};
    CHECK_EQ(ppoll(0, 0, ptr_of(&bad_nsec_timeout), 0, 0), -abi::kEinval);
    std::uint64_t blocked_mask = 0xffffffffffffffffULL;
    CHECK_EQ(ppoll(0, 0, ptr_of(&zero_timeout), ptr_of(&blocked_mask), 4),
             -abi::kEinval);
    CHECK_EQ(ppoll(0, 0, ptr_of(&zero_timeout), ptr_of(&blocked_mask), 8), 0);

    // Regular files, directories, memfd and /dev/null behave like Linux poll:
    // the requested ready bits are returned immediately.
    const int regular = static_cast<int>(open_at(
        f, abi::kAtFdcwd, "/data/data/com.example.probe/poll.txt",
        abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0600));
    CHECK(regular >= 0);
    abi::LinuxPollfd file_entry{regular, abi::kPollIn, 0};
    CHECK_EQ(ppoll(ptr_of(&file_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(file_entry.revents, abi::kPollIn);
    file_entry.events = abi::kPollOut;
    file_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&file_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(file_entry.revents, abi::kPollOut);
    std::array<unsigned char, 128> regular_read{};
    std::array<unsigned char, 128> regular_write{};
    set_bit(regular_read, regular);
    set_bit(regular_write, regular);
    CHECK_EQ(pselect6(regular + 1, ptr_of(regular_read.data()),
                      ptr_of(regular_write.data()), 0, ptr_of(&zero_timeout), 0),
             2);
    CHECK(has_bit(regular_read, regular));
    CHECK(has_bit(regular_write, regular));
    const int directory = static_cast<int>(open_at(
        f, abi::kAtFdcwd, "/data/data/com.example.probe", abi::kORdonly | abi::kODirectory));
    CHECK(directory >= 0);
    abi::LinuxPollfd directory_entry{directory, abi::kPollIn, 0};
    CHECK_EQ(ppoll(ptr_of(&directory_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(directory_entry.revents, abi::kPollIn);
    directory_entry.events = abi::kPollPri;
    directory_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&directory_entry), 1, ptr_of(&zero_timeout), 0, 0), 0);
    CHECK_EQ(directory_entry.revents, 0);
    directory_entry.events = static_cast<std::int16_t>(abi::kPollRdb | abi::kPollWrb);
    directory_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&directory_entry), 1, ptr_of(&zero_timeout), 0, 0), 0);
    CHECK_EQ(directory_entry.revents, 0);
    directory_entry.events = static_cast<std::int16_t>(abi::kPollIn | abi::kPollPri);
    directory_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&directory_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(directory_entry.revents, abi::kPollIn);
    std::array<unsigned char, 128> directory_except{};
    set_bit(directory_except, directory);
    CHECK_EQ(pselect6(directory + 1, 0, 0, ptr_of(directory_except.data()),
                      ptr_of(&zero_timeout), 0),
             0);
    CHECK(!has_bit(directory_except, directory));
    directory_entry.events = 0;
    directory_entry.revents = 0x1234;
    const auto directory_start = std::chrono::steady_clock::now();
    CHECK_EQ(ppoll(ptr_of(&directory_entry), 1, ptr_of(&short_timeout), 0, 0), 0);
    CHECK(std::chrono::steady_clock::now() - directory_start >=
          std::chrono::milliseconds(5));
    CHECK_EQ(directory_entry.revents, 0);
    const int memfd = static_cast<int>(
        f.invoke(abi::kSysMemfdCreate, {ptr_of("poll"), 0}));
    CHECK(memfd >= 0);
    abi::LinuxPollfd memfd_entry{memfd, static_cast<std::int16_t>(abi::kPollIn | abi::kPollOut), 0};
    CHECK_EQ(ppoll(ptr_of(&memfd_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(memfd_entry.revents, abi::kPollIn | abi::kPollOut);
    memfd_entry.events = static_cast<std::int16_t>(abi::kPollPri | abi::kPollRdb | abi::kPollWrb);
    memfd_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&memfd_entry), 1, ptr_of(&zero_timeout), 0, 0), 0);
    CHECK_EQ(memfd_entry.revents, 0);
    memfd_entry.events = static_cast<std::int16_t>(abi::kPollRdnorm | abi::kPollWrnorm);
    memfd_entry.revents = 0;
    CHECK_EQ(ppoll(ptr_of(&memfd_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(memfd_entry.revents, abi::kPollRdnorm | abi::kPollWrnorm);
    const int devnull = static_cast<int>(
        open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdwr));
    CHECK(devnull >= 0);
    abi::LinuxPollfd null_entry{devnull, abi::kPollOut, 0};
    CHECK_EQ(ppoll(ptr_of(&null_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(null_entry.revents, abi::kPollOut);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(regular)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(directory)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(memfd)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(devnull)}), 0);

    // Timeout waits and returns zero when nothing is ready.
    const auto empty_start = std::chrono::steady_clock::now();
    CHECK_EQ(ppoll(0, 0, ptr_of(&short_timeout), 0, 0), 0);
    CHECK(std::chrono::steady_clock::now() - empty_start >= std::chrono::milliseconds(5));

    // Socket readiness, wakeup wait, hangup and multiple entries.
    int pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair)}),
             0);
    abi::LinuxPollfd socket_entries[3] = {
        {pair[1], abi::kPollIn, 0},
        {9999, abi::kPollIn, 0},
        {-1, abi::kPollIn, 0},
    };
    CHECK_EQ(ppoll(ptr_of(socket_entries), 3, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(socket_entries[0].revents, 0);
    CHECK_EQ(socket_entries[1].revents, abi::kPollNval);
    CHECK_EQ(socket_entries[2].revents, 0);

    int writer_pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(writer_pair)}),
             0);
    std::thread writer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const std::uint64_t args[6] = {static_cast<std::uint64_t>(writer_pair[0]),
                                       ptr_of("w"), 1, 0, 0, 0};
        f.layer->handle(abi::kSysWrite, args);
    });
    abi::LinuxTimespec long_timeout{2, 0};
    abi::LinuxPollfd wake_entry{writer_pair[1], abi::kPollIn, 0};
    const auto wait_start = std::chrono::steady_clock::now();
    CHECK_EQ(ppoll(ptr_of(&wake_entry), 1, ptr_of(&long_timeout), 0, 0), 1);
    const auto wait_elapsed = std::chrono::steady_clock::now() - wait_start;
    CHECK(wait_elapsed >= std::chrono::milliseconds(5));
    CHECK(wait_elapsed < std::chrono::seconds(2));
    CHECK_EQ(wake_entry.revents, abi::kPollIn);
    writer.join();
    char wake_byte = 0;
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(writer_pair[1]), ptr_of(&wake_byte), 1}),
             1);
    CHECK_EQ(wake_byte, 'w');

    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of("p"), 1}),
             1);
    abi::LinuxPollfd read_entry{pair[1], abi::kPollIn, 0};
    CHECK_EQ(ppoll(ptr_of(&read_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(read_entry.revents, abi::kPollIn);
    abi::LinuxPollfd write_entry{pair[0], abi::kPollOut, 0};
    CHECK_EQ(ppoll(ptr_of(&write_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK_EQ(write_entry.revents, abi::kPollOut);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(&wake_byte), 1}),
             1);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);
    abi::LinuxPollfd hangup_entry{pair[0], static_cast<std::int16_t>(abi::kPollIn | abi::kPollRdhup), 0};
    CHECK_EQ(ppoll(ptr_of(&hangup_entry), 1, ptr_of(&zero_timeout), 0, 0), 1);
    CHECK((hangup_entry.revents & abi::kPollHup) != 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(writer_pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(writer_pair[1])}), 0);

    // pselect6: read and write sets, count, timeout, errors and signal stub.
    int select_pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(select_pair)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(select_pair[0]), ptr_of("s"), 1}),
             1);
    const int select_nfds = select_pair[1] + 1;
    std::array<unsigned char, 128> read_set{};
    std::array<unsigned char, 128> write_set{};
    std::array<unsigned char, 128> except_set{};
    set_bit(read_set, select_pair[1]);
    set_bit(write_set, select_pair[0]);
    CHECK_EQ(pselect6(select_nfds, ptr_of(read_set.data()), ptr_of(write_set.data()),
                      ptr_of(except_set.data()), ptr_of(&zero_timeout), 0),
             2);
    CHECK(has_bit(read_set, select_pair[1]));
    CHECK(!has_bit(read_set, select_pair[0]));
    CHECK(has_bit(write_set, select_pair[0]));
    CHECK(!has_bit(write_set, select_pair[1]));
    CHECK(!has_bit(except_set, select_pair[0]));
    CHECK(!has_bit(except_set, select_pair[1]));
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(select_pair[1]), ptr_of(&wake_byte), 1}),
             1);
    CHECK_EQ(wake_byte, 's');

    std::fill(read_set.begin(), read_set.end(), 0);
    set_bit(read_set, select_pair[1]);
    abi::LinuxTimespec select_timeout{0, 15000000};
    const auto select_start = std::chrono::steady_clock::now();
    CHECK_EQ(pselect6(select_nfds, ptr_of(read_set.data()), 0, 0,
                      ptr_of(&select_timeout), 0),
             0);
    CHECK(std::chrono::steady_clock::now() - select_start >= std::chrono::milliseconds(5));
    CHECK(!has_bit(read_set, select_pair[1]));

    const auto select_empty_start = std::chrono::steady_clock::now();
    CHECK_EQ(pselect6(0, 0, 0, 0, ptr_of(&select_timeout), 0), 0);
    CHECK(std::chrono::steady_clock::now() - select_empty_start >= std::chrono::milliseconds(5));
    CHECK_EQ(pselect6(-1, 0, 0, 0, ptr_of(&zero_timeout), 0), -abi::kEinval);
    CHECK_EQ(pselect6(abi::kMaxSelectFds + 1, 0, 0, 0, ptr_of(&zero_timeout), 0),
             -abi::kEinval);
    CHECK_EQ(pselect6(select_nfds, ptr_of(read_set.data()), 0, 0,
                      ptr_of(&negative_timeout), 0),
             -abi::kEinval);
    std::array<unsigned char, 128> bad_fd_set{};
    set_bit(bad_fd_set, 999);
    CHECK_EQ(pselect6(1000, ptr_of(bad_fd_set.data()), 0, 0, ptr_of(&zero_timeout), 0),
             -abi::kEbadf);
    std::fill(read_set.begin(), read_set.end(), 0);
    set_bit(read_set, select_pair[1]);
    CHECK_EQ(pselect6(select_pair[1], ptr_of(read_set.data()), 0, 0,
                      ptr_of(&zero_timeout), 0),
             0);
    std::array<std::uint64_t, 2> bad_sigarg{ptr_of(&blocked_mask), 4};
    CHECK_EQ(pselect6(0, 0, 0, 0, ptr_of(&zero_timeout), ptr_of(bad_sigarg.data())),
             -abi::kEinval);
    std::array<std::uint64_t, 2> good_sigarg{ptr_of(&blocked_mask), 8};
    CHECK_EQ(pselect6(0, 0, 0, 0, ptr_of(&zero_timeout), ptr_of(good_sigarg.data())), 0);
    std::array<std::uint64_t, 2> null_sigarg{0, 0};
    CHECK_EQ(pselect6(0, 0, 0, 0, ptr_of(&zero_timeout), ptr_of(null_sigarg.data())), 0);

    // EOF marks the read set ready.
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(select_pair[0])}), 0);
    std::fill(read_set.begin(), read_set.end(), 0);
    set_bit(read_set, select_pair[1]);
    CHECK_EQ(pselect6(select_nfds, ptr_of(read_set.data()), 0, 0,
                      ptr_of(&zero_timeout), 0),
             1);
    CHECK(has_bit(read_set, select_pair[1]));
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(select_pair[1])}), 0);
}

void test_sendmsg_recvmsg() {
    Fixture f;
    auto sendmsg = [&](int fd, const abi::LinuxMsghdr* message, std::uint32_t flags) {
        return f.invoke(abi::kSysSendmsg,
                        {static_cast<std::uint64_t>(fd), ptr_of(message), flags});
    };
    auto recvmsg = [&](int fd, abi::LinuxMsghdr* message, std::uint32_t flags) {
        return f.invoke(abi::kSysRecvmsg,
                        {static_cast<std::uint64_t>(fd), ptr_of(message), flags});
    };
    auto make_v4 = [](std::uint16_t port, unsigned char a, unsigned char b,
                      unsigned char c, unsigned char d) {
        std::array<unsigned char, 16> out{};
        out[0] = 2;
        out[1] = 0;
        out[2] = static_cast<unsigned char>(port >> 8);
        out[3] = static_cast<unsigned char>(port & 0xff);
        out[4] = a;
        out[5] = b;
        out[6] = c;
        out[7] = d;
        return out;
    };
    auto port_of = [](const std::array<unsigned char, 16>& address) {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(address[2]) << 8) |
                                           address[3]);
    };

    // Stream socketpair: scatter/gather iovecs and msghdr field updates.
    int pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair)}),
             0);
    abi::LinuxIovec send_iovs[2] = {
        {ptr_of("ab"), 2},
        {ptr_of("cde"), 3},
    };
    abi::LinuxMsghdr send_header{};
    send_header.msg_iov = ptr_of(send_iovs);
    send_header.msg_iovlen = 2;
    CHECK_EQ(sendmsg(pair[0], &send_header, 0), 5);
    char first_byte[1] = {0};
    char rest[4] = {0};
    abi::LinuxIovec recv_iovs[2] = {
        {ptr_of(first_byte), sizeof(first_byte)},
        {ptr_of(rest), sizeof(rest)},
    };
    abi::LinuxMsghdr recv_header{};
    recv_header.msg_iov = ptr_of(recv_iovs);
    recv_header.msg_iovlen = 2;
    recv_header.msg_namelen = 77;
    recv_header.msg_controllen = 55;
    CHECK_EQ(recvmsg(pair[1], &recv_header, 0), 5);
    CHECK_EQ(first_byte[0], 'a');
    CHECK(std::memcmp(rest, "bcde", 4) == 0);
    CHECK_EQ(recv_header.msg_namelen, 77);
    CHECK_EQ(recv_header.msg_controllen, 0);
    CHECK_EQ(recv_header.msg_flags, 0);

    // A non-empty control buffer is refused on send and ignored on receive.
    char control[16] = {0};
    abi::LinuxMsghdr control_send = send_header;
    control_send.msg_control = ptr_of(control);
    control_send.msg_controllen = sizeof(control);
    CHECK_EQ(sendmsg(pair[0], &control_send, 0), -abi::kEnosys);
    control_send.msg_control = 0;
    CHECK_EQ(sendmsg(pair[0], &control_send, 0), -abi::kEfault);
    control_send.msg_control = ptr_of(control);
    control_send.msg_controllen = 0;
    CHECK_EQ(sendmsg(pair[0], &control_send, 0), 5);
    recv_header.msg_control = ptr_of(control);
    recv_header.msg_controllen = sizeof(control);
    CHECK_EQ(recvmsg(pair[1], &recv_header, 0), 5);
    CHECK_EQ(recv_header.msg_control, ptr_of(control));
    CHECK_EQ(recv_header.msg_controllen, 0);

    // Empty reads, flags and argument validation.
    CHECK_EQ(recvmsg(pair[1], &recv_header, abi::kMsgDontwait), -abi::kEagain);
    CHECK_EQ(recvmsg(pair[1], &recv_header, abi::kMsgCmsgCloexec | abi::kMsgDontwait),
             -abi::kEagain);
    CHECK_EQ(sendmsg(pair[0], &send_header, 0x100), -abi::kEinval);
    CHECK_EQ(recvmsg(pair[1], &recv_header, 0x20000000), -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSendmsg, {static_cast<std::uint64_t>(pair[0]), 0, 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRecvmsg, {static_cast<std::uint64_t>(pair[1]), 0, 0}),
             -abi::kEfault);
    abi::LinuxMsghdr bad_iov_pointer = send_header;
    bad_iov_pointer.msg_iov = 0;
    bad_iov_pointer.msg_iovlen = 1;
    CHECK_EQ(sendmsg(pair[0], &bad_iov_pointer, 0), -abi::kEfault);
    abi::LinuxIovec bad_iov{0, 1};
    abi::LinuxMsghdr bad_iov_base = send_header;
    bad_iov_base.msg_iov = ptr_of(&bad_iov);
    bad_iov_base.msg_iovlen = 1;
    CHECK_EQ(sendmsg(pair[0], &bad_iov_base, 0), -abi::kEfault);
    abi::LinuxIovec overflow_iov{~std::uint64_t(0), 2};
    abi::LinuxMsghdr overflow_header = send_header;
    overflow_header.msg_iov = ptr_of(&overflow_iov);
    overflow_header.msg_iovlen = 1;
    CHECK_EQ(sendmsg(pair[0], &overflow_header, 0), -abi::kEfault);
    std::vector<abi::LinuxIovec> too_many_iovs(abi::kUioMaxIov + 1);
    abi::LinuxMsghdr too_many{};
    too_many.msg_iov = ptr_of(too_many_iovs.data());
    too_many.msg_iovlen = abi::kUioMaxIov + 1;
    CHECK_EQ(sendmsg(pair[0], &too_many, 0), -abi::kEmsgsize);
    CHECK_EQ(recvmsg(pair[1], &too_many, 0), -abi::kEmsgsize);
    abi::LinuxMsghdr empty_header{};
    CHECK_EQ(sendmsg(pair[0], &empty_header, 0), 0);

    // AF_UNIX msg_name destinations are unsupported like sendto.
    std::array<unsigned char, 16> unix_address{};
    unix_address[0] = abi::kAfUnix;
    abi::LinuxMsghdr unix_header{};
    unix_header.msg_name = ptr_of(unix_address.data());
    unix_header.msg_namelen = 2;
    unix_header.msg_iov = ptr_of(send_iovs);
    unix_header.msg_iovlen = 1;
    CHECK_EQ(sendmsg(pair[0], &unix_header, 0), -abi::kEnosys);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);

    // Non-null msg_name with msg_namelen == 0 behaves like no destination.
    int pair2[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair2)}),
             0);
    abi::LinuxIovec q_send_iov{ptr_of("q"), 1};
    abi::LinuxMsghdr zero_name{};
    zero_name.msg_name = ptr_of(unix_address.data());
    zero_name.msg_namelen = 0;
    zero_name.msg_iov = ptr_of(&q_send_iov);
    zero_name.msg_iovlen = 1;
    CHECK_EQ(sendmsg(pair2[0], &zero_name, 0), 1);
    char received_q = 0;
    abi::LinuxIovec q_recv_iov{ptr_of(&received_q), 1};
    abi::LinuxMsghdr recv_q{};
    recv_q.msg_iov = ptr_of(&q_recv_iov);
    recv_q.msg_iovlen = 1;
    CHECK_EQ(recvmsg(pair2[1], &recv_q, abi::kMsgCmsgCloexec), 1);
    CHECK_EQ(received_q, 'q');
    CHECK_EQ(recv_q.msg_controllen, 0);
    CHECK_EQ(recv_q.msg_flags, 0);
    const int bare_udp = static_cast<int>(
        f.invoke(abi::kSysSocket, {abi::kAfInet, abi::kSockDgram, 0}));
    CHECK(bare_udp >= 0);
    CHECK_EQ(sendmsg(bare_udp, &zero_name, 0), -abi::kEdestaddrreq);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(bare_udp)}), 0);
    // Broken peer: -EPIPE without raising host SIGPIPE.
    CHECK_EQ(sendmsg(pair2[0], &zero_name, 0), 1);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair2[1])}), 0);
    CHECK_EQ(sendmsg(pair2[0], &zero_name, 0), -abi::kEpipe);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair2[0])}), 0);

    // UDP loopback: msg_name source address, truncation and MSG_TRUNC.
    const int server = static_cast<int>(
        f.invoke(abi::kSysSocket, {abi::kAfInet, abi::kSockDgram, 0}));
    CHECK(server >= 0);
    std::array<unsigned char, 16> loopback = make_v4(0, 127, 0, 0, 1);
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(server), ptr_of(loopback.data()), 16}),
             0);
    std::array<unsigned char, 16> server_address{};
    std::uint32_t server_address_length = 16;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(server), ptr_of(server_address.data()),
                       ptr_of(&server_address_length)}),
             0);
    CHECK(port_of(server_address) != 0);
    const int client = static_cast<int>(
        f.invoke(abi::kSysSocket, {abi::kAfInet, abi::kSockDgram, 0}));
    CHECK(client >= 0);
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(client), ptr_of(loopback.data()), 16}),
             0);
    std::array<unsigned char, 16> client_address{};
    std::uint32_t client_address_length = 16;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(client), ptr_of(client_address.data()),
                       ptr_of(&client_address_length)}),
             0);
    abi::LinuxIovec udp_send_iovs[2] = {
        {ptr_of("ud"), 2},
        {ptr_of("p!"), 2},
    };
    abi::LinuxMsghdr udp_send{};
    udp_send.msg_name = ptr_of(server_address.data());
    udp_send.msg_namelen = 16;
    udp_send.msg_iov = ptr_of(udp_send_iovs);
    udp_send.msg_iovlen = 2;
    CHECK_EQ(sendmsg(client, &udp_send, 0), 4);
    char udp_part0[2] = {0};
    char udp_part1[8] = {0};
    abi::LinuxIovec udp_recv_iovs[2] = {
        {ptr_of(udp_part0), sizeof(udp_part0)},
        {ptr_of(udp_part1), sizeof(udp_part1)},
    };
    std::array<unsigned char, 16> source_address{};
    abi::LinuxMsghdr udp_recv{};
    udp_recv.msg_name = ptr_of(source_address.data());
    udp_recv.msg_namelen = 16;
    udp_recv.msg_iov = ptr_of(udp_recv_iovs);
    udp_recv.msg_iovlen = 2;
    CHECK_EQ(recvmsg(server, &udp_recv, 0), 4);
    CHECK(std::memcmp(udp_part0, "ud", 2) == 0);
    CHECK(std::memcmp(udp_part1, "p!", 2) == 0);
    CHECK_EQ(udp_recv.msg_namelen, 16);
    CHECK_EQ(source_address[0], 2);
    CHECK_EQ(source_address[4], 127);
    CHECK_EQ(source_address[7], 1);
    CHECK_EQ(port_of(source_address), port_of(client_address));
    CHECK_EQ(udp_recv.msg_controllen, 0);
    CHECK_EQ(udp_recv.msg_flags, 0);

    // Truncated source address still reports the full address length.
    abi::LinuxIovec small_send_iov{ptr_of("xy"), 2};
    abi::LinuxMsghdr small_send{};
    small_send.msg_name = ptr_of(server_address.data());
    small_send.msg_namelen = 16;
    small_send.msg_iov = ptr_of(&small_send_iov);
    small_send.msg_iovlen = 1;
    CHECK_EQ(sendmsg(client, &small_send, 0), 2);
    std::array<unsigned char, 4> short_source{};
    short_source.fill(0xAA);
    abi::LinuxIovec small_recv_iov{ptr_of(udp_part0), sizeof(udp_part0)};
    abi::LinuxMsghdr short_recv{};
    short_recv.msg_name = ptr_of(short_source.data());
    short_recv.msg_namelen = 4;
    short_recv.msg_iov = ptr_of(&small_recv_iov);
    short_recv.msg_iovlen = 1;
    CHECK_EQ(recvmsg(server, &short_recv, 0), 2);
    CHECK_EQ(short_recv.msg_namelen, 16);
    CHECK_EQ(short_source[0], 2);
    CHECK_EQ(short_source[2], client_address[2]);
    CHECK_EQ(short_source[3], client_address[3]);

    // Datagram truncation sets MSG_TRUNC in msg_flags and returns copied bytes.
    abi::LinuxIovec big_send_iov{ptr_of("abcdef"), 6};
    abi::LinuxMsghdr big_send = small_send;
    big_send.msg_iov = ptr_of(&big_send_iov);
    CHECK_EQ(sendmsg(client, &big_send, 0), 6);
    char tiny[2] = {0};
    abi::LinuxIovec tiny_iov{ptr_of(tiny), sizeof(tiny)};
    abi::LinuxMsghdr truncated{};
    truncated.msg_iov = ptr_of(&tiny_iov);
    truncated.msg_iovlen = 1;
    CHECK_EQ(recvmsg(server, &truncated, 0), 2);
    CHECK(std::memcmp(tiny, "ab", 2) == 0);
    CHECK((truncated.msg_flags & abi::kMsgTrunc) != 0);

    // Huge iovec lengths are capped to 0x7ffff000 bytes like Linux.
    abi::LinuxIovec huge_send_iov{ptr_of("hi"), 2};
    abi::LinuxMsghdr huge_send = small_send;
    huge_send.msg_iov = ptr_of(&huge_send_iov);
    CHECK_EQ(sendmsg(client, &huge_send, 0), 2);
    // Use heap storage so buffer + 0x7ffff000 cannot cross TASK_SIZE as a
    // high stack address can under ASLR (which makes the host return EFAULT).
    std::vector<char> huge_buffer(2, 0);
    abi::LinuxIovec huge_recv_iov{ptr_of(huge_buffer.data()), 0xffffffffULL};
    abi::LinuxMsghdr huge_recv{};
    huge_recv.msg_iov = ptr_of(&huge_recv_iov);
    huge_recv.msg_iovlen = 1;
    CHECK_EQ(recvmsg(server, &huge_recv, 0), 2);
    CHECK(std::memcmp(huge_buffer.data(), "hi", 2) == 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(server)}), 0);

    // IPv6 UDP loopback: msg_name conversion both ways.
    auto make_v6 = [](std::uint16_t port) {
        std::array<unsigned char, 28> out{};
        out[0] = abi::kAfInet6;
        out[1] = 0;
        out[2] = static_cast<unsigned char>(port >> 8);
        out[3] = static_cast<unsigned char>(port & 0xff);
        out[23] = 1;  // ::1
        return out;
    };
    auto port6_of = [](const std::array<unsigned char, 28>& address) {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(address[2]) << 8) |
                                           address[3]);
    };
    const int v6_server = static_cast<int>(
        f.invoke(abi::kSysSocket, {abi::kAfInet6, abi::kSockDgram, 0}));
    CHECK(v6_server >= 0);
    std::array<unsigned char, 28> loopback6 = make_v6(0);
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(v6_server), ptr_of(loopback6.data()), 28}),
             0);
    std::array<unsigned char, 28> v6_server_address{};
    std::uint32_t v6_server_length = 28;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(v6_server),
                       ptr_of(v6_server_address.data()), ptr_of(&v6_server_length)}),
             0);
    const int v6_client = static_cast<int>(
        f.invoke(abi::kSysSocket, {abi::kAfInet6, abi::kSockDgram, 0}));
    CHECK(v6_client >= 0);
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(v6_client), ptr_of(loopback6.data()), 28}),
             0);
    std::array<unsigned char, 28> v6_client_address{};
    std::uint32_t v6_client_length = 28;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(v6_client),
                       ptr_of(v6_client_address.data()), ptr_of(&v6_client_length)}),
             0);
    abi::LinuxIovec v6_send_iov{ptr_of("6"), 1};
    abi::LinuxMsghdr v6_send{};
    v6_send.msg_name = ptr_of(v6_server_address.data());
    v6_send.msg_namelen = 28;
    v6_send.msg_iov = ptr_of(&v6_send_iov);
    v6_send.msg_iovlen = 1;
    CHECK_EQ(sendmsg(v6_client, &v6_send, 0), 1);
    char v6_byte = 0;
    abi::LinuxIovec v6_recv_iov{ptr_of(&v6_byte), 1};
    std::array<unsigned char, 28> v6_source{};
    abi::LinuxMsghdr v6_recv{};
    v6_recv.msg_name = ptr_of(v6_source.data());
    v6_recv.msg_namelen = 28;
    v6_recv.msg_iov = ptr_of(&v6_recv_iov);
    v6_recv.msg_iovlen = 1;
    CHECK_EQ(recvmsg(v6_server, &v6_recv, 0), 1);
    CHECK_EQ(v6_byte, '6');
    CHECK_EQ(v6_recv.msg_namelen, 28);
    CHECK_EQ(v6_source[0], abi::kAfInet6);
    CHECK_EQ(v6_source[1], 0);
    CHECK_EQ(v6_source[23], 1);
    CHECK_EQ(port6_of(v6_source), port6_of(v6_client_address));
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(v6_client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(v6_server)}), 0);
}

void test_epoll() {
    Fixture f;
    auto epoll_create1 = [&](std::uint32_t flags) {
        return f.invoke(abi::kSysEpollCreate1, {flags});
    };
    auto epoll_ctl_event = [&](int epfd, int op, int fd,
                               const abi::LinuxEpollEvent* event) {
        return f.invoke(abi::kSysEpollCtl,
                        {static_cast<std::uint64_t>(static_cast<std::int64_t>(epfd)),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(op)),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(fd)),
                         ptr_of(event)});
    };
    auto epoll_pwait = [&](int epfd, abi::LinuxEpollEvent* events, int maxevents,
                           int timeout, const std::uint64_t* sigmask = nullptr,
                           std::uint64_t sigsetsize = 8) {
        return f.invoke(abi::kSysEpollPwait,
                        {static_cast<std::uint64_t>(static_cast<std::int64_t>(epfd)),
                         ptr_of(events),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(maxevents)),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(timeout)),
                         ptr_of(sigmask), sigsetsize});
    };

    // Creation flags, descriptor state and synthetic anon_inode metadata.
    CHECK_EQ(sizeof(abi::LinuxEpollEvent), 12);
    const int ep = static_cast<int>(epoll_create1(0));
    CHECK(ep >= 0);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(ep), abi::kFGetfd, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(ep), abi::kFGetfl, 0}),
             static_cast<std::int64_t>(abi::kORdwr));
    const int ep_clo = static_cast<int>(epoll_create1(abi::kEpollCloexec));
    CHECK(ep_clo >= 0);
    CHECK_EQ(f.invoke(abi::kSysFcntl, {static_cast<std::uint64_t>(ep_clo), abi::kFGetfd, 0}),
             static_cast<std::int64_t>(abi::kFdCloexec));
    CHECK_EQ(epoll_create1(1), -abi::kEinval);
    CHECK_EQ(epoll_create1(abi::kEpollCloexec | 0x10), -abi::kEinval);
    abi::LinuxStat epoll_stat{};
    CHECK_EQ(f.invoke(abi::kSysFstat, {static_cast<std::uint64_t>(ep), ptr_of(&epoll_stat)}),
             0);
    CHECK_EQ(epoll_stat.st_mode, 0600);
    CHECK_EQ(epoll_stat.st_size, 0);
    char link_buffer[64] = {0};
    const std::string epoll_link = "/proc/self/fd/" + std::to_string(ep);
    const std::int64_t link_length =
        f.invoke(abi::kSysReadlinkat,
                 {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                  ptr_of(epoll_link.c_str()), ptr_of(link_buffer), sizeof(link_buffer)});
    CHECK_EQ(link_length, static_cast<std::int64_t>(std::string("anon_inode:[eventpoll]").size()));
    CHECK(std::string(link_buffer, static_cast<std::size_t>(link_length)) ==
          "anon_inode:[eventpoll]");
    char scratch = 0;
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(ep), ptr_of(&scratch), 1}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(ep), ptr_of("z"), 1}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(ep), 0, 0}), 0);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead | abi::kProtWrite, abi::kMapPrivate,
                       static_cast<std::uint64_t>(ep), 0}),
             -abi::kEnodev);

    // epoll_ctl validation and non-pollable targets.
    const int devnull = static_cast<int>(
        open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdwr));
    CHECK(devnull >= 0);
    int pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair)}),
             0);
    abi::LinuxEpollEvent event{};
    event.events = abi::kEpollIn;
    event.data = 0x1122334455667788ULL;
    abi::LinuxEpollEvent out[4]{};
    CHECK_EQ(epoll_ctl_event(9999, abi::kEpollCtlAdd, pair[0], &event), -abi::kEbadf);
    CHECK_EQ(epoll_ctl_event(devnull, abi::kEpollCtlAdd, pair[0], &event),
             -abi::kEinval);
    CHECK_EQ(epoll_pwait(9999, out, 4, 0), -abi::kEbadf);
    CHECK_EQ(epoll_pwait(devnull, out, 4, 0), -abi::kEinval);
    CHECK_EQ(epoll_ctl_event(ep, 99, pair[0], &event), -abi::kEinval);
    CHECK_EQ(epoll_ctl_event(ep, 99, 9999, nullptr), -abi::kEfault);
    CHECK_EQ(epoll_ctl_event(ep, 99, 9999, &event), -abi::kEbadf);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], nullptr), -abi::kEfault);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, 9999, &event), -abi::kEbadf);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, ep, &event), -abi::kEinval);
    const int ep2 = static_cast<int>(epoll_create1(0));
    CHECK(ep2 >= 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, ep2, &event), -abi::kEopnotsupp);
    event.events = abi::kEpollExclusive;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], &event), -abi::kEinval);
    event.events = abi::kEpollWakeup;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], &event), -abi::kEinval);
    event.events = 0x800;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], &event), -abi::kEinval);
    event.events = abi::kEpollIn;
    event.data = 0x1122334455667788ULL;

    const int regular = static_cast<int>(open_at(
        f, abi::kAtFdcwd, "/data/data/com.example.probe/epoll.txt",
        abi::kORdwr | abi::kOCreat | abi::kOTrunc, 0600));
    CHECK(regular >= 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, regular, &event), -abi::kEperm);
    const int directory = static_cast<int>(
        open_at(f, abi::kAtFdcwd, "/data/data/com.example.probe",
                abi::kORdonly | abi::kODirectory));
    CHECK(directory >= 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, directory, &event), -abi::kEperm);
    const int memfd = static_cast<int>(
        f.invoke(abi::kSysMemfdCreate, {ptr_of("epoll"), 0}));
    CHECK(memfd >= 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, memfd, &event), -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(regular)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(directory)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(memfd)}), 0);

    // Register, empty waits, argument and signal-mask validation.
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], &event), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair[0], &event), -abi::kEexist);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(epoll_pwait(ep, nullptr, 4, 0), 0);
    CHECK_EQ(epoll_pwait(ep, out, 0, 0), -abi::kEinval);
    CHECK_EQ(epoll_pwait(ep, out, -1, 0), -abi::kEinval);
    CHECK_EQ(epoll_pwait(ep, out, static_cast<int>(abi::kMaxEpollEvents + 1), 0),
             -abi::kEinval);
    std::uint64_t blocked_mask = 0;
    CHECK_EQ(epoll_pwait(ep, out, 4, 0, &blocked_mask, 4), -abi::kEinval);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0, &blocked_mask, 8), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0, nullptr, 7), 0);
    const auto first_timeout = std::chrono::steady_clock::now();
    CHECK_EQ(epoll_pwait(ep, out, 4, 10), 0);
    CHECK(std::chrono::steady_clock::now() - first_timeout >=
          std::chrono::milliseconds(5));

    // Level-triggered readability repeats; levels clear after a drain.
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of("x"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK((out[0].events & abi::kEpollIn) != 0);
    CHECK_EQ(out[0].events & ~abi::kEpollIn, 0U);
    CHECK_EQ(out[0].data, 0x1122334455667788ULL);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    char byte = 0;
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'x');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of("y"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep, nullptr, 4, 0), -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'y');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);

    // Blocking wait wakes when another thread writes to the peer.
    std::thread writer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const std::uint64_t args[6] = {static_cast<std::uint64_t>(pair[1]),
                                       ptr_of("w"), 1, 0, 0, 0};
        f.layer->handle(abi::kSysWrite, args);
    });
    const auto wake_start = std::chrono::steady_clock::now();
    CHECK_EQ(epoll_pwait(ep, out, 4, 2000), 1);
    const auto wake_elapsed = std::chrono::steady_clock::now() - wake_start;
    CHECK(wake_elapsed >= std::chrono::milliseconds(5));
    CHECK(wake_elapsed < std::chrono::seconds(2));
    CHECK_EQ(out[0].data, 0x1122334455667788ULL);
    writer.join();
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'w');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);

    // A blocked wait wakes when another thread adds an already-ready fd.
    int pair_b[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_b)}),
             0);
    abi::LinuxEpollEvent writable{};
    writable.events = abi::kEpollOut;
    writable.data = 0x22;
    std::thread adder([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        const std::uint64_t args[6] = {static_cast<std::uint64_t>(ep), abi::kEpollCtlAdd,
                                       static_cast<std::uint64_t>(pair_b[0]),
                                       ptr_of(&writable), 0, 0};
        f.layer->handle(abi::kSysEpollCtl, args);
    });
    const auto add_wake_start = std::chrono::steady_clock::now();
    CHECK_EQ(epoll_pwait(ep, out, 4, 2000), 1);
    const auto add_wake_elapsed = std::chrono::steady_clock::now() - add_wake_start;
    CHECK(add_wake_elapsed >= std::chrono::milliseconds(5));
    CHECK(add_wake_elapsed < std::chrono::seconds(2));
    CHECK_EQ(out[0].data, 0x22);
    CHECK((out[0].events & abi::kEpollOut) != 0);
    adder.join();

    // maxevents limits the batch; DEL ignores the event pointer.
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_b[0], nullptr), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_b[0], nullptr), -abi::kEnoent);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlMod, pair_b[0], &writable),
             -abi::kEnoent);
    int pair_g[2] = {-1, -1};
    int pair_h[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_g)}),
             0);
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_h)}),
             0);
    abi::LinuxEpollEvent writable_g{};
    writable_g.events = abi::kEpollOut | abi::kEpollOneshot;
    writable_g.data = 0x33;
    abi::LinuxEpollEvent writable_h{};
    writable_h.events = abi::kEpollOut | abi::kEpollOneshot;
    writable_h.data = 0x44;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_g[0], &writable_g), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_h[0], &writable_h), 0);
    CHECK_EQ(epoll_pwait(ep, out, 1, 0), 1);
    const std::uint64_t first_batch = out[0].data;
    CHECK(first_batch == 0x33 || first_batch == 0x44);
    CHECK((out[0].events & abi::kEpollOut) != 0);
    CHECK_EQ(epoll_pwait(ep, out, 1, 0), 1);
    const std::uint64_t second_batch = out[0].data;
    CHECK(first_batch != second_batch);
    CHECK(second_batch == 0x33 || second_batch == 0x44);
    CHECK((out[0].events & abi::kEpollOut) != 0);
    CHECK_EQ(epoll_pwait(ep, out, 1, 0), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_g[0], nullptr), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_h[0], nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_g[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_g[1])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_h[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_h[1])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_b[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_b[1])}), 0);

    // EPOLLONESHOT disables delivery until EPOLL_CTL_MOD re-arms it.
    int pair_c[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_c)}),
             0);
    abi::LinuxEpollEvent oneshot{};
    oneshot.events = abi::kEpollIn | abi::kEpollOneshot;
    oneshot.data = 3;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_c[0], &oneshot), 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair_c[1]), ptr_of("a"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 3);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    oneshot.events = abi::kEpollIn;
    oneshot.data = 4;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlMod, pair_c[0], &oneshot), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 4);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair_c[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'a');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_c[0], nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_c[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_c[1])}), 0);

    // EPOLLET is edge-like until a wait observes the descriptor not ready
    // or EPOLL_CTL_MOD resets it.
    int pair_d[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_d)}),
             0);
    abi::LinuxEpollEvent edge{};
    edge.events = abi::kEpollIn | abi::kEpollEt;
    edge.data = 5;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_d[0], &edge), 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair_d[1]), ptr_of("a"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 5);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    edge.data = 6;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlMod, pair_d[0], &edge), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 6);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair_d[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'a');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair_d[1]), ptr_of("b"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 6);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair_d[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(byte, 'b');
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_d[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_d[1])}), 0);

    // Peer hangup, closed target pruning and a host character device.
    int pair_e[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_e)}),
             0);
    abi::LinuxEpollEvent hangup{};
    hangup.events = abi::kEpollIn;
    hangup.data = 7;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_e[0], &hangup), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_e[1])}), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK((out[0].events & abi::kEpollHup) != 0);
    CHECK_EQ(out[0].data, 7);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_e[0])}), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 0);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_e[0], nullptr), -abi::kEbadf);

#if defined(POLLRDHUP)
    // EPOLLRDHUP is reported when the peer shuts down its write side.
    int pair_r[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_r)}),
             0);
    abi::LinuxEpollEvent rdhup{};
    rdhup.events = abi::kEpollIn | abi::kEpollRdhup;
    rdhup.data = 0x44;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, pair_r[0], &rdhup), 0);
    CHECK_EQ(f.invoke(abi::kSysShutdown,
                      {static_cast<std::uint64_t>(pair_r[1]), abi::kShutWr}),
             0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK((out[0].events & abi::kEpollRdhup) != 0);
    CHECK_EQ(out[0].data, 0x44);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, pair_r[0], nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_r[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_r[1])}), 0);
#endif

    abi::LinuxEpollEvent null_event{};
    null_event.events = abi::kEpollOut;
    null_event.data = 8;
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlAdd, devnull, &null_event), 0);
    CHECK_EQ(epoll_pwait(ep, out, 4, 0), 1);
    CHECK((out[0].events & abi::kEpollOut) != 0);
    CHECK_EQ(out[0].data, 8);
    CHECK_EQ(epoll_ctl_event(ep, abi::kEpollCtlDel, devnull, nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(devnull)}), 0);

    // Closing one descriptor of a dup pair leaves the epoll instance alive.
    const int ep_dup = static_cast<int>(
        f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(ep)}));
    CHECK(ep_dup >= 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(ep)}), 0);
    int pair_f[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair_f)}),
             0);
    abi::LinuxEpollEvent dup_event{};
    dup_event.events = abi::kEpollIn;
    dup_event.data = 9;
    CHECK_EQ(epoll_ctl_event(ep_dup, abi::kEpollCtlAdd, pair_f[0], &dup_event), 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair_f[1]), ptr_of("f"), 1}),
             1);
    CHECK_EQ(epoll_pwait(ep_dup, out, 4, 0), 1);
    CHECK_EQ(out[0].data, 9);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair_f[0]), ptr_of(&byte), 1}),
             1);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_f[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair_f[1])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(ep_dup)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(ep_clo)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(ep2)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);
}

void test_unsupported() {
    Fixture f;
    CHECK_EQ(f.invoke(139, {}), -abi::kEnosys);  // rt_sigreturn
    CHECK_EQ(f.invoke(140, {}), -abi::kEnosys);  // setpriority
    CHECK_EQ(f.invoke(141, {}), -abi::kEnosys);  // getpriority
    CHECK_EQ(f.layer->unsupported_total(), 3);
    const auto counts = f.layer->unsupported_syscalls();
    CHECK(counts.find(29) == counts.end());  // ioctl is implemented
    CHECK_EQ(counts.at(139), 1);
    CHECK_EQ(counts.at(140), 1);
    CHECK_EQ(counts.at(141), 1);
    std::uint64_t args[6] = {0};
    CHECK_EQ(f.layer->handle(abi::kSysGetpid, args), ::getpid());
    CHECK_EQ(f.layer->unsupported_total(), 3);
    CHECK_EQ(f.invoke(96, {0}), ::getpid());  // no new unsupported entry
}

void test_sockets() {
    Fixture f;
    auto socket_call = [&](int domain, int type, int protocol) {
        return f.invoke(abi::kSysSocket,
                        {static_cast<std::uint64_t>(static_cast<std::int64_t>(domain)),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(type)),
                         static_cast<std::uint64_t>(static_cast<std::int64_t>(protocol))});
    };
    auto make_v4 = [](std::uint16_t port, unsigned char a, unsigned char b,
                      unsigned char c, unsigned char d) {
        std::array<unsigned char, 16> out{};
        out[0] = 2;
        out[1] = 0;
        out[2] = static_cast<unsigned char>(port >> 8);
        out[3] = static_cast<unsigned char>(port & 0xff);
        out[4] = a;
        out[5] = b;
        out[6] = c;
        out[7] = d;
        return out;
    };
    auto port_of = [](const std::array<unsigned char, 16>& address) {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(address[2]) << 8) |
                                           address[3]);
    };
    auto getsockname = [&](int fd, std::array<unsigned char, 16>& address,
                           std::uint32_t& length) {
        length = static_cast<std::uint32_t>(address.size());
        return f.invoke(abi::kSysGetsockname,
                        {static_cast<std::uint64_t>(fd), ptr_of(address.data()),
                         ptr_of(&length)});
    };
    auto bind_v4 = [&](int fd, const std::array<unsigned char, 16>& address) {
        return f.invoke(abi::kSysBind,
                        {static_cast<std::uint64_t>(fd), ptr_of(address.data()),
                         address.size()});
    };
    auto connect_v4 = [&](int fd, const std::array<unsigned char, 16>& address) {
        return f.invoke(abi::kSysConnect,
                        {static_cast<std::uint64_t>(fd), ptr_of(address.data()),
                         address.size()});
    };
    auto send_to = [&](int fd, const void* data, std::size_t size, std::uint32_t flags,
                       const void* address, std::uint32_t address_length) {
        return f.invoke(abi::kSysSendto,
                        {static_cast<std::uint64_t>(fd), ptr_of(data), size, flags,
                         ptr_of(address), address_length});
    };
    auto recv_from = [&](int fd, void* data, std::size_t size, std::uint32_t flags,
                         void* address, std::uint32_t* address_length) {
        return f.invoke(abi::kSysRecvfrom,
                        {static_cast<std::uint64_t>(fd), ptr_of(data), size, flags,
                         ptr_of(address), ptr_of(address_length)});
    };

    // Creation validation.
    CHECK_EQ(socket_call(abi::kAfUnspec, abi::kSockStream, 0), -abi::kEafnosupport);
    CHECK_EQ(socket_call(16, abi::kSockStream, 0), -abi::kEafnosupport);
    CHECK_EQ(socket_call(abi::kAfInet, abi::kSockRaw, 0), -abi::kEperm);
    CHECK_EQ(socket_call(abi::kAfInet, 0, 0), -abi::kEinval);
    CHECK_EQ(socket_call(abi::kAfInet, abi::kSockStream | 0x100, 0), -abi::kEinval);
    CHECK_EQ(socket_call(abi::kAfInet, abi::kSockStream, abi::kIpprotoUdp),
             -abi::kEprotonosupport);
    CHECK_EQ(socket_call(abi::kAfInet, abi::kSockDgram, abi::kIpprotoTcp),
             -abi::kEprotonosupport);
    CHECK_EQ(socket_call(abi::kAfUnix, abi::kSockStream, abi::kIpprotoTcp),
             -abi::kEprotonosupport);
    CHECK_EQ(socket_call(abi::kAfInet, abi::kSockStream, 99), -abi::kEprotonosupport);

    // AF_UNIX socketpair with non-blocking and close-on-exec flags.
    const int pair_flags = abi::kSockStream |
                           static_cast<int>(abi::kSockNonblock | abi::kSockCloexec);
    int pair[2] = {-1, -1};
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, static_cast<std::uint64_t>(pair_flags), 0,
                       ptr_of(pair)}),
             0);
    CHECK(pair[0] >= 0 && pair[1] >= 0 && pair[0] != pair[1]);
    CHECK_EQ(pair[0] >= 3, true);
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(pair[0]), abi::kFGetfl, 0}),
             static_cast<std::int64_t>(abi::kORdwr | abi::kONonblock));
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(pair[0]), abi::kFGetfd, 0}),
             static_cast<std::int64_t>(abi::kFdCloexec));
    const char ping[] = "ping";
    char pong[16] = {0};
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(ping), 4}),
             4);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(pong), sizeof(pong)}),
             4);
    CHECK(std::memcmp(pong, ping, 4) == 0);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(pair[1]), ptr_of(pong), sizeof(pong)}),
             -abi::kEagain);
    CHECK_EQ(send_to(pair[0], "xy", 2, 0, nullptr, 0), 2);
    CHECK_EQ(recv_from(pair[1], pong, sizeof(pong), 0, nullptr, nullptr), 2);
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(pong), 4, 0}),
             -abi::kEspipe);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(pair[0]), 0, 0}),
             -abi::kEspipe);
    abi::LinuxStat socket_stat{};
    CHECK_EQ(f.invoke(abi::kSysFstat,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(&socket_stat)}),
             0);
    CHECK_EQ(socket_stat.st_mode & abi::kSIfmt, abi::kSIfsock);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead | abi::kProtWrite, abi::kMapPrivate,
                       static_cast<std::uint64_t>(pair[0]), 0}),
             -abi::kEperm);
    CHECK_EQ(f.invoke(abi::kSysMmap,
                      {0, 4096, abi::kProtRead | abi::kProtWrite, abi::kMapShared,
                       static_cast<std::uint64_t>(pair[0]), 0}),
             -abi::kEperm);
    char link_buffer[64] = {0};
    const std::string pair_link = "/proc/self/fd/" + std::to_string(pair[0]);
    const std::int64_t link_length =
        f.invoke(abi::kSysReadlinkat,
                 {static_cast<std::uint64_t>(static_cast<std::int64_t>(abi::kAtFdcwd)),
                  ptr_of(pair_link.c_str()), ptr_of(link_buffer), sizeof(link_buffer)});
    CHECK(link_length > 9);
    CHECK(std::string(link_buffer, static_cast<std::size_t>(link_length))
              .rfind("socket:[", 0) == 0);
    const int duplicate = static_cast<int>(
        f.invoke(abi::kSysDup, {static_cast<std::uint64_t>(pair[0])}));
    CHECK(duplicate >= 0);
    CHECK_EQ(send_to(duplicate, "z", 1, 0, nullptr, 0), 1);
    CHECK_EQ(recv_from(pair[1], pong, sizeof(pong), 0, nullptr, nullptr), 1);
    CHECK_EQ(pong[0], 'z');
    CHECK_EQ(f.invoke(abi::kSysShutdown,
                      {static_cast<std::uint64_t>(pair[0]), abi::kShutWr}),
             0);
    CHECK_EQ(recv_from(pair[1], pong, sizeof(pong), 0, nullptr, nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysShutdown,
                      {static_cast<std::uint64_t>(pair[0]), 3}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(duplicate)}), 0);
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(pair[0]), 0, 0}),
             -abi::kEbadf);

    // Socketpair validation and datagram socketpair.
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfInet, abi::kSockStream, 0, ptr_of(pair)}),
             -abi::kEafnosupport);
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, 0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, abi::kIpprotoTcp, ptr_of(pair)}),
             -abi::kEprotonosupport);
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockDgram | 0x100, 0, ptr_of(pair)}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockDgram, 0, ptr_of(pair)}),
             0);
    std::array<unsigned char, 16> pair_address{};
    std::uint32_t pair_address_length = 16;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(pair_address.data()),
                       ptr_of(&pair_address_length)}),
             0);
    CHECK_EQ(pair_address_length, 2);
    CHECK_EQ(pair_address[0], abi::kAfUnix);
    pair_address_length = 16;
    CHECK_EQ(f.invoke(abi::kSysGetpeername,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of(pair_address.data()),
                       ptr_of(&pair_address_length)}),
             0);
    CHECK_EQ(pair_address_length, 2);
    CHECK_EQ(pair_address[0], abi::kAfUnix);
    CHECK_EQ(send_to(pair[0], "abc", 3, 0, nullptr, 0), 3);
    CHECK_EQ(send_to(pair[0], "def", 3, 0, nullptr, 0), 3);
    CHECK_EQ(recv_from(pair[1], pong, sizeof(pong), 0, nullptr, nullptr), 3);
    CHECK(std::memcmp(pong, "abc", 3) == 0);
    CHECK_EQ(recv_from(pair[1], pong, sizeof(pong), 0, nullptr, nullptr), 3);
    CHECK(std::memcmp(pong, "def", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);

    // MSG_MORE is accepted on sendto, and a closed peer returns EPIPE
    // without raising host SIGPIPE (signals are not delivered yet).
    CHECK_EQ(f.invoke(abi::kSysSocketpair,
                      {abi::kAfUnix, abi::kSockStream, 0, ptr_of(pair)}),
             0);
    CHECK_EQ(send_to(pair[0], "ab", 2, abi::kMsgMore, nullptr, 0), 2);
    CHECK_EQ(send_to(pair[0], "cd", 2, 0, nullptr, 0), 2);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[1])}), 0);
    CHECK_EQ(send_to(pair[0], "x", 1, 0, nullptr, 0), -abi::kEpipe);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(pair[0]), ptr_of("x"), 1}),
             -abi::kEpipe);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}), 0);

    // Non-socket descriptors and bad descriptors.
    const int devnull = static_cast<int>(
        open_at(f, abi::kAtFdcwd, "/dev/null", abi::kORdonly));
    CHECK(devnull >= 0);
    int32_t one = 1;
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(devnull), abi::kSolSocket,
                       abi::kSoReuseaddr, ptr_of(&one), 4}),
             -abi::kEnotsock);
    std::uint32_t address_length = 16;
    std::array<unsigned char, 16> address{};
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(devnull), ptr_of(address.data()),
                       ptr_of(&address_length)}),
             -abi::kEnotsock);
    CHECK_EQ(f.invoke(abi::kSysShutdown,
                      {static_cast<std::uint64_t>(devnull), abi::kShutRd}),
             -abi::kEnotsock);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(devnull)}), 0);
    CHECK_EQ(f.invoke(abi::kSysConnect, {9999, ptr_of(address.data()), 16}),
             -abi::kEbadf);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pair[0])}),
             -abi::kEbadf);

    // TCP loopback: bind, listen, connect, accept4, address exchange.
    const int server = static_cast<int>(socket_call(abi::kAfInet, abi::kSockStream, 0));
    CHECK(server >= 0);
    one = 1;
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(server), abi::kSolSocket,
                       abi::kSoReuseaddr, ptr_of(&one), 4}),
             0);
    int32_t value = 0;
    std::uint32_t value_length = 4;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(server), abi::kSolSocket,
                       abi::kSoReuseaddr, ptr_of(&value), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, 4);
    CHECK(value != 0);
    std::array<unsigned char, 16> bind_address = make_v4(0, 127, 0, 0, 1);
    CHECK_EQ(bind_v4(server, bind_address), 0);
    CHECK_EQ(f.invoke(abi::kSysListen, {static_cast<std::uint64_t>(server), 4}), 0);
    std::array<unsigned char, 16> server_address{};
    std::uint32_t server_length = 16;
    CHECK_EQ(getsockname(server, server_address, server_length), 0);
    CHECK_EQ(server_length, 16);
    CHECK_EQ(server_address[0], 2);
    CHECK_EQ(server_address[1], 0);
    CHECK_EQ(server_address[4], 127);
    CHECK_EQ(server_address[7], 1);
    CHECK(port_of(server_address) != 0);
    // Truncated getsockname still reports the full address length.
    std::array<unsigned char, 4> short_address{};
    short_address.fill(0xAA);
    std::uint32_t short_length = static_cast<std::uint32_t>(short_address.size());
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(server), ptr_of(short_address.data()),
                       ptr_of(&short_length)}),
             0);
    CHECK_EQ(short_length, 16);
    CHECK_EQ(short_address[0], 2);
    CHECK_EQ(short_address[2], server_address[2]);
    CHECK_EQ(short_address[3], server_address[3]);
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(server), 0, ptr_of(&server_length)}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(server), ptr_of(server_address.data()), 0}),
             -abi::kEfault);

    const int client = static_cast<int>(socket_call(abi::kAfInet, abi::kSockStream, 0));
    CHECK(client >= 0);
    CHECK_EQ(f.invoke(abi::kSysAccept4,
                      {static_cast<std::uint64_t>(server), 0, 0, 0x100}),
             -abi::kEinval);
    CHECK_EQ(connect_v4(client, server_address), 0);
    std::array<unsigned char, 16> client_address{};
    std::uint32_t client_length = 16;
    CHECK_EQ(getsockname(client, client_address, client_length), 0);
    CHECK_EQ(client_length, 16);
    CHECK(port_of(client_address) != 0);
    std::array<unsigned char, 16> peer_address{};
    std::uint32_t peer_length = 16;
    const int accepted = static_cast<int>(f.invoke(
        abi::kSysAccept4,
        {static_cast<std::uint64_t>(server), ptr_of(peer_address.data()),
         ptr_of(&peer_length),
         abi::kSockNonblock | abi::kSockCloexec}));
    CHECK(accepted >= 0);
    CHECK_EQ(peer_length, 16);
    CHECK_EQ(peer_address[0], 2);
    CHECK_EQ(peer_address[4], 127);
    CHECK_EQ(port_of(peer_address), port_of(client_address));
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(accepted), abi::kFGetfl, 0}),
             static_cast<std::int64_t>(abi::kORdwr | abi::kONonblock));
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(accepted), abi::kFGetfd, 0}),
             static_cast<std::int64_t>(abi::kFdCloexec));
    std::array<unsigned char, 16> peer_of_client{};
    std::uint32_t peer_of_client_length = 16;
    CHECK_EQ(f.invoke(abi::kSysGetpeername,
                      {static_cast<std::uint64_t>(client), ptr_of(peer_of_client.data()),
                       ptr_of(&peer_of_client_length)}),
             0);
    CHECK_EQ(peer_of_client_length, 16);
    CHECK_EQ(port_of(peer_of_client), port_of(server_address));
    std::uint32_t type_length = 4;
    int32_t socket_type = 0;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(accepted), abi::kSolSocket,
                       abi::kSoType, ptr_of(&socket_type), ptr_of(&type_length)}),
             0);
    CHECK_EQ(type_length, 4);
    CHECK_EQ(socket_type, abi::kSockStream);
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(accepted), abi::kSolSocket,
                       abi::kSoError, ptr_of(&socket_type), ptr_of(&type_length)}),
             0);
    CHECK_EQ(socket_type, 0);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(accepted), abi::kIpprotoTcp,
                       abi::kTcpNodelay, ptr_of(&one), 4}),
             0);
    value = 0;
    value_length = 4;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(accepted), abi::kIpprotoTcp,
                       abi::kTcpNodelay, ptr_of(&value), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, 4);
    CHECK_EQ(value, 1);

    CHECK_EQ(send_to(client, "hello", 5, 0, nullptr, 0), 5);
    CHECK_EQ(recv_from(accepted, pong, sizeof(pong), 0, nullptr, nullptr), 5);
    CHECK(std::memcmp(pong, "hello", 5) == 0);
    CHECK_EQ(send_to(accepted, "world", 5, 0, nullptr, 0), 5);
    CHECK_EQ(recv_from(client, pong, sizeof(pong), 0, nullptr, nullptr), 5);
    CHECK(std::memcmp(pong, "world", 5) == 0);
    CHECK_EQ(f.invoke(abi::kSysWrite,
                      {static_cast<std::uint64_t>(client), ptr_of("abc"), 3}),
             3);
    CHECK_EQ(f.invoke(abi::kSysRead,
                      {static_cast<std::uint64_t>(accepted), ptr_of(pong), 3}),
             3);
    CHECK(std::memcmp(pong, "abc", 3) == 0);
    CHECK_EQ(f.invoke(abi::kSysPread64,
                      {static_cast<std::uint64_t>(accepted), ptr_of(pong), 3, 0}),
             -abi::kEspipe);
    CHECK_EQ(f.invoke(abi::kSysLseek, {static_cast<std::uint64_t>(accepted), 0, 0}),
             -abi::kEspipe);
    CHECK_EQ(f.invoke(abi::kSysShutdown,
                      {static_cast<std::uint64_t>(accepted), abi::kShutWr}),
             0);
    CHECK_EQ(recv_from(client, pong, sizeof(pong), 0, nullptr, nullptr), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(accepted)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(server)}), 0);

    // Non-blocking listener and refused connection errors.
    const int listener = static_cast<int>(
        socket_call(abi::kAfInet, abi::kSockStream | static_cast<int>(abi::kSockNonblock), 0));
    CHECK(listener >= 0);
    std::array<unsigned char, 16> loopback = make_v4(0, 127, 0, 0, 1);
    CHECK_EQ(bind_v4(listener, loopback), 0);
    CHECK_EQ(f.invoke(abi::kSysListen, {static_cast<std::uint64_t>(listener), 1}), 0);
    std::array<unsigned char, 16> listener_address{};
    std::uint32_t listener_length = 16;
    CHECK_EQ(getsockname(listener, listener_address, listener_length), 0);
    std::array<unsigned char, 16> pending_peer{};
    std::uint32_t pending_length = 16;
    CHECK_EQ(f.invoke(abi::kSysAccept4,
                      {static_cast<std::uint64_t>(listener), ptr_of(pending_peer.data()),
                       ptr_of(&pending_length), 0}),
             -abi::kEagain);
    // Linux consumes a pending connection when accept4 has an address buffer
    // but a null address-length pointer and returns EFAULT.
    const int pending_client =
        static_cast<int>(socket_call(abi::kAfInet, abi::kSockStream, 0));
    CHECK(pending_client >= 0);
    CHECK_EQ(connect_v4(pending_client, listener_address), 0);
    CHECK_EQ(f.invoke(abi::kSysAccept4,
                      {static_cast<std::uint64_t>(listener), ptr_of(pending_peer.data()), 0,
                       0}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysAccept4,
                      {static_cast<std::uint64_t>(listener), 0, 0, 0}),
             -abi::kEagain);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(pending_client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(listener)}), 0);
    const int refused = static_cast<int>(socket_call(abi::kAfInet, abi::kSockStream, 0));
    CHECK(refused >= 0);
    const std::int64_t refused_result = connect_v4(refused, listener_address);
    CHECK_EQ(refused_result, -abi::kEconnrefused);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(refused)}), 0);

    // UDP loopback with source address and non-blocking switch.
    const int udp_server = static_cast<int>(socket_call(abi::kAfInet, abi::kSockDgram, 0));
    CHECK(udp_server >= 0);
    CHECK_EQ(bind_v4(udp_server, loopback), 0);
    std::array<unsigned char, 16> udp_server_address{};
    std::uint32_t udp_server_length = 16;
    CHECK_EQ(getsockname(udp_server, udp_server_address, udp_server_length), 0);
    CHECK(port_of(udp_server_address) != 0);
    const int udp_client = static_cast<int>(socket_call(abi::kAfInet, abi::kSockDgram, 0));
    CHECK(udp_client >= 0);
    CHECK_EQ(bind_v4(udp_client, loopback), 0);
    std::array<unsigned char, 16> udp_client_address{};
    std::uint32_t udp_client_length = 16;
    CHECK_EQ(getsockname(udp_client, udp_client_address, udp_client_length), 0);
    CHECK_EQ(send_to(udp_client, "datagram", 8, 0, udp_server_address.data(), 16), 8);
    std::array<unsigned char, 16> source{};
    std::uint32_t source_length = 16;
    CHECK_EQ(recv_from(udp_server, pong, sizeof(pong), 0, source.data(), &source_length),
             8);
    CHECK(std::memcmp(pong, "datagram", 8) == 0);
    CHECK_EQ(source_length, 16);
    CHECK_EQ(source[0], 2);
    CHECK_EQ(source[4], 127);
    CHECK_EQ(source[7], 1);
    CHECK_EQ(port_of(source), port_of(udp_client_address));
    // Source address truncation reports the full length.
    CHECK_EQ(send_to(udp_client, "xy", 2, 0, udp_server_address.data(), 16), 2);
    std::array<unsigned char, 4> short_source{};
    short_source.fill(0xAA);
    source_length = 4;
    CHECK_EQ(recv_from(udp_server, pong, sizeof(pong), 0, short_source.data(),
                       &source_length),
             2);
    CHECK_EQ(source_length, 16);
    CHECK_EQ(short_source[0], 2);
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(udp_server), abi::kFSetfl,
                       abi::kONonblock}),
             0);
    CHECK_EQ(f.invoke(abi::kSysFcntl,
                      {static_cast<std::uint64_t>(udp_server), abi::kFGetfl, 0}),
             static_cast<std::int64_t>(abi::kORdwr | abi::kONonblock));
    CHECK_EQ(recv_from(udp_server, pong, sizeof(pong), 0, nullptr, nullptr),
             -abi::kEagain);
    CHECK_EQ(send_to(udp_client, "z", 1, 0, udp_server_address.data(), 16), 1);
    CHECK_EQ(recv_from(udp_server, pong, sizeof(pong), abi::kMsgDontwait, nullptr, nullptr),
             1);
    // Connected datagram send/recv through sendto with no destination.
    const int udp_connected = static_cast<int>(socket_call(abi::kAfInet, abi::kSockDgram, 0));
    CHECK(udp_connected >= 0);
    CHECK_EQ(connect_v4(udp_connected, udp_server_address), 0);
    CHECK_EQ(send_to(udp_connected, "q", 1, 0, nullptr, 0), 1);
    CHECK_EQ(recv_from(udp_server, pong, sizeof(pong), 0, nullptr, nullptr), 1);
    CHECK_EQ(pong[0], 'q');
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(udp_connected)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(udp_client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(udp_server)}), 0);

    // Socket options and validation.
    const int options_fd = static_cast<int>(socket_call(abi::kAfInet, abi::kSockStream, 0));
    CHECK(options_fd >= 0);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoReuseaddr, ptr_of(&one), 8}),
             0);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoReuseaddr, ptr_of(&one), 2}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoReuseaddr, 0, 0}),
             -abi::kEinval);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoReuseaddr, 0, 4}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoType, ptr_of(&one), 4}),
             -abi::kEnoprotoopt);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket, 999,
                       ptr_of(&one), 4}),
             -abi::kEnoprotoopt);
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), 99, 1,
                       ptr_of(&one), ptr_of(&value_length)}),
             -abi::kEopnotsupp);
    value_length = 2;
    value = 0;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoType, ptr_of(&value), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, 2);
    CHECK_EQ(value & 0xff, abi::kSockStream);
    value_length = 0;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoType, 0, ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, 0);
    value_length = 4;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoType, 0, ptr_of(&value_length)}),
             -abi::kEfault);
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoType, ptr_of(&value), 0}),
             -abi::kEfault);
    struct GuestLinger {
        std::int32_t onoff;
        std::int32_t linger;
    } linger{1, 5};
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoLinger, ptr_of(&linger), sizeof(linger)}),
             0);
    GuestLinger read_linger{0, 0};
    value_length = sizeof(read_linger);
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoLinger, ptr_of(&read_linger), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, sizeof(read_linger));
    CHECK_EQ(read_linger.onoff, 1);
    CHECK_EQ(read_linger.linger, 5);
    abi::LinuxTimeval timeout{0, 100000};
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoRcvtimeo, ptr_of(&timeout), sizeof(timeout)}),
             0);
    abi::LinuxTimeval read_timeout{0, 0};
    value_length = sizeof(read_timeout);
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoRcvtimeo, ptr_of(&read_timeout), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value_length, sizeof(read_timeout));
    CHECK_EQ(read_timeout.tv_sec, 0);
    CHECK_EQ(read_timeout.tv_usec, 100000);
    abi::LinuxTimeval bad_timeout{0, 1000000};
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(options_fd), abi::kSolSocket,
                       abi::kSoRcvtimeo, ptr_of(&bad_timeout), sizeof(bad_timeout)}),
             -abi::kEdom);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(options_fd)}), 0);

    // IPv6 loopback.
    const int v6_server = static_cast<int>(socket_call(abi::kAfInet6, abi::kSockDgram, 0));
    CHECK(v6_server >= 0);
    CHECK_EQ(f.invoke(abi::kSysSetsockopt,
                      {static_cast<std::uint64_t>(v6_server), abi::kIpprotoIpv6,
                       abi::kIpv6V6only, ptr_of(&one), 4}),
             0);
    value = 0;
    value_length = 4;
    CHECK_EQ(f.invoke(abi::kSysGetsockopt,
                      {static_cast<std::uint64_t>(v6_server), abi::kIpprotoIpv6,
                       abi::kIpv6V6only, ptr_of(&value), ptr_of(&value_length)}),
             0);
    CHECK_EQ(value, 1);
    std::array<unsigned char, 28> v6_address{};
    v6_address[0] = 10;
    v6_address[1] = 0;
    v6_address[8 + 15] = 1;  // ::1
    CHECK_EQ(f.invoke(abi::kSysBind,
                      {static_cast<std::uint64_t>(v6_server), ptr_of(v6_address.data()),
                       v6_address.size()}),
             0);
    std::array<unsigned char, 28> v6_bound{};
    std::uint32_t v6_length = 28;
    CHECK_EQ(f.invoke(abi::kSysGetsockname,
                      {static_cast<std::uint64_t>(v6_server), ptr_of(v6_bound.data()),
                       ptr_of(&v6_length)}),
             0);
    CHECK_EQ(v6_length, 28);
    CHECK_EQ(v6_bound[0], 10);
    CHECK(v6_bound[2] != 0 || v6_bound[3] != 0);
    const int v6_client = static_cast<int>(socket_call(abi::kAfInet6, abi::kSockDgram, 0));
    CHECK(v6_client >= 0);
    CHECK_EQ(f.invoke(abi::kSysSendto,
                      {static_cast<std::uint64_t>(v6_client), ptr_of("v6"), 2, 0,
                       ptr_of(v6_bound.data()), 28}),
             2);
    CHECK_EQ(f.invoke(abi::kSysRecvfrom,
                      {static_cast<std::uint64_t>(v6_server), ptr_of(pong), sizeof(pong), 0,
                       0, 0}),
             2);
    CHECK(std::memcmp(pong, "v6", 2) == 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(v6_client)}), 0);
    CHECK_EQ(f.invoke(abi::kSysClose, {static_cast<std::uint64_t>(v6_server)}), 0);
}

}  // namespace

int main() {
    test_configuration();
    test_memory_wx();
    test_file_mmap_and_mremap();
    test_brk();
    test_virtual_paths();
    test_create_stat_dirs();
    test_readlinkat();
    test_pipe_nodes_links();
    test_chdir_modes_owners();
    test_truncate_fallocate_flock();
    test_sync_statfs_utimes();
    test_memfd_dup_fcntl_iovec();
    test_ioctl();
    test_time_random_process();
    test_process_identity_limits();
    test_futex();
    test_signals();
    test_signal_delivery();
    test_sockets();
    test_sendmsg_recvmsg();
    test_poll_select();
    test_epoll();
    test_unsupported();
    if (g_failures != 0) {
        std::fprintf(stderr, "%d failure(s) out of %d check(s)\n", g_failures, g_checks);
        return 1;
    }
    std::printf("all %d syscall tests passed\n", g_checks);
    return 0;
}
