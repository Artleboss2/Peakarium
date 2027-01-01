// SPDX-License-Identifier: GPL-2.0-or-later
#include "guest_system.hpp"

#include "internal.hpp"
#include "linux_abi.hpp"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace peakarium::guest {
namespace {

std::atomic<detail::FrontState*> g_front_state{nullptr};
std::mutex g_system_mutex;
bool g_system_created = false;

std::filesystem::path resolve_assets_root(const std::string& raw) {
    if (raw.empty()) return {};
    std::error_code ec;
    const std::filesystem::path path(raw);
    if (!std::filesystem::exists(path, ec) || ec) {
        throw std::invalid_argument("assets directory does not exist: " + raw);
    }
    if (!std::filesystem::is_directory(path, ec) || ec) {
        throw std::invalid_argument("assets directory is not a directory: " + raw);
    }
    const std::filesystem::path canonical = std::filesystem::canonical(path, ec);
    if (ec) {
        throw std::invalid_argument("assets directory cannot be resolved: " + raw);
    }
    return canonical;
}

}  // namespace

namespace detail {

FrontState* active_state() { return g_front_state.load(std::memory_order_acquire); }

void set_active_state(FrontState* state) {
    g_front_state.store(state, std::memory_order_release);
}

}  // namespace detail

struct GuestSystem::Impl {
    detail::FrontState fronts;
    syscall::SyscallLayer syscalls;
    GuestHost* host = nullptr;
    std::vector<detail::HostSymbol> symbol_list;
    std::unordered_map<std::string, std::uint64_t> symbols;
    std::vector<std::string> symbol_names;

    Impl(GuestSystemConfig config, GuestHost& host_reference)
        : syscalls(syscall::SyscallConfig{config.package_name, config.app_data_dir,
                                          config.guest_system_dir}),
          host(&host_reference) {
        fronts.host = host;
        fronts.syscalls = &syscalls;
        const std::filesystem::path assets = resolve_assets_root(config.assets_dir);
        fronts.assets_root = assets;
        fronts.has_assets = !assets.empty();

        detail::register_libc_front(symbol_list);
        detail::register_log_front(symbol_list);
        detail::register_assets_front(symbol_list);
        detail::register_egl_front(symbol_list);
        detail::register_gles_front(symbol_list);
        detail::register_aaudio_front(symbol_list);
        detail::register_opensl_front(symbol_list);

        symbol_names.reserve(symbol_list.size());
        for (const auto& [name, address] : symbol_list) {
            if (!symbols.emplace(name, static_cast<std::uint64_t>(
                                           reinterpret_cast<std::uintptr_t>(address)))
                     .second) {
                throw std::logic_error("guest system: duplicate host symbol '" + name + "'");
            }
            symbol_names.push_back(name);
        }
        std::sort(symbol_names.begin(), symbol_names.end());
        symbol_names.erase(std::unique(symbol_names.begin(), symbol_names.end()),
                           symbol_names.end());
    }

    ~Impl() {
        detail::shutdown_assets_front();
        detail::shutdown_aaudio_front();
        detail::shutdown_opensl_front();
        detail::shutdown_egl_front();
    }
};

extern "C" {

__attribute__((used)) std::int64_t peakarium_guest_syscall_entry(std::uint64_t number,
                                                                 std::uint64_t a0,
                                                                 std::uint64_t a1,
                                                                 std::uint64_t a2,
                                                                 std::uint64_t a3,
                                                                 std::uint64_t a4,
                                                                 std::uint64_t a5) {
    detail::FrontState* state = detail::active_state();
    if (state == nullptr || state->syscalls == nullptr) {
        return -static_cast<std::int64_t>(syscall::linux_abi::kEnosys);
    }
    const std::uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
    return state->syscalls->handle(number, args);
}

#if defined(__aarch64__)
// The converter emits `blr` to this veneer with the Linux syscall ABI in
// x8/x0..x5. Linux preserves every register except x0 (the result), so the
// veneer saves the volatile GPRs and the full NEON register file around the
// C++ entry, plus NZCV. x18 is reserved by the Darwin ABI and is not touched.
// The frame is 672 bytes: GPRs/NZCV at 0..159, q0..q31 at 160..671.
void peakarium_guest_syscall_veneer();
#define PEAKARIUM_GUEST_SAVE_VECTOR_REGS()                                   \
    "  stp q0, q1, [sp, #160]\n"                                              \
    "  stp q2, q3, [sp, #192]\n"                                              \
    "  stp q4, q5, [sp, #224]\n"                                              \
    "  stp q6, q7, [sp, #256]\n"                                              \
    "  stp q8, q9, [sp, #288]\n"                                              \
    "  stp q10, q11, [sp, #320]\n"                                            \
    "  stp q12, q13, [sp, #352]\n"                                            \
    "  stp q14, q15, [sp, #384]\n"                                            \
    "  stp q16, q17, [sp, #416]\n"                                            \
    "  stp q18, q19, [sp, #448]\n"                                            \
    "  stp q20, q21, [sp, #480]\n"                                            \
    "  stp q22, q23, [sp, #512]\n"                                            \
    "  stp q24, q25, [sp, #544]\n"                                            \
    "  stp q26, q27, [sp, #576]\n"                                            \
    "  stp q28, q29, [sp, #608]\n"                                            \
    "  stp q30, q31, [sp, #640]\n"
#define PEAKARIUM_GUEST_RESTORE_VECTOR_REGS()                                \
    "  ldp q0, q1, [sp, #160]\n"                                              \
    "  ldp q2, q3, [sp, #192]\n"                                              \
    "  ldp q4, q5, [sp, #224]\n"                                              \
    "  ldp q6, q7, [sp, #256]\n"                                              \
    "  ldp q8, q9, [sp, #288]\n"                                              \
    "  ldp q10, q11, [sp, #320]\n"                                            \
    "  ldp q12, q13, [sp, #352]\n"                                            \
    "  ldp q14, q15, [sp, #384]\n"                                            \
    "  ldp q16, q17, [sp, #416]\n"                                            \
    "  ldp q18, q19, [sp, #448]\n"                                            \
    "  ldp q20, q21, [sp, #480]\n"                                            \
    "  ldp q22, q23, [sp, #512]\n"                                            \
    "  ldp q24, q25, [sp, #544]\n"                                            \
    "  ldp q26, q27, [sp, #576]\n"                                            \
    "  ldp q28, q29, [sp, #608]\n"                                            \
    "  ldp q30, q31, [sp, #640]\n"
#define PEAKARIUM_GUEST_SAVE_GPRS()                                          \
    "  stp x29, x30, [sp, #0]\n"                                              \
    "  stp x1, x2, [sp, #16]\n"                                               \
    "  stp x3, x4, [sp, #32]\n"                                               \
    "  stp x5, x6, [sp, #48]\n"                                               \
    "  stp x7, x8, [sp, #64]\n"                                               \
    "  stp x9, x10, [sp, #80]\n"                                              \
    "  stp x11, x12, [sp, #96]\n"                                             \
    "  stp x13, x14, [sp, #112]\n"                                            \
    "  stp x15, x16, [sp, #128]\n"                                            \
    "  str x17, [sp, #144]\n"                                                 \
    "  mrs x17, nzcv\n"                                                       \
    "  str x17, [sp, #152]\n"
#define PEAKARIUM_GUEST_RESTORE_GPRS()                                       \
    "  ldr x16, [sp, #152]\n"                                                 \
    "  msr nzcv, x16\n"                                                       \
    "  ldp x1, x2, [sp, #16]\n"                                               \
    "  ldp x3, x4, [sp, #32]\n"                                               \
    "  ldp x5, x6, [sp, #48]\n"                                               \
    "  ldp x7, x8, [sp, #64]\n"                                               \
    "  ldp x9, x10, [sp, #80]\n"                                              \
    "  ldp x11, x12, [sp, #96]\n"                                             \
    "  ldp x13, x14, [sp, #112]\n"                                            \
    "  ldp x15, x16, [sp, #128]\n"                                            \
    "  ldr x17, [sp, #144]\n"
#if defined(__APPLE__)
__asm__(
    ".text\n"
    ".private_extern _peakarium_guest_syscall_veneer\n"
    ".global _peakarium_guest_syscall_veneer\n"
    "_peakarium_guest_syscall_veneer:\n"
    "  sub sp, sp, #672\n"
    PEAKARIUM_GUEST_SAVE_GPRS()
    PEAKARIUM_GUEST_SAVE_VECTOR_REGS()
    "  mov x6, x5\n"
    "  mov x5, x4\n"
    "  mov x4, x3\n"
    "  mov x3, x2\n"
    "  mov x2, x1\n"
    "  mov x1, x0\n"
    "  mov x0, x8\n"
    "  bl _peakarium_guest_syscall_entry\n"
    PEAKARIUM_GUEST_RESTORE_GPRS()
    PEAKARIUM_GUEST_RESTORE_VECTOR_REGS()
    "  ldp x29, x30, [sp, #0]\n"
    "  add sp, sp, #672\n"
    "  ret\n");
#else
__asm__(
    ".text\n"
    ".global peakarium_guest_syscall_veneer\n"
    ".type peakarium_guest_syscall_veneer, %function\n"
    "peakarium_guest_syscall_veneer:\n"
    "  sub sp, sp, #672\n"
    PEAKARIUM_GUEST_SAVE_GPRS()
    PEAKARIUM_GUEST_SAVE_VECTOR_REGS()
    "  mov x6, x5\n"
    "  mov x5, x4\n"
    "  mov x4, x3\n"
    "  mov x3, x2\n"
    "  mov x2, x1\n"
    "  mov x1, x0\n"
    "  mov x0, x8\n"
    "  bl peakarium_guest_syscall_entry\n"
    PEAKARIUM_GUEST_RESTORE_GPRS()
    PEAKARIUM_GUEST_RESTORE_VECTOR_REGS()
    "  ldp x29, x30, [sp, #0]\n"
    "  add sp, sp, #672\n"
    "  ret\n");
#endif
#undef PEAKARIUM_GUEST_SAVE_VECTOR_REGS
#undef PEAKARIUM_GUEST_RESTORE_VECTOR_REGS
#undef PEAKARIUM_GUEST_SAVE_GPRS
#undef PEAKARIUM_GUEST_RESTORE_GPRS
#endif

}  // extern "C"

GuestSystem::GuestSystem(GuestSystemConfig config, GuestHost& host) {
    std::lock_guard<std::mutex> lock(g_system_mutex);
    if (g_system_created) {
        throw std::logic_error("guest system: one GuestSystem per process is supported");
    }
    g_system_created = true;
    try {
        impl_ = std::make_unique<Impl>(std::move(config), host);
    } catch (...) {
        g_system_created = false;
        throw;
    }
    detail::set_active_state(&impl_->fronts);
}

GuestSystem::~GuestSystem() {
    // Let the shutdown hooks reach the host through the active front state,
    // then detach it.
    impl_.reset();
    detail::set_active_state(nullptr);
    std::lock_guard<std::mutex> lock(g_system_mutex);
    g_system_created = false;
}

syscall::SyscallLayer& GuestSystem::syscalls() { return impl_->syscalls; }

const syscall::SyscallLayer& GuestSystem::syscalls() const { return impl_->syscalls; }

std::int64_t GuestSystem::dispatch_syscall(std::uint64_t number,
                                           const std::uint64_t args[6]) {
    return impl_->syscalls.handle(number, args);
}

std::vector<std::string> GuestSystem::host_libraries() {
    return {
        "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so", "libaaudio.so",
        "libandroid.so", "libc.so",      "libdl.so",       "libEGL.so",
        "liblog.so",     "libm.so",
    };
}

std::uint64_t GuestSystem::syscall_helper_address() {
#if defined(__aarch64__)
    return static_cast<std::uint64_t>(
        reinterpret_cast<std::uintptr_t>(&peakarium_guest_syscall_veneer));
#else
    // Non-AArch64 hosts cannot execute guest code; the entry is still a
    // non-zero address for loader tests and diagnostics.
    return static_cast<std::uint64_t>(
        reinterpret_cast<std::uintptr_t>(&peakarium_guest_syscall_entry));
#endif
}

std::optional<std::uint64_t> GuestSystem::resolve_host_symbol(const std::string& name,
                                                              const std::string& version,
                                                              const std::string& requester) const {
    (void)version;
    (void)requester;
    const auto it = impl_->symbols.find(name);
    if (it == impl_->symbols.end()) return std::nullopt;
    return it->second;
}

std::vector<std::string> GuestSystem::supported_symbols() const {
    return impl_->symbol_names;
}

loader::LoadOptions GuestSystem::load_options() const {
    loader::LoadOptions options;
    options.syscall_helper = syscall_helper_address();
    options.host_libraries = host_libraries();
    options.host_resolver = [this](const std::string& name, const std::string& version,
                                   const std::string& requester)
        -> std::optional<std::uint64_t> {
        return resolve_host_symbol(name, version, requester);
    };
    return options;
}

loader::LoadGroup GuestSystem::load_group(std::vector<loader::ContainerInput> inputs) const {
    return loader::LoadGroup(std::move(inputs), load_options());
}

}  // namespace peakarium::guest
