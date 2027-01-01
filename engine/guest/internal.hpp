// SPDX-License-Identifier: GPL-2.0-or-later
// Private shared state for the Guest System v0 fronts.
#pragma once

#include "guest_system.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace peakarium::guest::detail {

using HostSymbol = std::pair<std::string, void*>;
using Proc = void (*)();

struct FrontState {
    GuestHost* host = nullptr;
    syscall::SyscallLayer* syscalls = nullptr;

    std::filesystem::path assets_root;
    bool has_assets = false;

    // EGL display/context bookkeeping. The pointer values are opaque tokens
    // for the guest; the host streams/contexts stay in the host.
    int display_token = 0;
    int config_token = 0;
    bool display_initialized = false;
    int display_major = 0;
    int display_minor = 0;
    void* current_display = nullptr;
    void* current_surface = nullptr;
    void* current_context = nullptr;
    std::unordered_set<void*> surfaces;
    std::unordered_set<void*> contexts;
    int client_api = 0x30A0;  // EGL_OPENGL_ES_API
};

FrontState* active_state();
void set_active_state(FrontState* state);

template <typename Fn>
void* address_of(Fn fn) {
    static_assert(sizeof(Fn) == sizeof(void*), "function pointer size mismatch");
    return reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(fn));
}

void register_libc_front(std::vector<HostSymbol>& out);
void register_log_front(std::vector<HostSymbol>& out);
void register_assets_front(std::vector<HostSymbol>& out);
void register_egl_front(std::vector<HostSymbol>& out);
void register_gles_front(std::vector<HostSymbol>& out);
void register_aaudio_front(std::vector<HostSymbol>& out);
void register_opensl_front(std::vector<HostSymbol>& out);

void shutdown_assets_front();
void shutdown_egl_front();
void shutdown_aaudio_front();
void shutdown_opensl_front();

// Looks up a GLES function for eglGetProcAddress; returns null when absent.
Proc gl_proc_address(const char* name);

}  // namespace peakarium::guest::detail
