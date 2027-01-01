// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cstdarg>
#include <cstdint>
#include <vector>

namespace peakarium::guest::detail {
namespace {

using EGLBoolean = std::uint32_t;
using EGLint = std::int32_t;
using EGLDisplay = void*;
using EGLConfig = void*;
using EGLSurface = void*;
using EGLContext = void*;
using EGLProc = void (*)();

constexpr EGLint kEglSuccess = 0x3000;
constexpr EGLint kEglNotInitialized = 0x3001;
constexpr EGLint kEglBadAccess = 0x3002;
constexpr EGLint kEglBadAlloc = 0x3003;
constexpr EGLint kEglBadAttribute = 0x3004;
constexpr EGLint kEglBadConfig = 0x3005;
constexpr EGLint kEglBadContext = 0x3006;
constexpr EGLint kEglBadCurrentSurface = 0x3007;
constexpr EGLint kEglBadDisplay = 0x3008;
constexpr EGLint kEglBadMatch = 0x3009;
constexpr EGLint kEglBadParameter = 0x300C;
constexpr EGLint kEglBadSurface = 0x300D;
constexpr EGLint kEglNone = 0x3038;
constexpr EGLint kEglTrue = 1;
constexpr EGLint kEglFalse = 0;
constexpr EGLint kEglWindowBit = 0x0004;
constexpr EGLint kEglOpenGlEsBit = 0x0004;
constexpr EGLint kEglOpenGlEs2Bit = 0x0004;
constexpr EGLint kEglOpenGlEs3Bit = 0x0040;
constexpr EGLint kEglBackBuffer = 0x3084;

thread_local EGLint g_egl_error = kEglSuccess;

void set_error(EGLint error) {
    if (g_egl_error == kEglSuccess) g_egl_error = error;
}

FrontState* graphics_state() {
    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr || state->host->graphics() == nullptr) {
        return nullptr;
    }
    return state;
}

bool valid_display(const FrontState* state, EGLDisplay display) {
    return state != nullptr && display == &state->display_token;
}

bool valid_config(const FrontState* state, EGLConfig config) {
    return state != nullptr && config == &state->config_token;
}

EGLDisplay pk_egl_get_display(void* display_id) {
    FrontState* state = graphics_state();
    if (state == nullptr) {
        set_error(kEglNotInitialized);
        return nullptr;
    }
    if (display_id != nullptr) {
        set_error(kEglBadDisplay);
        return nullptr;
    }
    return &state->display_token;
}

EGLBoolean pk_egl_initialize(EGLDisplay display, EGLint* major, EGLint* minor) {
    FrontState* state = graphics_state();
    if (state == nullptr) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    if (!valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (state->display_initialized) {
        if (major != nullptr) *major = state->display_major;
        if (minor != nullptr) *minor = state->display_minor;
        return kEglTrue;
    }
    int host_major = 0;
    int host_minor = 0;
    if (!state->host->graphics()->initialize_display(host_major, host_minor)) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    state->display_initialized = true;
    state->display_major = host_major;
    state->display_minor = host_minor;
    if (major != nullptr) *major = state->display_major;
    if (minor != nullptr) *minor = state->display_minor;
    return kEglTrue;
}

EGLBoolean pk_egl_terminate(EGLDisplay display) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (state->display_initialized) {
        state->host->graphics()->terminate_display();
    }
    state->display_initialized = false;
    state->current_display = nullptr;
    state->current_surface = nullptr;
    state->current_context = nullptr;
    state->surfaces.clear();
    state->contexts.clear();
    return kEglTrue;
}

EGLBoolean pk_egl_choose_config(EGLDisplay display, const EGLint* attrib_list, EGLConfig* configs,
                                EGLint config_size, EGLint* num_config) {
    (void)attrib_list;
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (!state->display_initialized) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    if (num_config == nullptr) {
        set_error(kEglBadParameter);
        return kEglFalse;
    }
    if (configs != nullptr && config_size > 0) {
        configs[0] = &state->config_token;
    }
    *num_config = 1;
    return kEglTrue;
}

EGLBoolean pk_egl_get_configs(EGLDisplay display, EGLConfig* configs, EGLint config_size,
                              EGLint* num_config) {
    return pk_egl_choose_config(display, nullptr, configs, config_size, num_config);
}

EGLBoolean pk_egl_get_config_attrib(EGLDisplay display, EGLConfig config, EGLint attribute,
                                    EGLint* value) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (!state->display_initialized) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    if (!valid_config(state, config)) {
        set_error(kEglBadConfig);
        return kEglFalse;
    }
    if (value == nullptr) {
        set_error(kEglBadParameter);
        return kEglFalse;
    }
    switch (attribute) {
        case 0x3020:  // EGL_BUFFER_SIZE
            *value = 32;
            return kEglTrue;
        case 0x3021:  // EGL_ALPHA_SIZE
        case 0x3022:  // EGL_BLUE_SIZE
        case 0x3023:  // EGL_GREEN_SIZE
        case 0x3024:  // EGL_RED_SIZE
            *value = 8;
            return kEglTrue;
        case 0x3025:  // EGL_DEPTH_SIZE
            *value = 24;
            return kEglTrue;
        case 0x3026:  // EGL_STENCIL_SIZE
            *value = 8;
            return kEglTrue;
        case 0x3027:  // EGL_CONFIG_CAVEAT
            *value = kEglNone;
            return kEglTrue;
        case 0x3028:  // EGL_CONFIG_ID
            *value = 1;
            return kEglTrue;
        case 0x3029:  // EGL_LEVEL
        case 0x302A:  // EGL_MAX_PBUFFER_HEIGHT
        case 0x302B:  // EGL_MAX_PBUFFER_PIXELS
        case 0x302C:  // EGL_MAX_PBUFFER_WIDTH
        case 0x302D:  // EGL_NATIVE_RENDERABLE
        case 0x302E:  // EGL_NATIVE_VISUAL_ID
        case 0x302F:  // EGL_NATIVE_VISUAL_TYPE
        case 0x3031:  // EGL_SAMPLES
        case 0x3032:  // EGL_SAMPLE_BUFFERS
        case 0x3034:  // EGL_TRANSPARENT_TYPE
            *value = 0;
            return kEglTrue;
        case 0x3033:  // EGL_SURFACE_TYPE
            *value = kEglWindowBit;
            return kEglTrue;
        case 0x3040:  // EGL_RENDERABLE_TYPE
        case 0x3042:  // EGL_CONFORMANT
            *value = kEglOpenGlEs2Bit | kEglOpenGlEs3Bit;
            return kEglTrue;
        default:
            set_error(kEglBadAttribute);
            return kEglFalse;
    }
}

EGLSurface pk_egl_create_window_surface(EGLDisplay display, EGLConfig config, void* win,
                                        const EGLint* attrib_list) {
    (void)win;
    (void)attrib_list;
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return nullptr;
    }
    if (!state->display_initialized) {
        set_error(kEglNotInitialized);
        return nullptr;
    }
    if (!valid_config(state, config)) {
        set_error(kEglBadConfig);
        return nullptr;
    }
    void* surface = state->host->graphics()->create_window_surface(0, 0);
    if (surface == nullptr) {
        set_error(kEglBadAlloc);
        return nullptr;
    }
    state->surfaces.insert(surface);
    return surface;
}

EGLBoolean pk_egl_destroy_surface(EGLDisplay display, EGLSurface surface) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (surface == nullptr || state->surfaces.count(surface) == 0) {
        set_error(kEglBadSurface);
        return kEglFalse;
    }
    if (state->current_surface == surface) {
        state->host->graphics()->make_current(nullptr, nullptr);
        state->current_surface = nullptr;
        state->current_context = nullptr;
    }
    state->host->graphics()->destroy_surface(surface);
    state->surfaces.erase(surface);
    return kEglTrue;
}

EGLContext pk_egl_create_context(EGLDisplay display, EGLConfig config, EGLContext share_context,
                                 const EGLint* attrib_list) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return nullptr;
    }
    if (!state->display_initialized) {
        set_error(kEglNotInitialized);
        return nullptr;
    }
    if (!valid_config(state, config)) {
        set_error(kEglBadConfig);
        return nullptr;
    }
    if (share_context != nullptr) {
        set_error(kEglBadMatch);
        return nullptr;
    }
    int version = 1;
    if (attrib_list != nullptr) {
        for (std::size_t index = 0; attrib_list[index] != kEglNone; index += 2) {
            const EGLint key = attrib_list[index];
            const EGLint value = attrib_list[index + 1];
            if (key == 0x3098) {  // EGL_CONTEXT_CLIENT_VERSION
                version = value;
            } else {
                set_error(kEglBadAttribute);
                return nullptr;
            }
        }
    }
    if (version != 2 && version != 3) {
        set_error(kEglBadConfig);
        return nullptr;
    }
    void* context = state->host->graphics()->create_context(version);
    if (context == nullptr) {
        set_error(kEglBadAlloc);
        return nullptr;
    }
    state->contexts.insert(context);
    return context;
}

EGLBoolean pk_egl_destroy_context(EGLDisplay display, EGLContext context) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (context == nullptr || state->contexts.count(context) == 0) {
        set_error(kEglBadContext);
        return kEglFalse;
    }
    if (state->current_context == context) {
        state->host->graphics()->make_current(nullptr, nullptr);
        state->current_context = nullptr;
        state->current_surface = nullptr;
    }
    state->host->graphics()->destroy_context(context);
    state->contexts.erase(context);
    return kEglTrue;
}

EGLBoolean pk_egl_make_current(EGLDisplay display, EGLSurface draw, EGLSurface read,
                               EGLContext context) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (!state->display_initialized) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    if (context == nullptr) {
        if (draw != nullptr || read != nullptr) {
            set_error(kEglBadMatch);
            return kEglFalse;
        }
        if (!state->host->graphics()->make_current(nullptr, nullptr)) {
            set_error(kEglBadCurrentSurface);
            return kEglFalse;
        }
        state->current_display = nullptr;
        state->current_surface = nullptr;
        state->current_context = nullptr;
        return kEglTrue;
    }
    if (state->contexts.count(context) == 0) {
        set_error(kEglBadContext);
        return kEglFalse;
    }
    if (draw != read || draw == nullptr || state->surfaces.count(draw) == 0) {
        set_error(kEglBadMatch);
        return kEglFalse;
    }
    if (!state->host->graphics()->make_current(draw, context)) {
        set_error(kEglBadCurrentSurface);
        return kEglFalse;
    }
    state->current_display = display;
    state->current_surface = draw;
    state->current_context = context;
    return kEglTrue;
}

EGLBoolean pk_egl_swap_buffers(EGLDisplay display, EGLSurface surface) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (surface == nullptr || state->surfaces.count(surface) == 0) {
        set_error(kEglBadSurface);
        return kEglFalse;
    }
    if (!state->host->graphics()->swap_buffers(surface)) {
        set_error(kEglBadSurface);
        return kEglFalse;
    }
    return kEglTrue;
}

EGLint pk_egl_get_error() {
    const EGLint error = g_egl_error;
    g_egl_error = kEglSuccess;
    return error;
}

const char* pk_egl_query_string(EGLDisplay display, EGLint name) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return nullptr;
    }
    switch (name) {
        case 0x3053:  // EGL_VENDOR
            return "Peakarium";
        case 0x3054:  // EGL_VERSION
            return "1.4 Peakarium v0";
        case 0x3055:  // EGL_EXTENSIONS
            return "";
        case 0x308D:  // EGL_CLIENT_APIS
            return "OpenGL_ES";
        default:
            set_error(kEglBadParameter);
            return nullptr;
    }
}

EGLBoolean pk_egl_query_surface(EGLDisplay display, EGLSurface surface, EGLint attribute,
                                EGLint* value) {
    FrontState* state = graphics_state();
    if (state == nullptr || !valid_display(state, display)) {
        set_error(kEglBadDisplay);
        return kEglFalse;
    }
    if (surface == nullptr || state->surfaces.count(surface) == 0) {
        set_error(kEglBadSurface);
        return kEglFalse;
    }
    if (value == nullptr) {
        set_error(kEglBadParameter);
        return kEglFalse;
    }
    int width = 0;
    int height = 0;
    if (!state->host->graphics()->surface_size(surface, width, height)) {
        set_error(kEglBadSurface);
        return kEglFalse;
    }
    switch (attribute) {
        case 0x3057:  // EGL_WIDTH
            *value = width;
            return kEglTrue;
        case 0x3056:  // EGL_HEIGHT
            *value = height;
            return kEglTrue;
        case 0x3086:  // EGL_RENDER_BUFFER
            *value = kEglBackBuffer;
            return kEglTrue;
        default:
            set_error(kEglBadAttribute);
            return kEglFalse;
    }
}

EGLProc pk_egl_get_proc_address(const char* name) {
    if (name == nullptr) return nullptr;
    return gl_proc_address(name);
}

EGLContext pk_egl_get_current_context() {
    FrontState* state = active_state();
    return state != nullptr ? state->current_context : nullptr;
}

EGLDisplay pk_egl_get_current_display() {
    FrontState* state = active_state();
    return state != nullptr ? state->current_display : nullptr;
}

EGLSurface pk_egl_get_current_surface(EGLint readdraw) {
    FrontState* state = active_state();
    if (state == nullptr) return nullptr;
    if (readdraw != 0x3059 && readdraw != 0x305A) {  // EGL_DRAW / EGL_READ
        set_error(kEglBadParameter);
        return nullptr;
    }
    return state->current_surface;
}

EGLBoolean pk_egl_bind_api(std::uint32_t api) {
    FrontState* state = active_state();
    if (state == nullptr) {
        set_error(kEglNotInitialized);
        return kEglFalse;
    }
    if (api != 0x30A0) {  // EGL_OPENGL_ES_API
        set_error(kEglBadParameter);
        return kEglFalse;
    }
    state->client_api = static_cast<int>(api);
    return kEglTrue;
}

std::uint32_t pk_egl_query_api() {
    FrontState* state = active_state();
    return state != nullptr ? static_cast<std::uint32_t>(state->client_api) : 0;
}

EGLBoolean pk_egl_release_thread() {
    g_egl_error = kEglSuccess;
    return kEglTrue;
}

}  // namespace

void register_egl_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"eglGetDisplay", address_of(&pk_egl_get_display)},
        {"eglInitialize", address_of(&pk_egl_initialize)},
        {"eglTerminate", address_of(&pk_egl_terminate)},
        {"eglChooseConfig", address_of(&pk_egl_choose_config)},
        {"eglGetConfigs", address_of(&pk_egl_get_configs)},
        {"eglGetConfigAttrib", address_of(&pk_egl_get_config_attrib)},
        {"eglCreateWindowSurface", address_of(&pk_egl_create_window_surface)},
        {"eglDestroySurface", address_of(&pk_egl_destroy_surface)},
        {"eglCreateContext", address_of(&pk_egl_create_context)},
        {"eglDestroyContext", address_of(&pk_egl_destroy_context)},
        {"eglMakeCurrent", address_of(&pk_egl_make_current)},
        {"eglSwapBuffers", address_of(&pk_egl_swap_buffers)},
        {"eglGetError", address_of(&pk_egl_get_error)},
        {"eglQueryString", address_of(&pk_egl_query_string)},
        {"eglQuerySurface", address_of(&pk_egl_query_surface)},
        {"eglGetProcAddress", address_of(&pk_egl_get_proc_address)},
        {"eglGetCurrentContext", address_of(&pk_egl_get_current_context)},
        {"eglGetCurrentDisplay", address_of(&pk_egl_get_current_display)},
        {"eglGetCurrentSurface", address_of(&pk_egl_get_current_surface)},
        {"eglBindAPI", address_of(&pk_egl_bind_api)},
        {"eglQueryAPI", address_of(&pk_egl_query_api)},
        {"eglReleaseThread", address_of(&pk_egl_release_thread)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

void shutdown_egl_front() {
    FrontState* state = active_state();
    if (state == nullptr) return;
    if (state->display_initialized && state->host != nullptr &&
        state->host->graphics() != nullptr) {
        state->host->graphics()->terminate_display();
    }
    state->display_initialized = false;
    state->current_display = nullptr;
    state->current_surface = nullptr;
    state->current_context = nullptr;
    state->surfaces.clear();
    state->contexts.clear();
}

}  // namespace peakarium::guest::detail
