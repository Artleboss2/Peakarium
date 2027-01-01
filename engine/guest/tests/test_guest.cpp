// SPDX-License-Identifier: GPL-2.0-or-later
// Tests for the Peakarium Guest System v0 core: host-backed fronts, syscall
// dispatch and loader integration.

#include "guest_system.hpp"
#include "linux_abi.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using namespace peakarium::guest;

int g_checks = 0;
int g_failures = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(expr)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

#define CHECK_EQ(actual, expected)                                               \
    do {                                                                         \
        ++g_checks;                                                              \
        const auto check_actual = (actual);                                      \
        const auto check_expected = (expected);                                  \
        if (!(check_actual == check_expected)) {                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s\n", __FILE__, __LINE__,   \
                         #actual, #expected);                                    \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

const GuestSystem* g_system_for_tests = nullptr;

template <typename Fn>
Fn resolve_required(const std::string& name) {
    const auto address = g_system_for_tests->resolve_host_symbol(name, "", "");
    CHECK(address.has_value());
    if (!address.has_value()) return nullptr;
    return reinterpret_cast<Fn>(static_cast<std::uintptr_t>(*address));
}

struct TemporaryDirs {
    std::filesystem::path root;
    std::filesystem::path data;
    std::filesystem::path system_dir;
    std::filesystem::path assets;

    TemporaryDirs() {
        const auto base = std::filesystem::temp_directory_path();
        for (int attempt = 0; attempt < 100; ++attempt) {
            root = base / ("peakarium_guest_test_" + std::to_string(::getpid()) + "_" +
                           std::to_string(attempt));
            std::error_code ec;
            if (std::filesystem::create_directories(root, ec) && !ec) break;
        }
        data = root / "data";
        system_dir = root / "system";
        assets = root / "assets";
        std::filesystem::create_directories(data);
        std::filesystem::create_directories(system_dir);
        std::filesystem::create_directories(assets / "sub");
        write_file(assets / "texture.txt", "PEAKARIUM-ASSET");
        write_file(assets / "sub" / "config.bin", std::string("\x01\x02\x03\x04", 4));
    }

    ~TemporaryDirs() {
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }

    static void write_file(const std::filesystem::path& path, const std::string& content) {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        stream.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
};

struct MockGraphics : GraphicsHost {
    struct Surface {
        int width = 0;
        int height = 0;
    };

    bool initialized = false;
    int initialize_calls = 0;
    int terminate_calls = 0;
    int swap_calls = 0;
    int make_current_calls = 0;
    int viewport_x = 0, viewport_y = 0, viewport_width = 0, viewport_height = 0;
    float clear_r = 0.0f, clear_g = 0.0f, clear_b = 0.0f, clear_a = 0.0f;
    std::uint32_t clear_mask = 0;
    std::vector<std::uint32_t> enabled_caps;
    std::vector<std::uint32_t> disabled_caps;
    int draw_calls = 0;
    std::uint32_t draw_mode = 0;
    int draw_first = 0;
    int draw_count = 0;
    int buffer_data_calls = 0;
    std::int64_t last_buffer_size = 0;
    std::uint32_t last_bound_buffer = 0;
    bool fail_compile = false;
    bool fail_link = false;
    std::uint32_t last_error = 0;
    void* current_surface = nullptr;
    void* current_context = nullptr;
    int last_context_version = 0;
    std::unordered_map<void*, Surface> surfaces;
    std::unordered_set<void*> contexts;
    std::unordered_map<std::uint32_t, std::uint32_t> shader_types;
    std::unordered_map<std::uint32_t, std::string> shader_sources;
    std::unordered_map<std::uint32_t, std::string> shader_logs;
    std::unordered_map<std::uint32_t, bool> shader_compiled;
    std::unordered_map<std::uint32_t, std::string> program_logs;
    std::unordered_map<std::uint32_t, bool> program_linked;
    std::unordered_map<std::uint32_t, std::uint32_t> next_shader_id;
    std::unordered_map<std::uint32_t, std::uint32_t> next_program_id;
    std::unordered_set<std::uint32_t> deleted_shaders;
    std::unordered_set<std::uint32_t> deleted_programs;
    std::vector<std::string> bound_attribs;
    std::vector<std::uint32_t> generated_buffers;
    int next_token = 0;

    void* token() {
        ++next_token;
        return reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x10000 + next_token * 0x40));
    }

    bool initialize_display(int& major, int& minor) override {
        initialized = true;
        ++initialize_calls;
        major = 1;
        minor = 5;
        return true;
    }
    void terminate_display() override {
        initialized = false;
        ++terminate_calls;
        surfaces.clear();
        contexts.clear();
        current_surface = nullptr;
        current_context = nullptr;
    }
    void* create_window_surface(int width, int height) override {
        void* handle = token();
        surfaces[handle] = Surface{width, height};
        return handle;
    }
    void destroy_surface(void* surface) override { surfaces.erase(surface); }
    bool surface_size(void* surface, int& width, int& height) override {
        const auto it = surfaces.find(surface);
        if (it == surfaces.end()) return false;
        width = it->second.width;
        height = it->second.height;
        return true;
    }
    bool swap_buffers(void* surface) override {
        if (surfaces.find(surface) == surfaces.end()) return false;
        ++swap_calls;
        return true;
    }
    void* create_context(int client_version) override {
        void* handle = token();
        contexts.insert(handle);
        last_context_version = client_version;
        return handle;
    }
    void destroy_context(void* context) override { contexts.erase(context); }
    bool make_current(void* surface, void* context) override {
        ++make_current_calls;
        current_surface = surface;
        current_context = context;
        return true;
    }
    void viewport(int x, int y, int width, int height) override {
        viewport_x = x;
        viewport_y = y;
        viewport_width = width;
        viewport_height = height;
    }
    void clear_color(float red, float green, float blue, float alpha) override {
        clear_r = red;
        clear_g = green;
        clear_b = blue;
        clear_a = alpha;
    }
    void clear(std::uint32_t mask) override { clear_mask = mask; }
    void enable(std::uint32_t cap) override { enabled_caps.push_back(cap); }
    void disable(std::uint32_t cap) override { disabled_caps.push_back(cap); }
    void finish() override {}
    void flush() override {}
    bool get_integer(std::uint32_t pname, int* value) override {
        if (pname == 0x0D33) {  // GL_MAX_TEXTURE_SIZE
            *value = 4096;
            return true;
        }
        if (pname == 0x0D3A) {  // GL_MAX_VIEWPORT_DIMS (first value only in v0)
            *value = 8192;
            return true;
        }
        return false;
    }
    std::uint32_t create_shader(std::uint32_t type) override {
        auto& next = next_shader_id[type];
        if (next == 0) next = type == 0x8B31 ? 1 : 2;
        const std::uint32_t id = next++;
        shader_types[id] = type;
        return id;
    }
    void delete_shader(std::uint32_t shader) override { deleted_shaders.insert(shader); }
    void shader_source(std::uint32_t shader, const std::string& source) override {
        shader_sources[shader] = source;
    }
    bool compile_shader(std::uint32_t shader) override {
        if (fail_compile || shader_types.find(shader) == shader_types.end()) {
            shader_compiled[shader] = false;
            shader_logs[shader] = fail_compile ? "compile failed" : "unknown shader";
            return false;
        }
        shader_compiled[shader] = true;
        shader_logs[shader] = "";
        return true;
    }
    bool get_shader_iv(std::uint32_t shader, std::uint32_t pname, int* value) override {
        if (pname == 0x8B81) {  // GL_COMPILE_STATUS
            *value = shader_compiled[shader] ? 1 : 0;
            return true;
        }
        if (pname == 0x8B4F) {  // GL_SHADER_TYPE
            const auto it = shader_types.find(shader);
            if (it == shader_types.end()) return false;
            *value = static_cast<int>(it->second);
            return true;
        }
        return false;
    }
    std::string shader_info_log(std::uint32_t shader) override {
        const auto it = shader_logs.find(shader);
        return it == shader_logs.end() ? std::string() : it->second;
    }
    std::uint32_t create_program() override {
        const std::uint32_t id = next_program_id[0] + 1;
        next_program_id[0] = id;
        return id;
    }
    void delete_program(std::uint32_t program) override { deleted_programs.insert(program); }
    void attach_shader(std::uint32_t, std::uint32_t) override {}
    void detach_shader(std::uint32_t, std::uint32_t) override {}
    void bind_attrib_location(std::uint32_t program, std::uint32_t index,
                              const std::string& name) override {
        bound_attribs.push_back(std::to_string(program) + ":" + std::to_string(index) + ":" + name);
    }
    bool link_program(std::uint32_t program) override {
        if (fail_link || program == 0) {
            program_linked[program] = false;
            program_logs[program] = "link failed";
            return false;
        }
        program_linked[program] = true;
        program_logs[program] = "";
        return true;
    }
    bool get_program_iv(std::uint32_t program, std::uint32_t pname, int* value) override {
        if (pname == 0x8B82) {  // GL_LINK_STATUS
            *value = program_linked[program] ? 1 : 0;
            return true;
        }
        if (pname == 0x8B86 || pname == 0x8B89) {  // ACTIVE_ATTRIBUTES / ACTIVE_UNIFORMS
            *value = 0;
            return true;
        }
        return false;
    }
    std::string program_info_log(std::uint32_t program) override {
        const auto it = program_logs.find(program);
        return it == program_logs.end() ? std::string() : it->second;
    }
    void use_program(std::uint32_t) override {}
    int get_attrib_location(std::uint32_t, const std::string& name) override {
        return name == "aPos" ? 0 : -1;
    }
    int get_uniform_location(std::uint32_t, const std::string& name) override {
        return name == "uColor" ? 1 : -1;
    }
    void enable_vertex_attrib_array(std::uint32_t) override {}
    void disable_vertex_attrib_array(std::uint32_t) override {}
    void vertex_attrib_pointer(std::uint32_t, int, std::uint32_t, bool, int, const void*) override {}
    void draw_arrays(std::uint32_t mode, int first, int count) override {
        ++draw_calls;
        draw_mode = mode;
        draw_first = first;
        draw_count = count;
    }
    void gen_buffers(int n, std::uint32_t* buffers) override {
        for (int i = 0; i < n; ++i) {
            const std::uint32_t id = static_cast<std::uint32_t>(generated_buffers.size() + 1);
            generated_buffers.push_back(id);
            buffers[i] = id;
        }
    }
    void delete_buffers(int, const std::uint32_t*) override {}
    void bind_buffer(std::uint32_t, std::uint32_t buffer) override { last_bound_buffer = buffer; }
    void buffer_data(std::uint32_t, std::int64_t size, const void*, std::uint32_t) override {
        ++buffer_data_calls;
        last_buffer_size = size;
    }
    void uniform1i(int, int) override {}
    void uniform1f(int, float) override {}
    void uniform4f(int, float, float, float, float) override {}
    void uniform_matrix4fv(int, int, bool, const float*) override {}
    std::uint32_t last_gl_error() const override { return last_error; }
};

struct MockAudio : AudioHost {
    struct Stream {
        int sample_rate = 0;
        int channels = 0;
        int format = 0;
        std::string state = "open";
        std::vector<std::uint8_t> bytes;
        std::int64_t frames_written = 0;
    };

    std::unordered_map<void*, std::unique_ptr<Stream>> streams;
    int open_count = 0;
    int close_count = 0;
    int start_count = 0;
    int pause_count = 0;
    int stop_count = 0;
    int flush_count = 0;
    int write_calls = 0;
    int last_rate = 0;
    int last_channels = 0;
    int last_format = 0;
    std::int64_t total_frames = 0;

    void* open_output(int sample_rate, int channel_count, int format) override {
        if (sample_rate <= 0 || channel_count < 1 || channel_count > 8 ||
            (format != kAudioFormatPcmI16 && format != kAudioFormatPcmFloat)) {
            return nullptr;
        }
        auto stream = std::make_unique<Stream>();
        stream->sample_rate = sample_rate;
        stream->channels = channel_count;
        stream->format = format;
        void* handle = stream.get();
        streams[handle] = std::move(stream);
        ++open_count;
        last_rate = sample_rate;
        last_channels = channel_count;
        last_format = format;
        return handle;
    }
    void close(void* handle) override {
        const auto it = streams.find(handle);
        if (it == streams.end()) return;
        it->second->state = "closed";
        streams.erase(it);
        ++close_count;
    }
    bool start(void* handle) override {
        const auto it = streams.find(handle);
        if (it == streams.end()) return false;
        it->second->state = "playing";
        ++start_count;
        return true;
    }
    bool pause(void* handle) override {
        const auto it = streams.find(handle);
        if (it == streams.end()) return false;
        it->second->state = "paused";
        ++pause_count;
        return true;
    }
    bool flush(void* handle) override {
        const auto it = streams.find(handle);
        if (it == streams.end()) return false;
        ++flush_count;
        return true;
    }
    bool stop(void* handle) override {
        const auto it = streams.find(handle);
        if (it == streams.end()) return false;
        it->second->state = "stopped";
        ++stop_count;
        return true;
    }
    std::int32_t write(void* handle, const void* data, std::int32_t frames) override {
        const auto it = streams.find(handle);
        if (it == streams.end() || frames < 0) return -1;
        Stream& stream = *it->second;
        const std::size_t sample_bytes = stream.format == kAudioFormatPcmFloat ? 4 : 2;
        const std::size_t bytes = static_cast<std::size_t>(frames) *
                                  static_cast<std::size_t>(stream.channels) * sample_bytes;
        if (data != nullptr && bytes != 0) {
            const auto* raw = static_cast<const std::uint8_t*>(data);
            stream.bytes.insert(stream.bytes.end(), raw, raw + bytes);
        }
        stream.frames_written += frames;
        total_frames += frames;
        ++write_calls;
        return frames;
    }
};

struct MockHost : GuestHost {
    MockGraphics graphics_impl;
    MockAudio audio_impl;
    bool enable_graphics = true;
    bool enable_audio = true;
    struct LogEntry {
        int priority;
        std::string tag;
        std::string message;
    };
    std::vector<LogEntry> logs;

    void log(int priority, const char* tag, const char* message) override {
        logs.push_back(LogEntry{priority, tag != nullptr ? tag : "",
                                message != nullptr ? message : ""});
    }
    GraphicsHost* graphics() override { return enable_graphics ? &graphics_impl : nullptr; }
    AudioHost* audio() override { return enable_audio ? &audio_impl : nullptr; }
};

GuestSystemConfig make_config(const TemporaryDirs& dirs, bool with_assets = true) {
    GuestSystemConfig config;
    config.package_name = "com.example.probe";
    config.app_data_dir = dirs.data.string();
    config.guest_system_dir = dirs.system_dir.string();
    config.assets_dir = with_assets ? dirs.assets.string() : std::string();
    return config;
}

// ---------------------------------------------------------------------------
// Lifecycle and symbol table
// ---------------------------------------------------------------------------

void test_lifecycle_and_symbols() {
    TemporaryDirs dirs;
    MockHost host;
    {
        GuestSystem system(make_config(dirs), host);
        const auto symbols = system.supported_symbols();
        CHECK(std::is_sorted(symbols.begin(), symbols.end()));
        CHECK(std::adjacent_find(symbols.begin(), symbols.end()) == symbols.end());
        for (const char* name :
             {"malloc", "free", "memcpy", "sinf", "__errno", "__android_log_print",
              "AAssetManager_open", "AAsset_read", "eglInitialize", "eglGetProcAddress",
              "glDrawArrays", "glUniformMatrix4fv", "AAudio_createStreamBuilder",
              "AAudioStream_write", "slCreateEngine", "SL_IID_ENGINE", "SL_IID_PLAY"}) {
            CHECK(system.resolve_host_symbol(name, "", "").has_value());
        }
        CHECK(!system.resolve_host_symbol("definitely_missing_symbol", "", "").has_value());
        const auto libraries = GuestSystem::host_libraries();
        CHECK(std::find(libraries.begin(), libraries.end(), "libGLESv2.so") != libraries.end());
        CHECK(std::find(libraries.begin(), libraries.end(), "libaaudio.so") != libraries.end());
        CHECK(std::find(libraries.begin(), libraries.end(), "libOpenSLES.so") != libraries.end());
        CHECK(std::find(libraries.begin(), libraries.end(), "libandroid.so") != libraries.end());
        CHECK(std::find(libraries.begin(), libraries.end(), "liblog.so") != libraries.end());
        CHECK(GuestSystem::syscall_helper_address() != 0);
        bool threw = false;
        try {
            GuestSystem second(make_config(dirs), host);
            (void)second;
        } catch (const std::logic_error&) {
            threw = true;
        }
        CHECK(threw);
    }
    {
        // The singleton slot is released when the system is destroyed.
        GuestSystem system(make_config(dirs, false), host);
        CHECK(system.resolve_host_symbol("malloc", "", "").has_value());
    }
}

// ---------------------------------------------------------------------------
// Syscall dispatch
// ---------------------------------------------------------------------------

void test_syscall_dispatch() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    const std::uint64_t getpid_args[6] = {};
    const std::int64_t pid =
        system.dispatch_syscall(peakarium::syscall::linux_abi::kSysGetpid, getpid_args);
    CHECK(pid > 0);
    CHECK_EQ(pid, static_cast<std::int64_t>(::getpid()));
    const std::uint64_t bogus_args[6] = {};
    CHECK_EQ(system.dispatch_syscall(9999, bogus_args),
             -static_cast<std::int64_t>(peakarium::syscall::linux_abi::kEnosys));
    CHECK(system.syscalls().unsupported_total() >= 1);
}

// ---------------------------------------------------------------------------
// libc / libm and liblog fronts
// ---------------------------------------------------------------------------

void test_libc_and_log() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto malloc_fn = resolve_required<void* (*)(std::size_t)>("malloc");
    auto free_fn = resolve_required<void (*)(void*)>("free");
    auto memcpy_fn = resolve_required<void* (*)(void*, const void*, std::size_t)>("memcpy");
    auto strlen_fn = resolve_required<std::size_t (*)(const char*)>("strlen");
    auto sinf_fn = resolve_required<float (*)(float)>("sinf");
    auto sqrtf_fn = resolve_required<float (*)(float)>("sqrtf");
    auto errno_fn = resolve_required<int* (*)()>("__errno");

    void* memory = malloc_fn(16);
    CHECK(memory != nullptr);
    CHECK_EQ(memcpy_fn(memory, "peakarium", 10), memory);
    CHECK(std::string(static_cast<const char*>(memory)) == "peakarium");
    CHECK_EQ(strlen_fn("peakarium"), static_cast<std::size_t>(9));
    free_fn(memory);
    CHECK(std::fabs(sinf_fn(0.0f)) < 1e-6f);
    CHECK(std::fabs(sqrtf_fn(9.0f) - 3.0f) < 1e-6f);
    int* errno_ptr = errno_fn();
    CHECK(errno_ptr != nullptr);
    *errno_ptr = 42;
    CHECK_EQ(*errno_fn(), 42);

    auto log_print_fn =
        resolve_required<int (*)(int, const char*, const char*, ...)>("__android_log_print");
    CHECK_EQ(log_print_fn(5, "probe", "hello %d %s", 42, "world"), 14);
    CHECK_EQ(host.logs.size(), static_cast<std::size_t>(1));
    if (!host.logs.empty()) {
        CHECK_EQ(host.logs[0].priority, 5);
        CHECK(host.logs[0].tag == "probe");
        CHECK(host.logs[0].message == "hello 42 world");
    }
    auto log_write_fn = resolve_required<int (*)(int, const char*, const char*)>(
        "__android_log_write");
    CHECK_EQ(log_write_fn(6, "raw", "line"), 4);
    CHECK_EQ(host.logs.back().message, "line");
}

// ---------------------------------------------------------------------------
// Assets front
// ---------------------------------------------------------------------------

void test_assets() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto manager_from_java =
        resolve_required<void* (*)(void*, void*)>("AAssetManager_fromJava");
    auto manager_open =
        resolve_required<void* (*)(void*, const char*, int)>("AAssetManager_open");
    auto asset_read =
        resolve_required<std::int32_t (*)(void*, void*, std::size_t)>("AAsset_read");
    auto asset_seek = resolve_required<std::int64_t (*)(void*, std::int64_t, int)>("AAsset_seek");
    auto asset_length = resolve_required<std::int64_t (*)(void*)>("AAsset_getLength");
    auto asset_remaining =
        resolve_required<std::int64_t (*)(void*)>("AAsset_getRemainingLength");
    auto asset_buffer = resolve_required<const void* (*)(void*)>("AAsset_getBuffer");
    auto asset_is_allocated = resolve_required<int (*)(void*)>("AAsset_isAllocated");
    auto asset_close = resolve_required<void (*)(void*)>("AAsset_close");

    void* manager = manager_from_java(nullptr, nullptr);
    CHECK(manager != nullptr);
    CHECK(manager_open(nullptr, "texture.txt", 0) == nullptr);
    void* missing = manager_open(manager, "does-not-exist.txt", 0);
    CHECK(missing == nullptr);
    void* traversal = manager_open(manager, "../texture.txt", 0);
    CHECK(traversal == nullptr);
    void* absolute = manager_open(manager, "/etc/passwd", 0);
    CHECK(absolute == nullptr);

    void* handle = manager_open(manager, "texture.txt", 3);
    CHECK(handle != nullptr);
    if (handle != nullptr) {
        CHECK_EQ(asset_length(handle), static_cast<std::int64_t>(15));
        CHECK_EQ(asset_remaining(handle), static_cast<std::int64_t>(15));
        CHECK_EQ(asset_is_allocated(handle), 1);
        const void* buffer = asset_buffer(handle);
        CHECK(buffer != nullptr);
        if (buffer != nullptr) {
            CHECK(std::memcmp(buffer, "PEAKARIUM-ASSET", 15) == 0);
        }
        char chunk[6] = {};
        CHECK_EQ(asset_read(handle, chunk, 5), 5);
        CHECK(std::memcmp(chunk, "PEAKA", 5) == 0);
        CHECK_EQ(asset_remaining(handle), static_cast<std::int64_t>(10));
        CHECK_EQ(asset_seek(handle, 0, 0), static_cast<std::int64_t>(0));
        CHECK_EQ(asset_seek(handle, 2, 1), static_cast<std::int64_t>(2));
        CHECK_EQ(asset_seek(handle, -1, 2), static_cast<std::int64_t>(14));
        CHECK_EQ(asset_read(handle, chunk, 4), 1);
        CHECK_EQ(chunk[0], 'T');
        CHECK_EQ(asset_seek(handle, 100, 0), static_cast<std::int64_t>(-1));
        CHECK_EQ(asset_seek(handle, -1, 0), static_cast<std::int64_t>(-1));
        asset_close(handle);
        CHECK_EQ(asset_read(handle, chunk, 1), -1);
        CHECK_EQ(asset_is_allocated(handle), 0);
    }
    void* nested = manager_open(manager, "sub/config.bin", 0);
    CHECK(nested != nullptr);
    if (nested != nullptr) {
        CHECK_EQ(asset_length(nested), static_cast<std::int64_t>(4));
        asset_close(nested);
    }
}

// ---------------------------------------------------------------------------
// EGL / GLES2 front
// ---------------------------------------------------------------------------

using EGLBoolean = std::uint32_t;
using EGLint = std::int32_t;
using EGLDisplay = void*;
using EGLConfig = void*;
using EGLSurface = void*;
using EGLContext = void*;
using EGLProc = void (*)();

void test_egl_gles_triangle() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto egl_get_display = resolve_required<EGLDisplay (*)(void*)>("eglGetDisplay");
    auto egl_initialize =
        resolve_required<EGLBoolean (*)(EGLDisplay, EGLint*, EGLint*)>("eglInitialize");
    auto egl_choose_config = resolve_required<EGLBoolean (*)(
        EGLDisplay, const EGLint*, EGLConfig*, EGLint, EGLint*)>("eglChooseConfig");
    auto egl_create_surface = resolve_required<EGLSurface (*)(
        EGLDisplay, EGLConfig, void*, const EGLint*)>("eglCreateWindowSurface");
    auto egl_destroy_surface =
        resolve_required<EGLBoolean (*)(EGLDisplay, EGLSurface)>("eglDestroySurface");
    auto egl_create_context = resolve_required<EGLContext (*)(
        EGLDisplay, EGLConfig, EGLContext, const EGLint*)>("eglCreateContext");
    auto egl_destroy_context =
        resolve_required<EGLBoolean (*)(EGLDisplay, EGLContext)>("eglDestroyContext");
    auto egl_make_current = resolve_required<EGLBoolean (*)(
        EGLDisplay, EGLSurface, EGLSurface, EGLContext)>("eglMakeCurrent");
    auto egl_swap_buffers =
        resolve_required<EGLBoolean (*)(EGLDisplay, EGLSurface)>("eglSwapBuffers");
    auto egl_get_error = resolve_required<EGLint (*)()>("eglGetError");
    auto egl_get_proc = resolve_required<EGLProc (*)(const char*)>("eglGetProcAddress");
    auto egl_query_string =
        resolve_required<const char* (*)(EGLDisplay, EGLint)>("eglQueryString");
    auto egl_query_surface = resolve_required<EGLBoolean (*)(
        EGLDisplay, EGLSurface, EGLint, EGLint*)>("eglQuerySurface");
    auto egl_get_current_context = resolve_required<EGLContext (*)()>("eglGetCurrentContext");
    auto egl_get_current_surface =
        resolve_required<EGLSurface (*)(EGLint)>("eglGetCurrentSurface");
    auto egl_terminate = resolve_required<EGLBoolean (*)(EGLDisplay)>("eglTerminate");

    EGLDisplay display = egl_get_display(nullptr);
    CHECK(display != nullptr);
    EGLint major = 0;
    EGLint minor = 0;
    CHECK_EQ(egl_initialize(display, &major, &minor), 1u);
    CHECK_EQ(major, 1);
    CHECK_EQ(minor, 5);
    CHECK(host.graphics_impl.initialized);
    EGLint config_count = 0;
    EGLConfig config = nullptr;
    CHECK_EQ(egl_choose_config(display, nullptr, &config, 1, &config_count), 1u);
    CHECK_EQ(config_count, 1);
    CHECK(config != nullptr);
    EGLSurface surface = egl_create_surface(display, config, nullptr, nullptr);
    CHECK(surface != nullptr);
    const EGLint context_attribs[] = {0x3098, 2, 0x3038};
    EGLContext context = egl_create_context(display, config, nullptr, context_attribs);
    CHECK(context != nullptr);
    CHECK_EQ(host.graphics_impl.last_context_version, 2);
    CHECK_EQ(egl_make_current(display, surface, surface, context), 1u);
    CHECK(host.graphics_impl.current_surface == surface);
    CHECK(host.graphics_impl.current_context == context);
    CHECK(egl_get_current_context() == context);
    CHECK(egl_get_current_surface(0x3059) == surface);
    CHECK(std::string(egl_query_string(display, 0x3054)).find("Peakarium") !=
          std::string::npos);
    EGLint width = 0;
    EGLint height = 0;
    CHECK_EQ(egl_query_surface(display, surface, 0x3057, &width), 1u);
    CHECK_EQ(egl_query_surface(display, surface, 0x3056, &height), 1u);
    CHECK_EQ(width, 0);
    CHECK_EQ(height, 0);
    CHECK_EQ(egl_get_error(), 0x3000);  // EGL_SUCCESS

    // Bad make-current arguments must fail cleanly.
    CHECK_EQ(egl_make_current(display, surface, nullptr, context), 0u);
    CHECK_EQ(egl_get_error(), 0x3009);  // EGL_BAD_MATCH
    CHECK_EQ(egl_make_current(display, surface, surface, nullptr), 0u);
    CHECK_EQ(egl_get_error(), 0x3009);

    // eglGetProcAddress and the direct table must expose the GLES2 subset.
    CHECK(egl_get_proc("glDrawArrays") != nullptr);
    CHECK(egl_get_proc("glUniformMatrix4fv") != nullptr);
    CHECK(egl_get_proc("glNotARealFunction") == nullptr);

    using GLenum = std::uint32_t;
    using GLuint = std::uint32_t;
    using GLint = std::int32_t;
    using GLsizei = std::int32_t;
    using GLfloat = float;
    using GLboolean = std::uint8_t;
    auto gl_get_string = resolve_required<const char* (*)(GLenum)>("glGetString");
    auto gl_get_integer = resolve_required<void (*)(GLenum, GLint*)>("glGetIntegerv");
    auto gl_get_error = resolve_required<GLenum (*)()>("glGetError");
    auto gl_viewport = resolve_required<void (*)(GLint, GLint, GLsizei, GLsizei)>("glViewport");
    auto gl_clear_color =
        resolve_required<void (*)(GLfloat, GLfloat, GLfloat, GLfloat)>("glClearColor");
    auto gl_clear = resolve_required<void (*)(std::uint32_t)>("glClear");
    auto gl_create_shader = resolve_required<GLuint (*)(GLenum)>("glCreateShader");
    auto gl_shader_source = resolve_required<void (*)(
        GLuint, GLsizei, const char* const*, const GLint*)>("glShaderSource");
    auto gl_compile_shader = resolve_required<void (*)(GLuint)>("glCompileShader");
    auto gl_get_shader_iv =
        resolve_required<void (*)(GLuint, GLenum, GLint*)>("glGetShaderiv");
    auto gl_get_shader_log =
        resolve_required<void (*)(GLuint, GLsizei, GLsizei*, char*)>("glGetShaderInfoLog");
    auto gl_create_program = resolve_required<GLuint (*)()>("glCreateProgram");
    auto gl_attach_shader = resolve_required<void (*)(GLuint, GLuint)>("glAttachShader");
    auto gl_bind_attrib =
        resolve_required<void (*)(GLuint, GLuint, const char*)>("glBindAttribLocation");
    auto gl_link_program = resolve_required<void (*)(GLuint)>("glLinkProgram");
    auto gl_get_program_iv =
        resolve_required<void (*)(GLuint, GLenum, GLint*)>("glGetProgramiv");
    auto gl_use_program = resolve_required<void (*)(GLuint)>("glUseProgram");
    auto gl_get_attrib =
        resolve_required<GLint (*)(GLuint, const char*)>("glGetAttribLocation");
    auto gl_get_uniform =
        resolve_required<GLint (*)(GLuint, const char*)>("glGetUniformLocation");
    auto gl_gen_buffers = resolve_required<void (*)(GLsizei, GLuint*)>("glGenBuffers");
    auto gl_bind_buffer = resolve_required<void (*)(GLenum, GLuint)>("glBindBuffer");
    auto gl_buffer_data =
        resolve_required<void (*)(GLenum, std::intptr_t, const void*, GLenum)>("glBufferData");
    auto gl_enable_attrib =
        resolve_required<void (*)(GLuint)>("glEnableVertexAttribArray");
    auto gl_vertex_attrib = resolve_required<void (*)(
        GLuint, GLint, GLenum, GLboolean, GLsizei, const void*)>("glVertexAttribPointer");
    auto gl_draw_arrays = resolve_required<void (*)(GLenum, GLint, GLsizei)>("glDrawArrays");
    auto gl_uniform_matrix = resolve_required<void (*)(
        GLint, GLsizei, GLboolean, const GLfloat*)>("glUniformMatrix4fv");
    auto gl_finish = resolve_required<void (*)()>("glFinish");
    auto gl_get_proc = resolve_required<EGLProc (*)(const char*)>("eglGetProcAddress");
    CHECK(gl_get_proc != nullptr);
    auto proc_draw = egl_get_proc("glDrawArrays");
    CHECK(proc_draw == reinterpret_cast<EGLProc>(gl_draw_arrays));

    CHECK(std::string(gl_get_string(0x1F02)).find("OpenGL ES") != std::string::npos);
    GLint max_texture = 0;
    gl_get_integer(0x0D33, &max_texture);
    CHECK_EQ(max_texture, 4096);
    gl_viewport(0, 0, 1920, 1080);
    gl_clear_color(0.25f, 0.5f, 0.75f, 1.0f);
    gl_clear(0x00004000);  // GL_COLOR_BUFFER_BIT

    const GLuint vertex_shader = gl_create_shader(0x8B31);
    const GLuint fragment_shader = gl_create_shader(0x8B30);
    CHECK(vertex_shader != 0 && fragment_shader != 0);
    CHECK(vertex_shader != fragment_shader);
    const char* vertex_parts[] = {"attribute vec2 aPos;\n", "void main(){gl_Position=vec4(aPos,0.0,1.0);}"};
    const GLint vertex_lengths[] = {21, -1};
    gl_shader_source(vertex_shader, 2, vertex_parts, vertex_lengths);
    CHECK(host.graphics_impl.shader_sources[vertex_shader] ==
          "attribute vec2 aPos;\nvoid main(){gl_Position=vec4(aPos,0.0,1.0);}");
    const char* fragment_parts[] = {
        "precision mediump float;\nuniform vec4 uColor;\nvoid main(){gl_FragColor=uColor;}"};
    gl_shader_source(fragment_shader, 1, fragment_parts, nullptr);
    gl_compile_shader(vertex_shader);
    gl_compile_shader(fragment_shader);
    GLint compiled = 0;
    gl_get_shader_iv(vertex_shader, 0x8B81, &compiled);
    CHECK_EQ(compiled, 1);
    GLint shader_type = 0;
    gl_get_shader_iv(vertex_shader, 0x8B4F, &shader_type);
    CHECK_EQ(shader_type, 0x8B31);
    CHECK(host.graphics_impl.shader_compiled[vertex_shader]);
    CHECK(host.graphics_impl.shader_compiled[fragment_shader]);

    const GLuint program = gl_create_program();
    CHECK(program != 0);
    gl_attach_shader(program, vertex_shader);
    gl_attach_shader(program, fragment_shader);
    gl_bind_attrib(program, 0, "aPos");
    gl_link_program(program);
    GLint linked = 0;
    gl_get_program_iv(program, 0x8B82, &linked);
    CHECK_EQ(linked, 1);
    CHECK_EQ(host.graphics_impl.bound_attribs.size(), static_cast<std::size_t>(1));
    gl_use_program(program);
    CHECK_EQ(gl_get_attrib(program, "aPos"), 0);
    CHECK_EQ(gl_get_attrib(program, "missing"), -1);
    const GLint color_location = gl_get_uniform(program, "uColor");
    CHECK_EQ(color_location, 1);
    const GLfloat identity[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
    gl_uniform_matrix(color_location, 1, 0, identity);
    CHECK_EQ(host.graphics_impl.last_gl_error(), 0u);

    const GLfloat vertices[] = {-0.5f, -0.5f, 0.5f, -0.5f, 0.0f, 0.5f};
    GLuint buffer = 0;
    gl_gen_buffers(1, &buffer);
    CHECK_EQ(buffer, 1u);
    gl_bind_buffer(0x8892, buffer);  // GL_ARRAY_BUFFER
    gl_buffer_data(0x8892, static_cast<std::intptr_t>(sizeof vertices), vertices, 0x88E4);
    CHECK_EQ(host.graphics_impl.buffer_data_calls, 1);
    CHECK_EQ(host.graphics_impl.last_buffer_size,
             static_cast<std::int64_t>(sizeof vertices));
    gl_enable_attrib(0);
    gl_vertex_attrib(0, 2, 0x1406, 0, 0, nullptr);
    gl_draw_arrays(0x0004, 0, 3);  // GL_TRIANGLES
    gl_finish();
    CHECK_EQ(host.graphics_impl.draw_calls, 1);
    CHECK_EQ(host.graphics_impl.draw_mode, 0x0004u);
    CHECK_EQ(host.graphics_impl.draw_count, 3);
    CHECK_EQ(host.graphics_impl.viewport_width, 1920);
    CHECK_EQ(host.graphics_impl.viewport_height, 1080);
    CHECK(std::fabs(host.graphics_impl.clear_r - 0.25f) < 1e-6f);
    CHECK_EQ(host.graphics_impl.clear_mask, 0x4000u);
    CHECK_EQ(egl_swap_buffers(display, surface), 1u);
    CHECK_EQ(host.graphics_impl.swap_calls, 1);
    CHECK_EQ(egl_get_error(), 0x3000);  // EGL_SUCCESS

    // Compile failure path returns status 0 and the info log.
    host.graphics_impl.fail_compile = true;
    const GLuint bad_shader = gl_create_shader(0x8B30);
    gl_shader_source(bad_shader, 1, fragment_parts, nullptr);
    gl_compile_shader(bad_shader);
    GLint bad_compiled = 1;
    gl_get_shader_iv(bad_shader, 0x8B81, &bad_compiled);
    CHECK_EQ(bad_compiled, 0);
    char log_buffer[32] = {};
    GLsizei log_length = 0;
    gl_get_shader_log(bad_shader, sizeof log_buffer, &log_length, log_buffer);
    CHECK(std::string(log_buffer) == "compile failed");
    CHECK_EQ(log_length, static_cast<GLsizei>(14));
    host.graphics_impl.fail_compile = false;

    // GL calls without a current context fail with GL_INVALID_OPERATION.
    CHECK_EQ(egl_make_current(display, nullptr, nullptr, nullptr), 1u);
    CHECK(egl_get_current_context() == nullptr);
    gl_clear(0x4000);
    CHECK_EQ(gl_get_error(), 0x0502u);
    CHECK_EQ(gl_get_error(), 0u);

    // Processor-style error checks.
    CHECK_EQ(egl_make_current(display, surface, surface, context), 1u);
    CHECK_EQ(egl_destroy_context(display, context), 1u);
    CHECK(egl_get_current_context() == nullptr);
    CHECK_EQ(egl_destroy_surface(display, surface), 1u);
    CHECK_EQ(egl_destroy_surface(display, surface), 0u);
    CHECK_EQ(egl_get_error(), 0x300D);  // EGL_BAD_SURFACE
    CHECK_EQ(egl_terminate(display), 1u);
    CHECK(host.graphics_impl.terminate_calls >= 1);
}

// ---------------------------------------------------------------------------
// AAudio front
// ---------------------------------------------------------------------------

void test_aaudio() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto create_builder =
        resolve_required<std::int32_t (*)(void**)>("AAudio_createStreamBuilder");
    auto delete_builder = resolve_required<std::int32_t (*)(void*)>("AAudioStreamBuilder_delete");
    auto set_rate = resolve_required<void (*)(void*, std::int32_t)>(
        "AAudioStreamBuilder_setSampleRate");
    auto set_channels = resolve_required<void (*)(void*, std::int32_t)>(
        "AAudioStreamBuilder_setChannelCount");
    auto set_format =
        resolve_required<void (*)(void*, std::int32_t)>("AAudioStreamBuilder_setFormat");
    auto set_capacity = resolve_required<void (*)(void*, std::int32_t)>(
        "AAudioStreamBuilder_setBufferCapacityInFrames");
    auto set_performance = resolve_required<void (*)(void*, std::int32_t)>(
        "AAudioStreamBuilder_setPerformanceMode");
    auto set_direction =
        resolve_required<void (*)(void*, std::int32_t)>("AAudioStreamBuilder_setDirection");
    auto set_sharing =
        resolve_required<void (*)(void*, std::int32_t)>("AAudioStreamBuilder_setSharingMode");
    auto set_data_callback = resolve_required<void (*)(void*, void*, void*)>(
        "AAudioStreamBuilder_setDataCallback");
    auto set_privacy = resolve_required<void (*)(void*, std::uint8_t)>(
        "AAudioStreamBuilder_setPrivacySensitive");
    auto set_frames_callback = resolve_required<void (*)(void*, std::int32_t)>(
        "AAudioStreamBuilder_setFramesPerDataCallback");
    auto get_frames_callback = resolve_required<std::int32_t (*)(void*)>(
        "AAudioStream_getFramesPerDataCallback");
    auto open_stream =
        resolve_required<std::int32_t (*)(void*, void**)>("AAudioStreamBuilder_openStream");
    auto request_start = resolve_required<std::int32_t (*)(void*)>("AAudioStream_requestStart");
    auto request_pause = resolve_required<std::int32_t (*)(void*)>("AAudioStream_requestPause");
    auto request_stop = resolve_required<std::int32_t (*)(void*)>("AAudioStream_requestStop");
    auto request_flush = resolve_required<std::int32_t (*)(void*)>("AAudioStream_requestFlush");
    auto stream_close = resolve_required<std::int32_t (*)(void*)>("AAudioStream_close");
    auto stream_write = resolve_required<std::int32_t (*)(
        void*, const void*, std::int32_t, std::int64_t)>("AAudioStream_write");
    auto get_state = resolve_required<std::int32_t (*)(void*)>("AAudioStream_getState");
    auto get_rate = resolve_required<std::int32_t (*)(void*)>("AAudioStream_getSampleRate");
    auto get_channels =
        resolve_required<std::int32_t (*)(void*)>("AAudioStream_getChannelCount");
    auto get_format = resolve_required<std::int32_t (*)(void*)>("AAudioStream_getFormat");
    auto get_capacity = resolve_required<std::int32_t (*)(void*)>(
        "AAudioStream_getBufferCapacityInFrames");
    auto get_burst =
        resolve_required<std::int32_t (*)(void*)>("AAudioStream_getFramesPerBurst");
    auto get_performance =
        resolve_required<std::int32_t (*)(void*)>("AAudioStream_getPerformanceMode");
    auto get_sharing =
        resolve_required<std::int32_t (*)(void*)>("AAudioStream_getSharingMode");
    auto get_direction =
        resolve_required<std::int32_t (*)(void*)>("AAudioStream_getDirection");
    auto get_written =
        resolve_required<std::int64_t (*)(void*)>("AAudioStream_getFramesWritten");
    auto get_timestamp = resolve_required<std::int32_t (*)(
        void*, std::int32_t, std::int64_t*, std::int64_t*)>("AAudioStream_getTimestamp");
    auto wait_state = resolve_required<std::int32_t (*)(
        void*, std::int32_t, std::int32_t*, std::int64_t)>("AAudioStream_waitForStateChange");
    auto convert_result =
        resolve_required<const char* (*)(std::int32_t)>("AAudio_convertResultToText");
    auto convert_state =
        resolve_required<const char* (*)(std::int32_t)>("AAudio_convertStreamStateToText");

    constexpr std::int32_t kOk = 0;
    constexpr std::int32_t kIllegal = -898;
    constexpr std::int32_t kInvalidState = -895;
    constexpr std::int32_t kInvalidHandle = -892;
    constexpr std::int32_t kUnimplemented = -890;
    constexpr std::int32_t kInvalidFormat = -883;

    void* builder = nullptr;
    CHECK_EQ(create_builder(&builder), kOk);
    CHECK(builder != nullptr);
    set_rate(builder, 44100);
    set_channels(builder, 2);
    set_format(builder, 2);  // PCM_FLOAT
    set_capacity(builder, 512);
    set_performance(builder, 12);  // LOW_LATENCY
    set_direction(builder, 0);     // OUTPUT
    set_sharing(builder, 1);       // SHARED
    set_privacy(builder, 1);
    set_privacy(builder, 0);
    set_frames_callback(builder, 128);
    void* stream = nullptr;
    CHECK_EQ(open_stream(builder, &stream), kOk);
    CHECK(stream != nullptr);
    CHECK_EQ(delete_builder(builder), kOk);

    CHECK_EQ(get_rate(stream), 44100);
    CHECK_EQ(get_channels(stream), 2);
    CHECK_EQ(get_format(stream), 2);
    CHECK_EQ(get_capacity(stream), 512);
    CHECK_EQ(get_burst(stream), 256);
    CHECK_EQ(get_performance(stream), 12);
    CHECK_EQ(get_sharing(stream), 1);
    CHECK_EQ(get_direction(stream), 0);
    CHECK_EQ(get_frames_callback(stream), 128);
    CHECK_EQ(get_state(stream), 2);  // OPEN
    CHECK_EQ(host.audio_impl.last_rate, 44100);
    CHECK_EQ(host.audio_impl.last_channels, 2);
    CHECK_EQ(host.audio_impl.last_format, kAudioFormatPcmFloat);

    std::vector<float> samples(256 * 2, 0.25f);
    CHECK_EQ(stream_write(stream, samples.data(), 256, 0), kInvalidState);
    CHECK_EQ(request_pause(stream), kInvalidState);
    CHECK_EQ(request_stop(stream), kInvalidState);
    CHECK_EQ(request_start(stream), kOk);
    CHECK_EQ(get_state(stream), 4);  // STARTED
    CHECK_EQ(host.audio_impl.start_count, 1);
    CHECK_EQ(stream_write(stream, samples.data(), 256, 0), 256);
    CHECK_EQ(host.audio_impl.write_calls, 1);
    CHECK_EQ(host.audio_impl.total_frames, static_cast<std::int64_t>(256));
    CHECK_EQ(get_written(stream), static_cast<std::int64_t>(256));

    std::int64_t frame_position = 0;
    std::int64_t time_ns = 0;
    CHECK_EQ(get_timestamp(stream, 1, &frame_position, &time_ns), kOk);
    CHECK_EQ(frame_position, static_cast<std::int64_t>(256));
    CHECK(time_ns > 0);

    CHECK_EQ(request_pause(stream), kOk);
    CHECK_EQ(get_state(stream), 6);  // PAUSED
    CHECK_EQ(host.audio_impl.pause_count, 1);
    CHECK_EQ(stream_write(stream, samples.data(), 1, 0), kInvalidState);
    CHECK_EQ(request_flush(stream), kOk);
    CHECK_EQ(get_state(stream), 8);  // FLUSHED
    CHECK_EQ(host.audio_impl.flush_count, 1);
    CHECK_EQ(get_written(stream), static_cast<std::int64_t>(0));
    CHECK_EQ(request_start(stream), kOk);
    CHECK_EQ(get_state(stream), 4);
    CHECK_EQ(stream_write(stream, samples.data(), 64, 1000000), 64);
    CHECK_EQ(request_stop(stream), kOk);
    CHECK_EQ(get_state(stream), 10);  // STOPPED
    CHECK_EQ(host.audio_impl.stop_count, 1);
    CHECK_EQ(request_stop(stream), kOk);
    CHECK_EQ(request_start(stream), kOk);
    CHECK_EQ(get_state(stream), 4);

    std::int32_t next = 0;
    CHECK_EQ(wait_state(stream, 4, &next, 0), kOk);
    CHECK_EQ(next, 4);
    CHECK_EQ(stream_close(stream), kOk);
    CHECK_EQ(host.audio_impl.close_count, 1);
    CHECK_EQ(stream_write(stream, samples.data(), 1, 0), kInvalidHandle);
    CHECK_EQ(stream_close(stream), kInvalidHandle);
    CHECK_EQ(request_start(stream), kInvalidHandle);

    // Invalid formats and input streams are refused at open time.
    builder = nullptr;
    CHECK_EQ(create_builder(&builder), kOk);
    set_format(builder, 99);
    stream = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1));
    CHECK_EQ(open_stream(builder, &stream), kInvalidFormat);
    CHECK(stream == nullptr);
    set_format(builder, 1);
    set_direction(builder, 1);  // INPUT
    CHECK_EQ(open_stream(builder, &stream), kUnimplemented);
    set_direction(builder, 0);
    set_data_callback(builder, reinterpret_cast<void*>(0x1234), nullptr);
    CHECK_EQ(open_stream(builder, &stream), kUnimplemented);
    set_rate(builder, -5);
    set_data_callback(builder, nullptr, nullptr);
    CHECK_EQ(open_stream(builder, &stream), kIllegal);
    CHECK_EQ(delete_builder(builder), kOk);
    CHECK_EQ(delete_builder(builder), kInvalidHandle);
    CHECK_EQ(delete_builder(nullptr), kInvalidHandle);
    CHECK_EQ(create_builder(nullptr), -886);  // AAUDIO_ERROR_NULL
    CHECK(std::string(convert_result(kOk)) == "AAUDIO_OK");
    CHECK(std::string(convert_result(kInvalidState)) == "AAUDIO_ERROR_INVALID_STATE");
    CHECK(std::string(convert_state(4)) == "AAUDIO_STREAM_STATE_STARTED");
    CHECK(std::string(convert_state(6)) == "AAUDIO_STREAM_STATE_PAUSED");
}

// ---------------------------------------------------------------------------
// OpenSL ES front
// ---------------------------------------------------------------------------

using SLresult = std::uint32_t;
using SLboolean = std::uint8_t;

struct TestObjectVtable {
    SLresult (*Realize)(void*, SLboolean);
    SLresult (*Resume)(void*, SLboolean);
    SLresult (*GetState)(void*, std::uint32_t*);
    SLresult (*GetInterface)(void*, const void*, void**);
    SLresult (*Destroy)(void*);
};

struct TestPlayVtable {
    SLresult (*SetPlayState)(void*, std::uint32_t);
    SLresult (*GetPlayState)(void*, std::uint32_t*);
    SLresult (*GetPosition)(void*, std::uint32_t*);
    SLresult (*GetDuration)(void*, std::uint32_t*);
};

struct TestBufferQueueVtable {
    SLresult (*Enqueue)(void*, const void*, std::uint32_t);
    SLresult (*Clear)(void*);
    SLresult (*GetState)(void*, void*);
    SLresult (*RegisterCallback)(void*, void*, void*);
};

struct TestEngineVtable {
    SLresult (*CreateLEDDevice)(void*, void*, std::uint32_t, std::uint32_t, const void*, const void*);
    SLresult (*CreateVibraDevice)(void*, void*, std::uint32_t, std::uint32_t, const void*, const void*);
    SLresult (*CreateAudioPlayer)(void*, void*, const void*, const void*, std::uint32_t,
                                  const void*, const void*);
    SLresult (*CreateAudioRecorder)(void*, void*, const void*, const void*, std::uint32_t,
                                    const void*, const void*);
    SLresult (*CreateMidiPlayer)(void*, void*, const void*, const void*, const void*, const void*,
                                 const void*, std::uint32_t, const void*, const void*);
    SLresult (*CreateListener)(void*, void*, std::uint32_t, const void*, const void*);
    SLresult (*Create3DGroup)(void*, void*, std::uint32_t, const void*, const void*);
    SLresult (*CreateOutputMix)(void*, void*, std::uint32_t, const void*, const void*);
    SLresult (*CreateMetadataExtractor)(void*, void*, const void*, std::uint32_t, const void*,
                                        const void*);
    SLresult (*CreateExtensionObject)(void*, void*, void*, std::uint32_t, std::uint32_t,
                                      const void*, const void*);
    SLresult (*QueryNumSupportedInterfaces)(void*, std::uint32_t, std::uint32_t*);
    SLresult (*QuerySupportedInterfaces)(void*, std::uint32_t, std::uint32_t, void**);
    SLresult (*QueryNumSupportedExtensions)(void*, std::uint32_t*);
    SLresult (*QuerySupportedExtension)(void*, std::uint32_t, char*, std::int16_t*);
    SLresult (*IsExtensionSupported)(void*, const char*, SLboolean*);
};

struct TestDataLocatorAndroidSimpleBufferQueue {
    std::uint32_t locator_type;
    std::uint32_t num_buffers;
};

struct TestDataFormatPcm {
    std::uint32_t format_type;
    std::uint32_t num_channels;
    std::uint32_t samples_per_sec;
    std::uint32_t bits_per_sample;
    std::uint32_t container_size;
    std::uint32_t channel_mask;
    std::uint32_t endianness;
};

struct TestDataSource {
    void* locator;
    void* format;
};

struct TestDataLocatorOutputMix {
    std::uint32_t locator_type;
    void* output_mix;
};

struct TestDataSink {
    void* locator;
    void* format;
};

template <typename Vtable>
const Vtable* read_vtable(const void* self) {
    return *reinterpret_cast<const Vtable* const*>(self);
}

void test_opensl() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto sl_create_engine = resolve_required<SLresult (*)(
        void**, std::uint32_t, const void*, std::uint32_t, const void*, const void*)>(
        "slCreateEngine");
    const auto engine_iid_address = system.resolve_host_symbol("SL_IID_ENGINE", "", "");
    const auto play_iid_address = system.resolve_host_symbol("SL_IID_PLAY", "", "");
    const auto bq_iid_address =
        system.resolve_host_symbol("SL_IID_ANDROIDSIMPLEBUFFERQUEUE", "", "");
    CHECK(engine_iid_address.has_value() && play_iid_address.has_value() &&
          bq_iid_address.has_value());
    if (!engine_iid_address || !play_iid_address || !bq_iid_address) return;
    auto load_iid = [](std::uint64_t address) {
        return *reinterpret_cast<const void* const*>(static_cast<std::uintptr_t>(address));
    };
    const void* engine_iid = load_iid(*engine_iid_address);
    const void* play_iid = load_iid(*play_iid_address);
    const void* bq_iid = load_iid(*bq_iid_address);
    CHECK(engine_iid != nullptr && play_iid != nullptr && bq_iid != nullptr);
    CHECK(engine_iid != play_iid && play_iid != bq_iid);

    constexpr SLresult kSuccess = 0;
    constexpr SLresult kPrecondition = 1;
    constexpr SLresult kParameter = 2;
    constexpr SLresult kUnsupported = 12;

    void* engine = nullptr;
    CHECK_EQ(sl_create_engine(&engine, 0, nullptr, 0, nullptr, nullptr), kSuccess);
    CHECK(engine != nullptr);
    const auto* engine_vtable = read_vtable<TestObjectVtable>(engine);
    std::uint32_t object_state = 0;
    CHECK_EQ(engine_vtable->GetState(engine, &object_state), kSuccess);
    CHECK_EQ(object_state, 1u);  // UNREALIZED
    CHECK_EQ(engine_vtable->Realize(engine, 0), kSuccess);
    CHECK_EQ(engine_vtable->GetState(engine, &object_state), kSuccess);
    CHECK_EQ(object_state, 2u);  // REALIZED

    void* engine_iface = nullptr;
    CHECK_EQ(engine_vtable->GetInterface(engine, play_iid, &engine_iface), kUnsupported);
    CHECK(engine_iface == nullptr);
    CHECK_EQ(engine_vtable->GetInterface(engine, engine_iid, &engine_iface), kSuccess);
    CHECK(engine_iface != nullptr);
    const auto* engine_itf = read_vtable<TestEngineVtable>(engine_iface);
    CHECK(engine_itf != nullptr);

    void* mix = nullptr;
    CHECK_EQ(engine_itf->CreateOutputMix(engine_iface, &mix, 0, nullptr, nullptr), kSuccess);
    CHECK(mix != nullptr);
    const auto* mix_vtable = read_vtable<TestObjectVtable>(mix);
    CHECK_EQ(mix_vtable->Realize(mix, 0), kSuccess);

    TestDataLocatorAndroidSimpleBufferQueue source_locator{0x800007BD, 2};
    TestDataFormatPcm format{2, 2, 44100000, 16, 16, 3, 2};
    TestDataSource source{&source_locator, &format};
    TestDataLocatorOutputMix sink_locator{4, mix};
    TestDataSink sink{&sink_locator, nullptr};
    const void* ids[] = {play_iid, bq_iid};
    const SLboolean required[] = {1, 0};

    // Bad interface request and bad format are refused.
    const void* bad_ids[] = {engine_iid};
    void* rejected = nullptr;
    CHECK_EQ(engine_itf->CreateAudioPlayer(engine_iface, &rejected, &source, &sink, 1, bad_ids,
                                           required),
             kUnsupported);
    CHECK(rejected == nullptr);
    TestDataFormatPcm bad_format = format;
    bad_format.bits_per_sample = 8;
    TestDataSource bad_source{&source_locator, &bad_format};
    CHECK_EQ(engine_itf->CreateAudioPlayer(engine_iface, &rejected, &bad_source, &sink, 2, ids,
                                           required),
             kParameter);
    CHECK(rejected == nullptr);

    void* player = nullptr;
    CHECK_EQ(engine_itf->CreateAudioPlayer(engine_iface, &player, &source, &sink, 2, ids, required),
             kSuccess);
    CHECK(player != nullptr);
    const auto* player_vtable = read_vtable<TestObjectVtable>(player);
    CHECK_EQ(player_vtable->GetState(player, &object_state), kSuccess);
    CHECK_EQ(object_state, 1u);

    void* play_iface = nullptr;
    void* bq_iface = nullptr;
    CHECK_EQ(player_vtable->GetInterface(player, play_iid, &play_iface), kSuccess);
    CHECK_EQ(player_vtable->GetInterface(player, bq_iid, &bq_iface), kSuccess);
    CHECK(play_iface != nullptr && bq_iface != nullptr);
    const auto* play_itf = read_vtable<TestPlayVtable>(play_iface);
    const auto* bq_itf = read_vtable<TestBufferQueueVtable>(bq_iface);

    std::uint32_t play_state = 0;
    CHECK_EQ(play_itf->SetPlayState(play_iface, 3 /* PLAYING */), kPrecondition);
    CHECK_EQ(player_vtable->Realize(player, 0), kSuccess);
    CHECK_EQ(player_vtable->GetState(player, &object_state), kSuccess);
    CHECK_EQ(object_state, 2u);
    CHECK_EQ(play_itf->GetPlayState(play_iface, &play_state), kSuccess);
    CHECK_EQ(play_state, 1u);  // STOPPED
    CHECK_EQ(bq_itf->RegisterCallback(bq_iface, reinterpret_cast<void*>(0x1234), nullptr),
             kUnsupported);
    CHECK_EQ(bq_itf->RegisterCallback(bq_iface, nullptr, nullptr), kSuccess);
    CHECK_EQ(host.audio_impl.open_count, 1);
    CHECK_EQ(host.audio_impl.last_rate, 44100);
    CHECK_EQ(host.audio_impl.last_channels, 2);
    CHECK_EQ(host.audio_impl.last_format, kAudioFormatPcmI16);

    // Enqueue before playing is buffered and flushed on PLAYING.
    const std::int16_t samples[4] = {100, -100, 200, -200};  // 2 stereo16 frames
    CHECK_EQ(bq_itf->Enqueue(bq_iface, samples, sizeof samples), kSuccess);
    CHECK_EQ(bq_itf->Enqueue(bq_iface, nullptr, 4), kParameter);
    struct QueueState {
        std::uint32_t count;
        std::uint32_t index;
    } queue_state{};
    CHECK_EQ(bq_itf->GetState(bq_iface, &queue_state), kSuccess);
    CHECK_EQ(queue_state.count, 1u);
    CHECK_EQ(queue_state.index, 1u);
    CHECK_EQ(host.audio_impl.write_calls, 0);
    CHECK_EQ(play_itf->SetPlayState(play_iface, 3 /* PLAYING */), kSuccess);
    CHECK_EQ(host.audio_impl.start_count, 1);
    CHECK_EQ(host.audio_impl.write_calls, 1);
    CHECK_EQ(host.audio_impl.total_frames, static_cast<std::int64_t>(2));
    CHECK_EQ(host.audio_impl.streams.begin()->second->bytes.size(), sizeof samples);
    CHECK_EQ(play_itf->GetPlayState(play_iface, &play_state), kSuccess);
    CHECK_EQ(play_state, 3u);
    CHECK_EQ(bq_itf->GetState(bq_iface, &queue_state), kSuccess);
    CHECK_EQ(queue_state.count, 0u);
    CHECK_EQ(queue_state.index, 1u);

    // Enqueue while playing writes directly.
    CHECK_EQ(bq_itf->Enqueue(bq_iface, samples, sizeof samples), kSuccess);
    CHECK_EQ(host.audio_impl.total_frames, static_cast<std::int64_t>(4));
    CHECK_EQ(host.audio_impl.write_calls, 2);
    CHECK_EQ(bq_itf->GetState(bq_iface, &queue_state), kSuccess);
    CHECK_EQ(queue_state.index, 2u);
    std::uint32_t position = 0;
    CHECK_EQ(play_itf->GetPosition(play_iface, &position), kSuccess);

    CHECK_EQ(play_itf->SetPlayState(play_iface, 2 /* PAUSED */), kSuccess);
    CHECK_EQ(host.audio_impl.pause_count, 1);
    CHECK_EQ(play_itf->GetPlayState(play_iface, &play_state), kSuccess);
    CHECK_EQ(play_state, 2u);
    CHECK_EQ(bq_itf->Enqueue(bq_iface, samples, sizeof samples), kSuccess);
    CHECK_EQ(host.audio_impl.total_frames, static_cast<std::int64_t>(4));
    CHECK_EQ(bq_itf->GetState(bq_iface, &queue_state), kSuccess);
    CHECK_EQ(queue_state.count, 1u);
    CHECK_EQ(bq_itf->Clear(bq_iface), kSuccess);
    CHECK_EQ(bq_itf->GetState(bq_iface, &queue_state), kSuccess);
    CHECK_EQ(queue_state.count, 0u);
    CHECK_EQ(play_itf->SetPlayState(play_iface, 1 /* STOPPED */), kSuccess);
    CHECK_EQ(host.audio_impl.stop_count, 1);
    CHECK_EQ(play_itf->GetPlayState(play_iface, &play_state), kSuccess);
    CHECK_EQ(play_state, 1u);
    CHECK_EQ(play_itf->SetPlayState(play_iface, 9), kParameter);
    CHECK_EQ(play_itf->GetDuration(play_iface, &position), kUnsupported);

    CHECK_EQ(player_vtable->Destroy(player), kSuccess);
    CHECK_EQ(host.audio_impl.close_count, 1);
    CHECK_EQ(mix_vtable->Destroy(mix), kSuccess);
    CHECK_EQ(engine_vtable->Destroy(engine), kSuccess);
}

// ---------------------------------------------------------------------------
// Loader integration with a synthetic container
// ---------------------------------------------------------------------------

void write_u16(std::vector<std::uint8_t>& data, std::uint64_t offset, std::uint16_t value) {
    for (unsigned i = 0; i < 2; ++i) {
        data[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void write_u32(std::vector<std::uint8_t>& data, std::uint64_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        data[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void write_u64(std::vector<std::uint8_t>& data, std::uint64_t offset, std::uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) {
        data[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

std::uint64_t read_u64(const std::vector<std::uint8_t>& data, std::uint64_t offset) {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(data[offset + i]) << (8 * i);
    }
    return value;
}

std::uint64_t align_up_8(std::uint64_t value) { return (value + 7) & ~std::uint64_t(7); }

struct SyntheticContainer {
    std::unique_ptr<std::vector<std::uint8_t>> bytes;
    peakarium::loader::ContainerImage image;
    std::uint64_t data_vmaddr = 0;
    std::uint64_t slot_vmaddr = 0;

    explicit SyntheticContainer(std::vector<std::uint8_t>&& data)
        : bytes(std::make_unique<std::vector<std::uint8_t>>(std::move(data))),
          image(peakarium::loader::ContainerImage::parse(
              bytes->data(), bytes->size(),
              static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(bytes->data())))) {}
    SyntheticContainer(const SyntheticContainer&) = delete;
    SyntheticContainer& operator=(const SyntheticContainer&) = delete;
    SyntheticContainer(SyntheticContainer&&) = default;
    SyntheticContainer& operator=(SyntheticContainer&&) = default;
};

std::vector<std::uint8_t> make_segment_command(const char* name, std::uint64_t vmaddr,
                                               std::uint64_t fileoff, std::uint32_t prot) {
    std::vector<std::uint8_t> out;
    append_u32(out, 0x19);
    append_u32(out, 72);
    char raw[16] = {};
    std::memcpy(raw, name, std::min<std::size_t>(std::strlen(name), 16));
    out.insert(out.end(), raw, raw + 16);
    append_u64(out, vmaddr);
    append_u64(out, 0x4000);
    append_u64(out, fileoff);
    append_u64(out, 0x4000);
    append_u32(out, prot);
    append_u32(out, prot);
    append_u32(out, 0);
    append_u32(out, 0);
    return out;
}

// Builds one Mach-O container whose guest ELF imports the given undefined
// symbols. Every import is relocated into the RW page at guest 0x5000 + 8*i.
SyntheticContainer make_synthetic_container(const std::vector<std::string>& imports) {
    std::vector<std::uint8_t> rx(0x4000, 0);
    std::vector<std::uint8_t> rw(0x4000, 0);

    std::vector<std::uint8_t> strtab(1, 0);
    auto intern = [&strtab](const std::string& text) -> std::uint32_t {
        const std::uint32_t offset = static_cast<std::uint32_t>(strtab.size());
        strtab.insert(strtab.end(), text.begin(), text.end());
        strtab.push_back(0);
        return offset;
    };
    const std::uint32_t needed_offset = intern("libc.so");
    const std::uint32_t soname_offset = intern("libprobe.so");
    std::vector<std::uint32_t> symbol_name_offsets;
    for (const std::string& name : imports) symbol_name_offsets.push_back(intern(name));

    std::vector<std::uint8_t> dynsym;
    dynsym.resize(24, 0);  // STN_UNDEF
    for (std::uint32_t name_offset : symbol_name_offsets) {
        append_u32(dynsym, name_offset);
        dynsym.push_back(0x12);  // STB_GLOBAL | STT_FUNC
        dynsym.push_back(0);
        append_u16(dynsym, 0);  // SHN_UNDEF
        append_u64(dynsym, 0);
        append_u64(dynsym, 0);
    }

    std::vector<std::uint8_t> rela;
    for (std::size_t i = 0; i < imports.size(); ++i) {
        const std::uint64_t offset = 0x5000 + i * 8;
        const std::uint64_t info = (static_cast<std::uint64_t>(i + 1) << 32) | 1025;  // GLOB_DAT
        append_u64(rela, offset);
        append_u64(rela, info);
        append_u64(rela, 0);
    }

    auto sysv_hash = [](const std::string& name) -> std::uint32_t {
        std::uint32_t hash = 0;
        for (unsigned char c : name) {
            hash = (hash << 4) + c;
            const std::uint32_t high = hash & 0xf0000000U;
            if (high != 0) hash ^= high >> 24;
            hash &= ~high;
        }
        return hash;
    };
    constexpr std::uint32_t kNbucket = 4;
    const std::uint32_t symbol_count = static_cast<std::uint32_t>(imports.size() + 1);
    std::vector<std::uint32_t> buckets(kNbucket, 0);
    std::vector<std::uint32_t> chains(symbol_count, 0);
    for (std::uint32_t i = 1; i < symbol_count; ++i) {
        const std::uint32_t bucket = sysv_hash(imports[i - 1]) % kNbucket;
        chains[i] = buckets[bucket];
        buckets[bucket] = i;
    }
    std::vector<std::uint8_t> hash_table;
    append_u32(hash_table, kNbucket);
    append_u32(hash_table, symbol_count);
    for (std::uint32_t bucket : buckets) append_u32(hash_table, bucket);
    for (std::uint32_t chain : chains) append_u32(hash_table, chain);

    std::uint64_t cursor = 64 + 3 * 56;
    auto alloc_rx = [&rx, &cursor](const std::vector<std::uint8_t>& data) -> std::uint64_t {
        cursor = align_up_8(cursor);
        const std::uint64_t address = cursor;
        if (cursor + data.size() > 0x4000) return 0;
        if (!data.empty()) std::memcpy(rx.data() + cursor, data.data(), data.size());
        cursor += data.size();
        return address;
    };
    const std::uint64_t strtab_addr = alloc_rx(strtab);
    const std::uint64_t dynsym_addr = alloc_rx(dynsym);
    const std::uint64_t rela_addr = alloc_rx(rela);
    const std::uint64_t hash_addr = alloc_rx(hash_table);

    std::vector<std::uint8_t> dynamic;
    auto add_tag = [&dynamic](std::uint64_t tag, std::uint64_t value) {
        append_u64(dynamic, tag);
        append_u64(dynamic, value);
    };
    add_tag(1, needed_offset);                        // DT_NEEDED
    add_tag(14, soname_offset);                       // DT_SONAME
    add_tag(5, strtab_addr);                          // DT_STRTAB
    add_tag(10, strtab.size());                       // DT_STRSZ
    add_tag(6, dynsym_addr);                          // DT_SYMTAB
    add_tag(11, 24);                                  // DT_SYMENT
    add_tag(4, hash_addr);                            // DT_HASH
    if (!rela.empty()) {
        add_tag(7, rela_addr);                        // DT_RELA
        add_tag(8, rela.size());                      // DT_RELASZ
        add_tag(9, 24);                               // DT_RELAENT
    }
    add_tag(0, 0);                                    // DT_NULL
    if (dynamic.size() > 0x400) return SyntheticContainer(std::vector<std::uint8_t>{});
    std::memcpy(rw.data(), dynamic.data(), dynamic.size());

    rx[0] = 0x7f;
    rx[1] = 'E';
    rx[2] = 'L';
    rx[3] = 'F';
    rx[4] = 2;
    rx[5] = 1;
    rx[6] = 1;
    write_u16(rx, 16, 3);    // ET_DYN
    write_u16(rx, 18, 183);  // EM_AARCH64
    write_u32(rx, 20, 1);
    write_u64(rx, 32, 64);   // e_phoff
    write_u16(rx, 52, 64);
    write_u16(rx, 54, 56);
    write_u16(rx, 56, 3);
    auto write_phdr = [&rx](std::uint32_t index, std::uint32_t type, std::uint32_t flags,
                            std::uint64_t offset, std::uint64_t vaddr, std::uint64_t filesz,
                            std::uint64_t memsz, std::uint64_t align) {
        const std::uint64_t base = 64 + static_cast<std::uint64_t>(index) * 56;
        write_u32(rx, base, type);
        write_u32(rx, base + 4, flags);
        write_u64(rx, base + 8, offset);
        write_u64(rx, base + 16, vaddr);
        write_u64(rx, base + 24, 0);
        write_u64(rx, base + 32, filesz);
        write_u64(rx, base + 40, memsz);
        write_u64(rx, base + 48, align);
    };
    write_phdr(0, 1, 5, 0, 0, 0x4000, 0x4000, 0x4000);
    write_phdr(1, 1, 6, 0x4000, 0x4000, 0x4000, 0x4000, 0x4000);
    write_phdr(2, 2, 6, 0x4000, 0x4000, dynamic.size(), dynamic.size(), 8);

    // Mach-O container: __TEXT, two guest pages, __PEAKARIUM_DATA, __LINKEDIT.
    std::vector<std::uint8_t> commands;
    auto add_command = [&commands](std::vector<std::uint8_t> command) {
        commands.insert(commands.end(), command.begin(), command.end());
    };
    add_command(make_segment_command("__TEXT", 0, 0, 5));
    add_command(make_segment_command("__GUEST_0", 0x4000, 0x4000, 5));
    add_command(make_segment_command("__GUEST_1", 0x8000, 0x8000, 3));
    add_command(make_segment_command("__PEAKARIUM_DATA", 0xC000, 0xC000, 3));
    add_command(make_segment_command("__LINKEDIT", 0x10000, 0x10000, 1));
    std::vector<std::uint8_t> build_version;
    append_u32(build_version, 0x32);
    append_u32(build_version, 24);
    append_u32(build_version, 2);
    append_u32(build_version, 0x001A0000);
    append_u32(build_version, 0x001B0000);
    append_u32(build_version, 0);
    add_command(build_version);

    std::vector<std::uint8_t> bytes(0x14000, 0);
    write_u32(bytes, 0, 0xFEEDFACF);
    write_u32(bytes, 4, 0x0100000C);
    write_u32(bytes, 8, 0);
    write_u32(bytes, 12, 6);  // MH_DYLIB
    write_u32(bytes, 16, 6);  // 5 segments + build version
    write_u32(bytes, 20, static_cast<std::uint32_t>(commands.size()));
    write_u32(bytes, 24, 0x85);
    write_u32(bytes, 28, 0);
    std::memcpy(bytes.data() + 32, commands.data(), commands.size());
    std::memcpy(bytes.data() + 0x4000, rx.data(), rx.size());
    std::memcpy(bytes.data() + 0x8000, rw.data(), rw.size());

    const std::uint64_t data_vmaddr = 0xC000;
    const std::uint64_t slot_vmaddr = data_vmaddr + align_up_8(32 + 2 * 32);
    std::memcpy(bytes.data() + data_vmaddr, "PKRMACH1", 8);
    write_u32(bytes, data_vmaddr + 8, 1);
    write_u32(bytes, data_vmaddr + 12, 2);
    write_u64(bytes, data_vmaddr + 16, 0x4000);
    write_u64(bytes, data_vmaddr + 24, slot_vmaddr);
    for (std::uint32_t i = 0; i < 2; ++i) {
        const std::uint64_t descriptor = data_vmaddr + 32 + i * 32;
        const std::uint64_t guest_vaddr = static_cast<std::uint64_t>(i) * 0x4000;
        write_u64(bytes, descriptor, guest_vaddr);
        write_u64(bytes, descriptor + 8, 0x4000);
        write_u32(bytes, descriptor + 16, i == 0 ? 5u : 6u);
        write_u32(bytes, descriptor + 20, 0);
        write_u64(bytes, descriptor + 24, 0x4000 + guest_vaddr);
    }
    SyntheticContainer container(std::move(bytes));
    container.data_vmaddr = data_vmaddr;
    container.slot_vmaddr = slot_vmaddr;
    return container;
}

void test_loader_integration() {
    TemporaryDirs dirs;
    MockHost host;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    SyntheticContainer container = make_synthetic_container({"malloc", "__android_log_print"});
    CHECK(container.bytes != nullptr && container.bytes->size() == 0x14000);
    peakarium::loader::LoadGroup group = system.load_group(
        {peakarium::loader::ContainerInput{container.image, "libprobe.so"}});
    CHECK_EQ(group.images().size(), static_cast<std::size_t>(1));
    if (!group.images().empty()) {
        CHECK(group.images()[0].name() == "libprobe.so");
        CHECK(group.images()[0].needed().size() == 1);
        CHECK(group.images()[0].needed()[0] == "libc.so");
    }
    CHECK_EQ(group.relocation_stats().glob_dat, 2);

    const auto malloc_address = system.resolve_host_symbol("malloc", "", "");
    const auto log_address = system.resolve_host_symbol("__android_log_print", "", "");
    CHECK(malloc_address.has_value() && log_address.has_value());
    if (malloc_address && log_address) {
        const auto& bytes = *container.bytes;
        const std::uint64_t relocated_malloc = read_u64(bytes, 0x9000);
        const std::uint64_t relocated_log = read_u64(bytes, 0x9008);
        CHECK_EQ(relocated_malloc, *malloc_address);
        CHECK_EQ(relocated_log, *log_address);
        auto resolved_malloc = reinterpret_cast<void* (*)(std::size_t)>(
            static_cast<std::uintptr_t>(relocated_malloc));
        void* memory = resolved_malloc(32);
        CHECK(memory != nullptr);
        auto resolved_free = resolve_required<void (*)(void*)>("free");
        resolved_free(memory);
    }
    const auto& bytes = *container.bytes;
    CHECK_EQ(read_u64(bytes, container.slot_vmaddr), GuestSystem::syscall_helper_address());

    SyntheticContainer missing = make_synthetic_container({"missing_host_symbol"});
    bool threw = false;
    try {
        peakarium::loader::LoadGroup failing = system.load_group(
            {peakarium::loader::ContainerInput{missing.image, "libmissing.so"}});
        (void)failing;
    } catch (const peakarium::loader::LoaderError& error) {
        threw = true;
        CHECK(std::string(error.what()).find("missing_host_symbol") != std::string::npos);
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// Hosts may be absent: the related fronts refuse calls cleanly.
// ---------------------------------------------------------------------------

void test_missing_hosts() {
    TemporaryDirs dirs;
    MockHost host;
    host.enable_graphics = false;
    host.enable_audio = false;
    GuestSystem system(make_config(dirs), host);
    g_system_for_tests = &system;

    auto egl_get_display = resolve_required<void* (*)(void*)>("eglGetDisplay");
    auto egl_get_error = resolve_required<std::int32_t (*)()>("eglGetError");
    CHECK(egl_get_display(nullptr) == nullptr);
    CHECK_EQ(egl_get_error(), 0x3001);  // EGL_NOT_INITIALIZED

    auto create_builder = resolve_required<std::int32_t (*)(void**)>("AAudio_createStreamBuilder");
    auto delete_builder = resolve_required<std::int32_t (*)(void*)>("AAudioStreamBuilder_delete");
    auto open_stream =
        resolve_required<std::int32_t (*)(void*, void**)>("AAudioStreamBuilder_openStream");
    auto sl_create_engine = resolve_required<SLresult (*)(
        void**, std::uint32_t, const void*, std::uint32_t, const void*, const void*)>(
        "slCreateEngine");
    const auto engine_iid_addr = system.resolve_host_symbol("SL_IID_ENGINE", "", "");
    CHECK(engine_iid_addr.has_value());
    const void* engine_iid =
        *reinterpret_cast<const void* const*>(static_cast<std::uintptr_t>(*engine_iid_addr));
    auto log_fn =
        resolve_required<int (*)(int, const char*, const char*)>("__android_log_write");
    CHECK_EQ(log_fn(4, "tag", "text"), 4);
    CHECK_EQ(host.logs.size(), static_cast<std::size_t>(1));

    void* builder = nullptr;
    CHECK_EQ(create_builder(&builder), 0);
    void* stream = nullptr;
    CHECK_EQ(open_stream(builder, &stream), -889);  // AAUDIO_ERROR_UNAVAILABLE
    CHECK(stream == nullptr);
    CHECK_EQ(delete_builder(builder), 0);

    void* engine = nullptr;
    CHECK_EQ(sl_create_engine(&engine, 0, nullptr, 0, nullptr, nullptr), 0u);
    const auto* engine_vtable = read_vtable<TestObjectVtable>(engine);
    CHECK_EQ(engine_vtable->Realize(engine, 0), 0u);
    void* engine_iface = nullptr;
    CHECK_EQ(engine_vtable->GetInterface(engine, engine_iid, &engine_iface), 0u);
    const auto* engine_itf = read_vtable<TestEngineVtable>(engine_iface);
    void* mix = nullptr;
    CHECK_EQ(engine_itf->CreateOutputMix(engine_iface, &mix, 0, nullptr, nullptr), 0u);
    const auto* mix_vtable = read_vtable<TestObjectVtable>(mix);
    CHECK_EQ(mix_vtable->Realize(mix, 0), 0u);
    TestDataLocatorAndroidSimpleBufferQueue locator{0x800007BD, 2};
    TestDataFormatPcm format{2, 2, 44100000, 16, 16, 3, 2};
    TestDataSource source{&locator, &format};
    TestDataLocatorOutputMix sink_locator{4, mix};
    TestDataSink sink{&sink_locator, nullptr};
    void* player = nullptr;
    CHECK_EQ(engine_itf->CreateAudioPlayer(engine_iface, &player, &source, &sink, 0, nullptr,
                                           nullptr),
             0u);
    const auto* player_vtable = read_vtable<TestObjectVtable>(player);
    CHECK_EQ(player_vtable->Realize(player, 0), 12u);  // FEATURE_UNSUPPORTED
    CHECK_EQ(player_vtable->Destroy(player), 0u);
    CHECK_EQ(mix_vtable->Destroy(mix), 0u);
    CHECK_EQ(engine_vtable->Destroy(engine), 0u);
}

}  // namespace

int main() {
    test_lifecycle_and_symbols();
    test_syscall_dispatch();
    test_libc_and_log();
    test_assets();
    test_egl_gles_triangle();
    test_aaudio();
    test_opensl();
    test_loader_integration();
    test_missing_hosts();
    std::printf("guest tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
