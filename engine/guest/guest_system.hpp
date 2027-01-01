// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

// Portable Guest System v0 core for Peakarium. It connects the loader and the
// Linux syscall layer to host-backed Android front libraries (liblog,
// libandroid assets, libEGL/libGLESv2, libaaudio, libOpenSLES) and a narrow
// host-backed libc/libm set. It never maps executable memory and never runs
// guest code itself.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "loader.hpp"
#include "syscall_layer.hpp"

namespace peakarium::guest {

// AAudio data formats understood by the v0 audio host interface.
constexpr int kAudioFormatPcmI16 = 1;
constexpr int kAudioFormatPcmFloat = 2;

// Host rendering and GL state. On the iPhone this is backed by ANGLE over
// Metal and a CAMetalLayer view; tests use an in-memory recorder.
class GraphicsHost {
public:
    virtual ~GraphicsHost() = default;

    virtual bool initialize_display(int& major, int& minor) = 0;
    virtual void terminate_display() = 0;

    virtual void* create_window_surface(int width, int height) = 0;
    virtual void destroy_surface(void* surface) = 0;
    virtual bool surface_size(void* surface, int& width, int& height) = 0;
    virtual bool swap_buffers(void* surface) = 0;

    virtual void* create_context(int client_version) = 0;
    virtual void destroy_context(void* context) = 0;
    virtual bool make_current(void* surface, void* context) = 0;

    virtual void viewport(int x, int y, int width, int height) = 0;
    virtual void clear_color(float red, float green, float blue, float alpha) = 0;
    virtual void clear(std::uint32_t mask) = 0;
    virtual void enable(std::uint32_t cap) = 0;
    virtual void disable(std::uint32_t cap) = 0;
    virtual void finish() = 0;
    virtual void flush() = 0;
    virtual bool get_integer(std::uint32_t pname, int* value) = 0;

    virtual std::uint32_t create_shader(std::uint32_t type) = 0;
    virtual void delete_shader(std::uint32_t shader) = 0;
    virtual void shader_source(std::uint32_t shader, const std::string& source) = 0;
    virtual bool compile_shader(std::uint32_t shader) = 0;
    virtual bool get_shader_iv(std::uint32_t shader, std::uint32_t pname, int* value) = 0;
    virtual std::string shader_info_log(std::uint32_t shader) = 0;

    virtual std::uint32_t create_program() = 0;
    virtual void delete_program(std::uint32_t program) = 0;
    virtual void attach_shader(std::uint32_t program, std::uint32_t shader) = 0;
    virtual void detach_shader(std::uint32_t program, std::uint32_t shader) = 0;
    virtual void bind_attrib_location(std::uint32_t program, std::uint32_t index,
                                      const std::string& name) = 0;
    virtual bool link_program(std::uint32_t program) = 0;
    virtual bool get_program_iv(std::uint32_t program, std::uint32_t pname, int* value) = 0;
    virtual std::string program_info_log(std::uint32_t program) = 0;
    virtual void use_program(std::uint32_t program) = 0;
    virtual int get_attrib_location(std::uint32_t program, const std::string& name) = 0;
    virtual int get_uniform_location(std::uint32_t program, const std::string& name) = 0;

    virtual void enable_vertex_attrib_array(std::uint32_t index) = 0;
    virtual void disable_vertex_attrib_array(std::uint32_t index) = 0;
    virtual void vertex_attrib_pointer(std::uint32_t index, int size, std::uint32_t type,
                                       bool normalized, int stride, const void* pointer) = 0;
    virtual void draw_arrays(std::uint32_t mode, int first, int count) = 0;

    virtual void gen_buffers(int n, std::uint32_t* buffers) = 0;
    virtual void delete_buffers(int n, const std::uint32_t* buffers) = 0;
    virtual void bind_buffer(std::uint32_t target, std::uint32_t buffer) = 0;
    virtual void buffer_data(std::uint32_t target, std::int64_t size, const void* data,
                             std::uint32_t usage) = 0;

    virtual void uniform1i(int location, int value) = 0;
    virtual void uniform1f(int location, float value) = 0;
    virtual void uniform4f(int location, float x, float y, float z, float w) = 0;
    virtual void uniform_matrix4fv(int location, int count, bool transpose,
                                   const float* value) = 0;

    // Last GL error recorded by the host after a failing operation; zero when
    // it did not set one. The GL front falls back to an appropriate GL error.
    virtual std::uint32_t last_gl_error() const = 0;
};

// Host audio sink. On the iPhone this is backed by AVAudioEngine. The stream
// handle is opaque to the guest fronts.
class AudioHost {
public:
    virtual ~AudioHost() = default;

    // Returns an opaque output stream or null when the format/rate is not
    // supported. Format uses kAudioFormatPcmI16 / kAudioFormatPcmFloat.
    virtual void* open_output(int sample_rate, int channel_count, int format) = 0;
    virtual void close(void* stream) = 0;
    virtual bool start(void* stream) = 0;
    virtual bool pause(void* stream) = 0;
    virtual bool flush(void* stream) = 0;
    virtual bool stop(void* stream) = 0;
    // Returns frames written, or a negative value on failure.
    virtual std::int32_t write(void* stream, const void* data, std::int32_t frames) = 0;
};

// Host callbacks. The host must outlive the GuestSystem.
class GuestHost {
public:
    virtual ~GuestHost() = default;

    virtual void log(int priority, const char* tag, const char* message) = 0;
    // Returned hosts may be null; the fronts then refuse the related calls.
    virtual GraphicsHost* graphics() = 0;
    virtual AudioHost* audio() = 0;
};

struct GuestSystemConfig {
    std::string package_name;
    std::string app_data_dir;
    std::string guest_system_dir;
    // Directory exposed to AAssetManager (Payload/ on device). Empty disables
    // assets.
    std::string assets_dir;
};

// One guest system per process (decision D7). The constructor installs the
// active front state; creating a second instance throws std::logic_error.
class GuestSystem {
public:
    GuestSystem(GuestSystemConfig config, GuestHost& host);
    ~GuestSystem();

    GuestSystem(const GuestSystem&) = delete;
    GuestSystem& operator=(const GuestSystem&) = delete;
    GuestSystem(GuestSystem&&) = delete;
    GuestSystem& operator=(GuestSystem&&) = delete;

    syscall::SyscallLayer& syscalls();
    const syscall::SyscallLayer& syscalls() const;

    // Calls the Linux syscall layer with the AArch64 x8/x0..x5 convention.
    std::int64_t dispatch_syscall(std::uint64_t number, const std::uint64_t args[6]);

    // DT_NEEDED names satisfied by the v0 guest system.
    static std::vector<std::string> host_libraries();
    // Runtime address of the AArch64 syscall veneer (or the host diagnostic
    // entry on other architectures).
    static std::uint64_t syscall_helper_address();

    // Resolves one host front symbol. Symbol versions are ignored in v0.
    std::optional<std::uint64_t> resolve_host_symbol(const std::string& name,
                                                     const std::string& version,
                                                     const std::string& requester) const;
    // Sorted names currently exported by the guest system.
    std::vector<std::string> supported_symbols() const;

    // Loader options wired to the syscall helper and the host resolver.
    loader::LoadOptions load_options() const;
    // Convenience: parses/links the group with load_options().
    loader::LoadGroup load_group(std::vector<loader::ContainerInput> inputs) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace peakarium::guest
