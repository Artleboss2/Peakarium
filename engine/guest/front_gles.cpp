// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace peakarium::guest::detail {
namespace {

using GLenum = std::uint32_t;
using GLboolean = std::uint8_t;
using GLbitfield = std::uint32_t;
using GLint = std::int32_t;
using GLuint = std::uint32_t;
using GLsizei = std::int32_t;
using GLfloat = float;
using GLchar = char;
using GLubyte = std::uint8_t;
using GLintptr = std::intptr_t;
using GLsizeiptr = std::ptrdiff_t;

constexpr GLenum kGlNoError = 0;
constexpr GLenum kGlInvalidEnum = 0x0500;
constexpr GLenum kGlInvalidValue = 0x0501;
constexpr GLenum kGlInvalidOperation = 0x0502;
constexpr GLenum kGlOutOfMemory = 0x0505;
constexpr GLenum kGlVertexShader = 0x8B31;
constexpr GLenum kGlFragmentShader = 0x8B30;

thread_local GLenum g_gl_error = kGlNoError;

void set_error(GLenum error) {
    if (g_gl_error == kGlNoError) g_gl_error = error;
}

void set_host_error(FrontState* state, GLenum fallback) {
    std::uint32_t error = fallback;
    if (state != nullptr && state->host != nullptr && state->host->graphics() != nullptr) {
        const std::uint32_t reported = state->host->graphics()->last_gl_error();
        if (reported != 0) error = reported;
    }
    set_error(error);
}

FrontState* context_state() {
    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr || state->host->graphics() == nullptr) {
        set_error(kGlInvalidOperation);
        return nullptr;
    }
    if (state->current_context == nullptr) {
        set_error(kGlInvalidOperation);
        return nullptr;
    }
    return state;
}

const char* pk_gl_get_string(GLenum name) {
    FrontState* state = context_state();
    if (state == nullptr) return nullptr;
    switch (name) {
        case 0x1F00:  // GL_VENDOR
            return "Peakarium";
        case 0x1F01:  // GL_RENDERER
            return "Peakarium Guest System v0";
        case 0x1F02:  // GL_VERSION
            return "OpenGL ES 2.0 Peakarium";
        case 0x1F03:  // GL_EXTENSIONS
            return "";
        case 0x8B8C:  // GL_SHADING_LANGUAGE_VERSION
            return "OpenGL ES GLSL ES 1.00";
        default:
            set_error(kGlInvalidEnum);
            return nullptr;
    }
}

void pk_gl_get_integer_v(GLenum pname, GLint* data) {
    if (data == nullptr) {
        set_error(kGlInvalidValue);
        return;
    }
    FrontState* state = context_state();
    if (state == nullptr) return;
    int value = 0;
    if (!state->host->graphics()->get_integer(pname, &value)) {
        set_host_error(state, kGlInvalidEnum);
        return;
    }
    *data = value;
}

GLenum pk_gl_get_error() {
    const GLenum error = g_gl_error;
    g_gl_error = kGlNoError;
    return error;
}

void pk_gl_viewport(GLint x, GLint y, GLsizei width, GLsizei height) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (width < 0 || height < 0) {
        set_error(kGlInvalidValue);
        return;
    }
    state->host->graphics()->viewport(x, y, width, height);
}

void pk_gl_clear_color(GLfloat red, GLfloat green, GLfloat blue, GLfloat alpha) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->clear_color(red, green, blue, alpha);
}

void pk_gl_clear(GLbitfield mask) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->clear(mask);
}

void pk_gl_enable(GLenum cap) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->enable(cap);
}

void pk_gl_disable(GLenum cap) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->disable(cap);
}

void pk_gl_finish() {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->finish();
}

void pk_gl_flush() {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->flush();
}

GLuint pk_gl_create_shader(GLenum type) {
    FrontState* state = context_state();
    if (state == nullptr) return 0;
    if (type != kGlVertexShader && type != kGlFragmentShader) {
        set_error(kGlInvalidEnum);
        return 0;
    }
    const GLuint shader = state->host->graphics()->create_shader(type);
    if (shader == 0) set_host_error(state, kGlOutOfMemory);
    return shader;
}

void pk_gl_delete_shader(GLuint shader) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->delete_shader(shader);
}

void pk_gl_shader_source(GLuint shader, GLsizei count, const GLchar* const* strings,
                         const GLint* lengths) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (count <= 0 || strings == nullptr) {
        set_error(kGlInvalidValue);
        return;
    }
    std::string source;
    for (GLsizei index = 0; index < count; ++index) {
        if (strings[index] == nullptr) {
            set_error(kGlInvalidValue);
            return;
        }
        if (lengths != nullptr && lengths[index] >= 0) {
            source.append(strings[index], static_cast<std::size_t>(lengths[index]));
        } else {
            source.append(strings[index]);
        }
    }
    state->host->graphics()->shader_source(shader, source);
}

void pk_gl_compile_shader(GLuint shader) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (!state->host->graphics()->compile_shader(shader)) {
        set_host_error(state, kGlInvalidOperation);
    }
}

void pk_gl_get_shader_iv(GLuint shader, GLenum pname, GLint* params) {
    if (params == nullptr) {
        set_error(kGlInvalidValue);
        return;
    }
    FrontState* state = context_state();
    if (state == nullptr) return;
    int value = 0;
    if (!state->host->graphics()->get_shader_iv(shader, pname, &value)) {
        set_host_error(state, kGlInvalidOperation);
        return;
    }
    *params = value;
}

void copy_log(const std::string& text, GLsizei buffer_size, GLsizei* length, GLchar* info_log) {
    if (length != nullptr) *length = static_cast<GLsizei>(text.size());
    if (buffer_size <= 0 || info_log == nullptr) return;
    const std::size_t limit = static_cast<std::size_t>(buffer_size - 1);
    const std::size_t amount = text.size() < limit ? text.size() : limit;
    if (amount != 0) std::memcpy(info_log, text.data(), amount);
    info_log[amount] = '\0';
}

void pk_gl_get_shader_info_log(GLuint shader, GLsizei buffer_size, GLsizei* length,
                               GLchar* info_log) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    copy_log(state->host->graphics()->shader_info_log(shader), buffer_size, length, info_log);
}

GLuint pk_gl_create_program() {
    FrontState* state = context_state();
    if (state == nullptr) return 0;
    const GLuint program = state->host->graphics()->create_program();
    if (program == 0) set_host_error(state, kGlOutOfMemory);
    return program;
}

void pk_gl_delete_program(GLuint program) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->delete_program(program);
}

void pk_gl_attach_shader(GLuint program, GLuint shader) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->attach_shader(program, shader);
}

void pk_gl_detach_shader(GLuint program, GLuint shader) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->detach_shader(program, shader);
}

void pk_gl_bind_attrib_location(GLuint program, GLuint index, const GLchar* name) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (name == nullptr) {
        set_error(kGlInvalidValue);
        return;
    }
    state->host->graphics()->bind_attrib_location(program, index, name);
}

void pk_gl_link_program(GLuint program) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (!state->host->graphics()->link_program(program)) {
        set_host_error(state, kGlInvalidOperation);
    }
}

void pk_gl_get_program_iv(GLuint program, GLenum pname, GLint* params) {
    if (params == nullptr) {
        set_error(kGlInvalidValue);
        return;
    }
    FrontState* state = context_state();
    if (state == nullptr) return;
    int value = 0;
    if (!state->host->graphics()->get_program_iv(program, pname, &value)) {
        set_host_error(state, kGlInvalidOperation);
        return;
    }
    *params = value;
}

void pk_gl_get_program_info_log(GLuint program, GLsizei buffer_size, GLsizei* length,
                                GLchar* info_log) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    copy_log(state->host->graphics()->program_info_log(program), buffer_size, length, info_log);
}

void pk_gl_use_program(GLuint program) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->use_program(program);
}

GLint pk_gl_get_attrib_location(GLuint program, const GLchar* name) {
    FrontState* state = context_state();
    if (state == nullptr) return -1;
    if (name == nullptr) {
        set_error(kGlInvalidValue);
        return -1;
    }
    return state->host->graphics()->get_attrib_location(program, name);
}

GLint pk_gl_get_uniform_location(GLuint program, const GLchar* name) {
    FrontState* state = context_state();
    if (state == nullptr) return -1;
    if (name == nullptr) {
        set_error(kGlInvalidValue);
        return -1;
    }
    return state->host->graphics()->get_uniform_location(program, name);
}

void pk_gl_enable_vertex_attrib_array(GLuint index) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->enable_vertex_attrib_array(index);
}

void pk_gl_disable_vertex_attrib_array(GLuint index) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->disable_vertex_attrib_array(index);
}

void pk_gl_vertex_attrib_pointer(GLuint index, GLint size, GLenum type, GLboolean normalized,
                                 GLsizei stride, const void* pointer) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->vertex_attrib_pointer(index, size, type, normalized != 0, stride,
                                                   pointer);
}

void pk_gl_draw_arrays(GLenum mode, GLint first, GLsizei count) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->draw_arrays(mode, first, count);
}

void pk_gl_gen_buffers(GLsizei n, GLuint* buffers) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (n < 0 || (n > 0 && buffers == nullptr)) {
        set_error(kGlInvalidValue);
        return;
    }
    if (n > 0) state->host->graphics()->gen_buffers(n, buffers);
}

void pk_gl_delete_buffers(GLsizei n, const GLuint* buffers) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (n < 0 || (n > 0 && buffers == nullptr)) {
        set_error(kGlInvalidValue);
        return;
    }
    if (n > 0) state->host->graphics()->delete_buffers(n, buffers);
}

void pk_gl_bind_buffer(GLenum target, GLuint buffer) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->bind_buffer(target, buffer);
}

void pk_gl_buffer_data(GLenum target, GLsizeiptr size, const void* data, GLenum usage) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (size < 0) {
        set_error(kGlInvalidValue);
        return;
    }
    state->host->graphics()->buffer_data(target, size, data, usage);
}

void pk_gl_uniform1i(GLint location, GLint value) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->uniform1i(location, value);
}

void pk_gl_uniform1f(GLint location, GLfloat value) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->uniform1f(location, value);
}

void pk_gl_uniform4f(GLint location, GLfloat x, GLfloat y, GLfloat z, GLfloat w) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    state->host->graphics()->uniform4f(location, x, y, z, w);
}

void pk_gl_uniform_matrix4fv(GLint location, GLsizei count, GLboolean transpose,
                             const GLfloat* value) {
    FrontState* state = context_state();
    if (state == nullptr) return;
    if (count < 0 || (count > 0 && value == nullptr)) {
        set_error(kGlInvalidValue);
        return;
    }
    state->host->graphics()->uniform_matrix4fv(location, count, transpose != 0, value);
}

const std::vector<HostSymbol>& gles_symbols() {
    static const std::vector<HostSymbol> symbols = {
        {"glViewport", address_of(&pk_gl_viewport)},
        {"glClearColor", address_of(&pk_gl_clear_color)},
        {"glClear", address_of(&pk_gl_clear)},
        {"glEnable", address_of(&pk_gl_enable)},
        {"glDisable", address_of(&pk_gl_disable)},
        {"glFinish", address_of(&pk_gl_finish)},
        {"glFlush", address_of(&pk_gl_flush)},
        {"glGetString", address_of(&pk_gl_get_string)},
        {"glGetIntegerv", address_of(&pk_gl_get_integer_v)},
        {"glGetError", address_of(&pk_gl_get_error)},
        {"glCreateShader", address_of(&pk_gl_create_shader)},
        {"glDeleteShader", address_of(&pk_gl_delete_shader)},
        {"glShaderSource", address_of(&pk_gl_shader_source)},
        {"glCompileShader", address_of(&pk_gl_compile_shader)},
        {"glGetShaderiv", address_of(&pk_gl_get_shader_iv)},
        {"glGetShaderInfoLog", address_of(&pk_gl_get_shader_info_log)},
        {"glCreateProgram", address_of(&pk_gl_create_program)},
        {"glDeleteProgram", address_of(&pk_gl_delete_program)},
        {"glAttachShader", address_of(&pk_gl_attach_shader)},
        {"glDetachShader", address_of(&pk_gl_detach_shader)},
        {"glBindAttribLocation", address_of(&pk_gl_bind_attrib_location)},
        {"glLinkProgram", address_of(&pk_gl_link_program)},
        {"glGetProgramiv", address_of(&pk_gl_get_program_iv)},
        {"glGetProgramInfoLog", address_of(&pk_gl_get_program_info_log)},
        {"glUseProgram", address_of(&pk_gl_use_program)},
        {"glGetAttribLocation", address_of(&pk_gl_get_attrib_location)},
        {"glGetUniformLocation", address_of(&pk_gl_get_uniform_location)},
        {"glEnableVertexAttribArray", address_of(&pk_gl_enable_vertex_attrib_array)},
        {"glDisableVertexAttribArray", address_of(&pk_gl_disable_vertex_attrib_array)},
        {"glVertexAttribPointer", address_of(&pk_gl_vertex_attrib_pointer)},
        {"glDrawArrays", address_of(&pk_gl_draw_arrays)},
        {"glGenBuffers", address_of(&pk_gl_gen_buffers)},
        {"glDeleteBuffers", address_of(&pk_gl_delete_buffers)},
        {"glBindBuffer", address_of(&pk_gl_bind_buffer)},
        {"glBufferData", address_of(&pk_gl_buffer_data)},
        {"glUniform1i", address_of(&pk_gl_uniform1i)},
        {"glUniform1f", address_of(&pk_gl_uniform1f)},
        {"glUniform4f", address_of(&pk_gl_uniform4f)},
        {"glUniformMatrix4fv", address_of(&pk_gl_uniform_matrix4fv)},
    };
    return symbols;
}

}  // namespace

void register_gles_front(std::vector<HostSymbol>& out) {
    const auto& symbols = gles_symbols();
    out.insert(out.end(), symbols.begin(), symbols.end());
}

Proc gl_proc_address(const char* name) {
    if (name == nullptr) return nullptr;
    for (const auto& [symbol, address] : gles_symbols()) {
        if (symbol == name) {
            return reinterpret_cast<Proc>(reinterpret_cast<std::uintptr_t>(address));
        }
    }
    return nullptr;
}

}  // namespace peakarium::guest::detail
