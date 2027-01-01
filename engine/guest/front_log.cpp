// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace peakarium::guest::detail {
namespace {

int log_formatted(int priority, const char* tag, const char* format, va_list arguments) {
    if (tag == nullptr) tag = "";
    if (format == nullptr) return -1;
    char stack_buffer[1024];
    va_list copy;
    va_copy(copy, arguments);
    const int needed = std::vsnprintf(stack_buffer, sizeof stack_buffer, format, copy);
    va_end(copy);
    if (needed < 0) return -1;

    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr) return -1;
    if (static_cast<std::size_t>(needed) < sizeof stack_buffer) {
        state->host->log(priority, tag, stack_buffer);
        return needed;
    }
    std::vector<char> buffer(static_cast<std::size_t>(needed) + 1);
    std::vsnprintf(buffer.data(), buffer.size(), format, arguments);
    state->host->log(priority, tag, buffer.data());
    return needed;
}

int pk_android_log_write(int priority, const char* tag, const char* text) {
    if (tag == nullptr) tag = "";
    if (text == nullptr) return -1;
    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr) return -1;
    state->host->log(priority, tag, text);
    return static_cast<int>(std::strlen(text));
}

int pk_android_log_print(int priority, const char* tag, const char* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    const int result = log_formatted(priority, tag, format, arguments);
    va_end(arguments);
    return result;
}

int pk_android_log_vprint(int priority, const char* tag, const char* format, va_list arguments) {
    return log_formatted(priority, tag, format, arguments);
}

void pk_android_log_assert(const char* condition, const char* tag, const char* format, ...) {
    (void)condition;
    va_list arguments;
    va_start(arguments, format);
    (void)log_formatted(7, tag, format != nullptr ? format : "assertion failed", arguments);
    va_end(arguments);
    std::abort();
}

}  // namespace

void register_log_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"__android_log_write", address_of(&pk_android_log_write)},
        {"__android_log_print", address_of(&pk_android_log_print)},
        {"__android_log_vprint", address_of(&pk_android_log_vprint)},
        {"__android_log_assert", address_of(&pk_android_log_assert)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

}  // namespace peakarium::guest::detail
