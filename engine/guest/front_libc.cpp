// SPDX-License-Identifier: GPL-2.0-or-later
// Narrow host-backed libc/libm front v0. This is not AOSP Bionic: it only
// carries the small set of symbols a freestanding probe needs, so a missing
// symbol still fails the loader instead of being silently stubbed.

#include "internal.hpp"

#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace peakarium::guest::detail {
namespace {

thread_local int g_errno_value = 0;

void* pk_malloc(std::size_t size) { return std::malloc(size); }
void* pk_calloc(std::size_t count, std::size_t size) { return std::calloc(count, size); }
void* pk_realloc(void* pointer, std::size_t size) { return std::realloc(pointer, size); }
void pk_free(void* pointer) { std::free(pointer); }

void* pk_memcpy(void* destination, const void* source, std::size_t count) {
    return std::memcpy(destination, source, count);
}
void* pk_memmove(void* destination, const void* source, std::size_t count) {
    return std::memmove(destination, source, count);
}
void* pk_memset(void* destination, int value, std::size_t count) {
    return std::memset(destination, value, count);
}
int pk_memcmp(const void* left, const void* right, std::size_t count) {
    return std::memcmp(left, right, count);
}
std::size_t pk_strlen(const char* text) { return std::strlen(text); }
std::size_t pk_strnlen(const char* text, std::size_t limit) {
    std::size_t length = 0;
    while (length < limit && text[length] != '\0') ++length;
    return length;
}
int pk_strcmp(const char* left, const char* right) { return std::strcmp(left, right); }
int pk_strncmp(const char* left, const char* right, std::size_t count) {
    return std::strncmp(left, right, count);
}
char* pk_strcpy(char* destination, const char* source) {
    return std::strcpy(destination, source);
}
char* pk_strncpy(char* destination, const char* source, std::size_t count) {
    return std::strncpy(destination, source, count);
}
char* pk_strcat(char* destination, const char* source) {
    return std::strcat(destination, source);
}
char* pk_strchr(const char* text, int character) {
    return const_cast<char*>(std::strchr(text, character));
}
char* pk_strrchr(const char* text, int character) {
    return const_cast<char*>(std::strrchr(text, character));
}

float pk_sinf(float value) { return std::sin(value); }
float pk_cosf(float value) { return std::cos(value); }
float pk_sqrtf(float value) { return std::sqrt(value); }
float pk_fabsf(float value) { return std::fabs(value); }
float pk_floorf(float value) { return std::floor(value); }
float pk_ceilf(float value) { return std::ceil(value); }
float pk_fmodf(float left, float right) { return std::fmod(left, right); }

int* pk_errno() { return &g_errno_value; }
void pk_abort() { std::abort(); }
void pk_stack_chk_fail() { std::abort(); }

void pk_assert2(const char* file, int line, const char* function, const char* message) {
    detail::FrontState* state = detail::active_state();
    char buffer[1024];
    std::snprintf(buffer, sizeof buffer, "%s:%d: %s: %s", file != nullptr ? file : "?",
                  line, function != nullptr ? function : "?", message != nullptr ? message : "");
    if (state != nullptr && state->host != nullptr) {
        state->host->log(7, "libc", buffer);
    }
    std::abort();
}

}  // namespace

void register_libc_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"malloc", address_of(&pk_malloc)},
        {"calloc", address_of(&pk_calloc)},
        {"realloc", address_of(&pk_realloc)},
        {"free", address_of(&pk_free)},
        {"memcpy", address_of(&pk_memcpy)},
        {"memmove", address_of(&pk_memmove)},
        {"memset", address_of(&pk_memset)},
        {"memcmp", address_of(&pk_memcmp)},
        {"strlen", address_of(&pk_strlen)},
        {"strnlen", address_of(&pk_strnlen)},
        {"strcmp", address_of(&pk_strcmp)},
        {"strncmp", address_of(&pk_strncmp)},
        {"strcpy", address_of(&pk_strcpy)},
        {"strncpy", address_of(&pk_strncpy)},
        {"strcat", address_of(&pk_strcat)},
        {"strchr", address_of(&pk_strchr)},
        {"strrchr", address_of(&pk_strrchr)},
        {"sinf", address_of(&pk_sinf)},
        {"cosf", address_of(&pk_cosf)},
        {"sqrtf", address_of(&pk_sqrtf)},
        {"fabsf", address_of(&pk_fabsf)},
        {"floorf", address_of(&pk_floorf)},
        {"ceilf", address_of(&pk_ceilf)},
        {"fmodf", address_of(&pk_fmodf)},
        {"__errno", address_of(&pk_errno)},
        {"abort", address_of(&pk_abort)},
        {"__stack_chk_fail", address_of(&pk_stack_chk_fail)},
        {"__assert2", address_of(&pk_assert2)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

}  // namespace peakarium::guest::detail
