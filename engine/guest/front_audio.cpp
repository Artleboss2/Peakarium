// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace peakarium::guest::detail {
namespace {

using aaudio_result_t = std::int32_t;
using aaudio_format_t = std::int32_t;
using aaudio_stream_state_t = std::int32_t;

constexpr aaudio_result_t kAaudioOk = 0;
constexpr aaudio_result_t kAaudioErrorDisconnected = -899;
constexpr aaudio_result_t kAaudioErrorIllegalArgument = -898;
constexpr aaudio_result_t kAaudioErrorInternal = -896;
constexpr aaudio_result_t kAaudioErrorInvalidState = -895;
constexpr aaudio_result_t kAaudioErrorInvalidHandle = -892;
constexpr aaudio_result_t kAaudioErrorUnimplemented = -890;
constexpr aaudio_result_t kAaudioErrorUnavailable = -889;
constexpr aaudio_result_t kAaudioErrorNoMemory = -887;
constexpr aaudio_result_t kAaudioErrorNull = -886;
constexpr aaudio_result_t kAaudioErrorTimeout = -885;
constexpr aaudio_result_t kAaudioErrorInvalidFormat = -883;

constexpr std::int32_t kAaudioFormatUnspecified = 0;
constexpr std::int32_t kAaudioFormatPcmI16 = 1;
constexpr std::int32_t kAaudioFormatPcmFloat = 2;

constexpr std::int32_t kAaudioDirectionOutput = 0;
constexpr std::int32_t kAaudioDirectionInput = 1;
constexpr std::int32_t kAaudioSharingModeExclusive = 0;
constexpr std::int32_t kAaudioSharingModeShared = 1;
constexpr std::int32_t kAaudioPerformanceNone = 10;
constexpr std::int32_t kAaudioPerformancePowerSaving = 11;
constexpr std::int32_t kAaudioPerformanceLowLatency = 12;
constexpr std::int32_t kAaudioPerformancePowerSavingOffloaded = 34;

constexpr aaudio_stream_state_t kStateUninitialized = 0;
constexpr aaudio_stream_state_t kStateOpen = 2;
constexpr aaudio_stream_state_t kStateStarted = 4;
constexpr aaudio_stream_state_t kStatePaused = 6;
constexpr aaudio_stream_state_t kStateFlushed = 8;
constexpr aaudio_stream_state_t kStateStopped = 10;
constexpr aaudio_stream_state_t kStateClosing = 11;
constexpr aaudio_stream_state_t kStateClosed = 12;

struct StreamConfig {
    std::int32_t direction = kAaudioDirectionOutput;
    std::int32_t sample_rate = 0;
    std::int32_t channel_count = 0;
    std::int32_t format = kAaudioFormatUnspecified;
    std::int32_t sharing_mode = kAaudioSharingModeShared;
    std::int32_t buffer_capacity = 0;
    std::int32_t frames_per_burst = 0;
    std::int32_t performance_mode = kAaudioPerformanceNone;
    std::int32_t usage = 0;
    std::int32_t content_type = 0;
    std::int32_t session_id = 0;
    std::int32_t privacy_sensitive = 0;
    std::int32_t frames_per_data_callback = 0;
    bool has_data_callback = false;
};

struct BuilderData {
    StreamConfig config;
};

struct StreamData {
    StreamConfig config;
    void* host_stream = nullptr;
    std::mutex mutex;
    aaudio_stream_state_t state = kStateOpen;
    std::int64_t frames_written = 0;
    std::int64_t frames_read = 0;
    std::int64_t last_time_ns = 0;
};

struct AaudioRegistry {
    std::mutex mutex;
    std::unordered_set<BuilderData*> builders;
    std::unordered_set<StreamData*> streams;
};

AaudioRegistry& registry() {
    static AaudioRegistry value;
    return value;
}

bool is_supported_format(std::int32_t format) {
    return format == kAaudioFormatPcmI16 || format == kAaudioFormatPcmFloat;
}

AudioHost* audio_host() {
    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr) return nullptr;
    return state->host->audio();
}

BuilderData* find_builder_locked(void* pointer) {
    if (pointer == nullptr) return nullptr;
    auto* builder = static_cast<BuilderData*>(pointer);
    return registry().builders.count(builder) != 0 ? builder : nullptr;
}

StreamData* find_stream_locked(void* pointer) {
    if (pointer == nullptr) return nullptr;
    auto* stream = static_cast<StreamData*>(pointer);
    return registry().streams.count(stream) != 0 ? stream : nullptr;
}

template <typename Fn>
void mutate_builder(void* builder, Fn&& fn) {
    if (builder == nullptr) return;
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    BuilderData* data = find_builder_locked(builder);
    if (data == nullptr) return;
    fn(data->config);
}

const char* pk_aaudio_convert_result_to_text(std::int32_t result) {
    switch (result) {
        case kAaudioOk:
            return "AAUDIO_OK";
        case kAaudioErrorDisconnected:
            return "AAUDIO_ERROR_DISCONNECTED";
        case kAaudioErrorIllegalArgument:
            return "AAUDIO_ERROR_ILLEGAL_ARGUMENT";
        case kAaudioErrorInternal:
            return "AAUDIO_ERROR_INTERNAL";
        case kAaudioErrorInvalidState:
            return "AAUDIO_ERROR_INVALID_STATE";
        case kAaudioErrorInvalidHandle:
            return "AAUDIO_ERROR_INVALID_HANDLE";
        case kAaudioErrorUnimplemented:
            return "AAUDIO_ERROR_UNIMPLEMENTED";
        case kAaudioErrorUnavailable:
            return "AAUDIO_ERROR_UNAVAILABLE";
        case kAaudioErrorNoMemory:
            return "AAUDIO_ERROR_NO_MEMORY";
        case kAaudioErrorNull:
            return "AAUDIO_ERROR_NULL";
        case kAaudioErrorTimeout:
            return "AAUDIO_ERROR_TIMEOUT";
        case kAaudioErrorInvalidFormat:
            return "AAUDIO_ERROR_INVALID_FORMAT";
        default:
            return "Unrecognized AAudio error";
    }
}

const char* pk_aaudio_convert_state_to_text(std::int32_t state) {
    switch (state) {
        case kStateUninitialized:
            return "AAUDIO_STREAM_STATE_UNINITIALIZED";
        case kStateOpen:
            return "AAUDIO_STREAM_STATE_OPEN";
        case kStateStarted:
            return "AAUDIO_STREAM_STATE_STARTED";
        case kStatePaused:
            return "AAUDIO_STREAM_STATE_PAUSED";
        case kStateFlushed:
            return "AAUDIO_STREAM_STATE_FLUSHED";
        case kStateStopped:
            return "AAUDIO_STREAM_STATE_STOPPED";
        case kStateClosing:
            return "AAUDIO_STREAM_STATE_CLOSING";
        case kStateClosed:
            return "AAUDIO_STREAM_STATE_CLOSED";
        default:
            return "AAUDIO_STREAM_STATE_UNKNOWN";
    }
}

std::int32_t pk_aaudio_create_stream_builder(void* builder_out) {
    if (builder_out == nullptr) return kAaudioErrorNull;
    auto* out = static_cast<void**>(builder_out);
    *out = nullptr;
    auto builder = std::make_unique<BuilderData>();
    BuilderData* raw = builder.get();
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        reg.builders.insert(raw);
    }
    *out = builder.release();
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_builder_delete(void* builder) {
    if (builder == nullptr) return kAaudioErrorInvalidHandle;
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    BuilderData* data = find_builder_locked(builder);
    if (data == nullptr) return kAaudioErrorInvalidHandle;
    reg.builders.erase(data);
    delete data;
    return kAaudioOk;
}

void pk_aaudio_stream_builder_set_device_id(void* builder, std::int32_t device_id) {
    (void)builder;
    (void)device_id;
}

void pk_aaudio_stream_builder_set_package_name(void* builder, const char* package_name) {
    (void)builder;
    (void)package_name;
}

void pk_aaudio_stream_builder_set_sample_rate(void* builder, std::int32_t rate) {
    mutate_builder(builder, [rate](StreamConfig& config) { config.sample_rate = rate; });
}

void pk_aaudio_stream_builder_set_channel_count(void* builder, std::int32_t channels) {
    mutate_builder(builder, [channels](StreamConfig& config) { config.channel_count = channels; });
}

void pk_aaudio_stream_builder_set_format(void* builder, std::int32_t format) {
    mutate_builder(builder, [format](StreamConfig& config) { config.format = format; });
}

void pk_aaudio_stream_builder_set_sharing_mode(void* builder, std::int32_t mode) {
    mutate_builder(builder, [mode](StreamConfig& config) { config.sharing_mode = mode; });
}

void pk_aaudio_stream_builder_set_direction(void* builder, std::int32_t direction) {
    mutate_builder(builder,
                   [direction](StreamConfig& config) { config.direction = direction; });
}

void pk_aaudio_stream_builder_set_buffer_capacity(void* builder, std::int32_t frames) {
    mutate_builder(builder,
                   [frames](StreamConfig& config) { config.buffer_capacity = frames; });
}

void pk_aaudio_stream_builder_set_performance_mode(void* builder, std::int32_t mode) {
    mutate_builder(builder,
                   [mode](StreamConfig& config) { config.performance_mode = mode; });
}

void pk_aaudio_stream_builder_set_usage(void* builder, std::int32_t usage) {
    mutate_builder(builder, [usage](StreamConfig& config) { config.usage = usage; });
}

void pk_aaudio_stream_builder_set_content_type(void* builder, std::int32_t content_type) {
    mutate_builder(builder,
                   [content_type](StreamConfig& config) { config.content_type = content_type; });
}

void pk_aaudio_stream_builder_set_session_id(void* builder, std::int32_t session_id) {
    mutate_builder(builder,
                   [session_id](StreamConfig& config) { config.session_id = session_id; });
}

void pk_aaudio_stream_builder_set_privacy_sensitive(void* builder, std::uint8_t sensitive) {
    const std::int32_t value = sensitive != 0 ? 1 : 0;
    mutate_builder(builder,
                   [value](StreamConfig& config) { config.privacy_sensitive = value; });
}

void pk_aaudio_stream_builder_set_data_callback(void* builder, void* callback, void* user_data) {
    (void)user_data;
    const bool has_callback = callback != nullptr;
    mutate_builder(builder, [has_callback](StreamConfig& config) {
        config.has_data_callback = has_callback;
    });
}

void pk_aaudio_stream_builder_set_error_callback(void* builder, void* callback, void* user_data) {
    (void)builder;
    (void)callback;
    (void)user_data;
}

std::int32_t pk_aaudio_stream_builder_open_stream(void* builder, void* stream_out) {
    if (stream_out == nullptr) return kAaudioErrorNull;
    auto* out = static_cast<void**>(stream_out);
    *out = nullptr;
    if (builder == nullptr) return kAaudioErrorInvalidHandle;

    StreamConfig requested;
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        BuilderData* data = find_builder_locked(builder);
        if (data == nullptr) return kAaudioErrorInvalidHandle;
        requested = data->config;
    }
    if (requested.direction == kAaudioDirectionInput) return kAaudioErrorUnimplemented;
    if (requested.direction != kAaudioDirectionOutput) return kAaudioErrorIllegalArgument;
    if (requested.sharing_mode != kAaudioSharingModeExclusive &&
        requested.sharing_mode != kAaudioSharingModeShared) {
        return kAaudioErrorIllegalArgument;
    }
    if (requested.performance_mode != kAaudioPerformanceNone &&
        requested.performance_mode != kAaudioPerformancePowerSaving &&
        requested.performance_mode != kAaudioPerformanceLowLatency &&
        requested.performance_mode != kAaudioPerformancePowerSavingOffloaded) {
        return kAaudioErrorIllegalArgument;
    }
    if (requested.has_data_callback) return kAaudioErrorUnimplemented;

    StreamConfig config = requested;
    if (config.format == kAaudioFormatUnspecified) config.format = kAaudioFormatPcmI16;
    if (!is_supported_format(config.format)) return kAaudioErrorInvalidFormat;
    if (config.sample_rate == 0) config.sample_rate = 48000;
    if (config.channel_count == 0) config.channel_count = 2;
    if (config.sample_rate < 0 || config.sample_rate > 384000) {
        return kAaudioErrorIllegalArgument;
    }
    if (config.channel_count < 1 || config.channel_count > 8) {
        return kAaudioErrorIllegalArgument;
    }
    if (config.buffer_capacity < 0) return kAaudioErrorIllegalArgument;

    AudioHost* audio = audio_host();
    if (audio == nullptr) return kAaudioErrorUnavailable;
    const int host_format =
        config.format == kAaudioFormatPcmFloat ? kAudioFormatPcmFloat : kAudioFormatPcmI16;
    void* host_stream = audio->open_output(config.sample_rate, config.channel_count, host_format);
    if (host_stream == nullptr) return kAaudioErrorUnavailable;

    if (config.buffer_capacity == 0) config.buffer_capacity = 256;
    config.frames_per_burst = config.buffer_capacity >= 2 ? config.buffer_capacity / 2 : 1;
    if (config.frames_per_data_callback < 0) config.frames_per_data_callback = 0;

    auto stream = std::make_unique<StreamData>();
    stream->config = config;
    stream->host_stream = host_stream;
    stream->state = kStateOpen;
    StreamData* raw = stream.get();
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        reg.streams.insert(raw);
    }
    *out = stream.release();
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_read(void* stream_ptr, void* buffer, std::int32_t frames,
                                   std::int64_t timeout_ns) {
    (void)buffer;
    (void)frames;
    (void)timeout_ns;
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    if (find_stream_locked(stream_ptr) == nullptr) return kAaudioErrorInvalidHandle;
    return kAaudioErrorUnimplemented;
}

std::int32_t pk_aaudio_stream_write(void* stream_ptr, const void* buffer, std::int32_t frames,
                                    std::int64_t timeout_ns) {
    (void)timeout_ns;
    if (frames < 0) return kAaudioErrorIllegalArgument;
    if (buffer == nullptr && frames > 0) return kAaudioErrorNull;
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state != kStateStarted) return kAaudioErrorInvalidState;
    if (frames == 0) return 0;
    AudioHost* audio = audio_host();
    if (audio == nullptr || stream->host_stream == nullptr) return kAaudioErrorUnavailable;
    const std::int32_t written = audio->write(stream->host_stream, buffer, frames);
    if (written < 0) return kAaudioErrorInternal;
    if (written > frames) return kAaudioErrorInternal;
    stream->frames_written += written;
    stream->last_time_ns += 1000000;
    return written;
}

std::int32_t pk_aaudio_stream_get_sample_rate(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.sample_rate : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_hardware_sample_rate(void* stream_ptr) {
    return pk_aaudio_stream_get_sample_rate(stream_ptr);
}

std::int32_t pk_aaudio_stream_get_channel_count(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.channel_count : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_hardware_channel_count(void* stream_ptr) {
    return pk_aaudio_stream_get_channel_count(stream_ptr);
}

std::int32_t pk_aaudio_stream_get_buffer_size(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.buffer_capacity : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_buffer_capacity(void* stream_ptr) {
    return pk_aaudio_stream_get_buffer_size(stream_ptr);
}

std::int32_t pk_aaudio_stream_get_frames_per_burst(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.frames_per_burst : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_frames_per_data_callback(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    return stream->config.frames_per_data_callback;
}

void pk_aaudio_stream_builder_set_frames_per_data_callback(void* builder,
                                                           std::int32_t frames) {
    mutate_builder(builder, [frames](StreamConfig& config) {
        config.frames_per_data_callback = frames;
    });
}

std::int32_t pk_aaudio_stream_get_x_run_count(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? 0 : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_device_id(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? 0 : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_format(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.format : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_hardware_format(void* stream_ptr) {
    return pk_aaudio_stream_get_format(stream_ptr);
}

std::int32_t pk_aaudio_stream_get_sharing_mode(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.sharing_mode : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_performance_mode(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.performance_mode : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_direction(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->config.direction : kAaudioErrorInvalidHandle;
}

std::int64_t pk_aaudio_stream_get_frames_written(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->frames_written : kAaudioErrorInvalidHandle;
}

std::int64_t pk_aaudio_stream_get_frames_read(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->frames_read : kAaudioErrorInvalidHandle;
}

std::int32_t pk_aaudio_stream_get_state(void* stream_ptr) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    return stream != nullptr ? stream->state : kStateUninitialized;
}

std::int32_t pk_aaudio_stream_request_start(void* stream_ptr) {
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state == kStateStarted) return kAaudioOk;
    if (stream->state != kStateOpen && stream->state != kStatePaused &&
        stream->state != kStateFlushed && stream->state != kStateStopped) {
        return kAaudioErrorInvalidState;
    }
    AudioHost* audio = audio_host();
    if (audio == nullptr || stream->host_stream == nullptr) return kAaudioErrorUnavailable;
    if (!audio->start(stream->host_stream)) return kAaudioErrorInternal;
    stream->state = kStateStarted;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_request_pause(void* stream_ptr) {
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state == kStatePaused) return kAaudioOk;
    if (stream->state != kStateStarted) return kAaudioErrorInvalidState;
    AudioHost* audio = audio_host();
    if (audio == nullptr || stream->host_stream == nullptr) return kAaudioErrorUnavailable;
    if (!audio->pause(stream->host_stream)) return kAaudioErrorInternal;
    stream->state = kStatePaused;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_request_stop(void* stream_ptr) {
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state == kStateStopped) return kAaudioOk;
    if (stream->state != kStateStarted && stream->state != kStatePaused) {
        return kAaudioErrorInvalidState;
    }
    AudioHost* audio = audio_host();
    if (audio == nullptr || stream->host_stream == nullptr) return kAaudioErrorUnavailable;
    if (!audio->stop(stream->host_stream)) return kAaudioErrorInternal;
    stream->state = kStateStopped;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_request_flush(void* stream_ptr) {
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state == kStateStarted) return kAaudioErrorInvalidState;
    if (stream->state != kStateOpen && stream->state != kStatePaused &&
        stream->state != kStateStopped && stream->state != kStateFlushed) {
        return kAaudioErrorInvalidState;
    }
    AudioHost* audio = audio_host();
    if (audio == nullptr || stream->host_stream == nullptr) return kAaudioErrorUnavailable;
    if (!audio->flush(stream->host_stream)) return kAaudioErrorInternal;
    stream->frames_written = 0;
    stream->state = kStateFlushed;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_close(void* stream_ptr) {
    if (stream_ptr == nullptr) return kAaudioErrorNull;
    auto& reg = registry();
    StreamData* stream = nullptr;
    std::int32_t old_state = kStateOpen;
    {
        std::lock_guard<std::mutex> lock(reg.mutex);
        stream = find_stream_locked(stream_ptr);
        if (stream == nullptr) return kAaudioErrorInvalidHandle;
        old_state = stream->state;
        reg.streams.erase(stream);
        stream->state = kStateClosing;
        AudioHost* audio = audio_host();
        if (audio != nullptr && stream->host_stream != nullptr) {
            if (old_state == kStateStarted || old_state == kStatePaused) {
                (void)audio->stop(stream->host_stream);
            }
            audio->close(stream->host_stream);
            stream->host_stream = nullptr;
        }
    }
    stream->state = kStateClosed;
    delete stream;
    return kAaudioOk;
}

std::int32_t stream_set_buffer_size(void* stream_ptr, std::int32_t frames) {
    if (frames < 0) return kAaudioErrorIllegalArgument;
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (frames > stream->config.buffer_capacity) return kAaudioErrorIllegalArgument;
    stream->config.buffer_capacity = frames;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_get_timestamp(void* stream_ptr, std::int32_t clock_id,
                                           std::int64_t* frame_position,
                                           std::int64_t* time_nanoseconds) {
    (void)clock_id;
    if (frame_position == nullptr || time_nanoseconds == nullptr) return kAaudioErrorNull;
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (stream->state != kStateStarted && stream->state != kStatePaused) {
        return kAaudioErrorInvalidState;
    }
    *frame_position = stream->frames_written;
    *time_nanoseconds = stream->last_time_ns;
    return kAaudioOk;
}

std::int32_t pk_aaudio_stream_wait_for_state_change(void* stream_ptr, std::int32_t input_state,
                                                    std::int32_t* next_state,
                                                    std::int64_t timeout_ns) {
    (void)timeout_ns;
    std::lock_guard<std::mutex> lock(registry().mutex);
    StreamData* stream = find_stream_locked(stream_ptr);
    if (stream == nullptr) return kAaudioErrorInvalidHandle;
    if (next_state != nullptr) *next_state = stream->state;
    (void)input_state;
    return kAaudioOk;
}

}  // namespace

void register_aaudio_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"AAudio_convertResultToText", address_of(&pk_aaudio_convert_result_to_text)},
        {"AAudio_convertStreamStateToText", address_of(&pk_aaudio_convert_state_to_text)},
        {"AAudio_createStreamBuilder", address_of(&pk_aaudio_create_stream_builder)},
        {"AAudioStreamBuilder_delete", address_of(&pk_aaudio_stream_builder_delete)},
        {"AAudioStreamBuilder_setDeviceId", address_of(&pk_aaudio_stream_builder_set_device_id)},
        {"AAudioStreamBuilder_setPackageName",
         address_of(&pk_aaudio_stream_builder_set_package_name)},
        {"AAudioStreamBuilder_openStream", address_of(&pk_aaudio_stream_builder_open_stream)},
        {"AAudioStreamBuilder_setSampleRate",
         address_of(&pk_aaudio_stream_builder_set_sample_rate)},
        {"AAudioStreamBuilder_setChannelCount",
         address_of(&pk_aaudio_stream_builder_set_channel_count)},
        {"AAudioStreamBuilder_setSamplesPerFrame",
         address_of(&pk_aaudio_stream_builder_set_channel_count)},
        {"AAudioStreamBuilder_setFormat", address_of(&pk_aaudio_stream_builder_set_format)},
        {"AAudioStreamBuilder_setSharingMode",
         address_of(&pk_aaudio_stream_builder_set_sharing_mode)},
        {"AAudioStreamBuilder_setDirection",
         address_of(&pk_aaudio_stream_builder_set_direction)},
        {"AAudioStreamBuilder_setBufferCapacityInFrames",
         address_of(&pk_aaudio_stream_builder_set_buffer_capacity)},
        {"AAudioStreamBuilder_setPerformanceMode",
         address_of(&pk_aaudio_stream_builder_set_performance_mode)},
        {"AAudioStreamBuilder_setUsage", address_of(&pk_aaudio_stream_builder_set_usage)},
        {"AAudioStreamBuilder_setContentType",
         address_of(&pk_aaudio_stream_builder_set_content_type)},
        {"AAudioStreamBuilder_setSessionId",
         address_of(&pk_aaudio_stream_builder_set_session_id)},
        {"AAudioStreamBuilder_setPrivacySensitive",
         address_of(&pk_aaudio_stream_builder_set_privacy_sensitive)},
        {"AAudioStreamBuilder_setDataCallback",
         address_of(&pk_aaudio_stream_builder_set_data_callback)},
        {"AAudioStreamBuilder_setErrorCallback",
         address_of(&pk_aaudio_stream_builder_set_error_callback)},
        {"AAudioStreamBuilder_setFramesPerDataCallback",
         address_of(&pk_aaudio_stream_builder_set_frames_per_data_callback)},
        {"AAudioStream_read", address_of(&pk_aaudio_stream_read)},
        {"AAudioStream_write", address_of(&pk_aaudio_stream_write)},
        {"AAudioStream_getSampleRate", address_of(&pk_aaudio_stream_get_sample_rate)},
        {"AAudioStream_getHardwareSampleRate",
         address_of(&pk_aaudio_stream_get_hardware_sample_rate)},
        {"AAudioStream_getChannelCount", address_of(&pk_aaudio_stream_get_channel_count)},
        {"AAudioStream_getHardwareChannelCount",
         address_of(&pk_aaudio_stream_get_hardware_channel_count)},
        {"AAudioStream_getBufferSizeInFrames", address_of(&pk_aaudio_stream_get_buffer_size)},
        {"AAudioStream_getBufferCapacityInFrames",
         address_of(&pk_aaudio_stream_get_buffer_capacity)},
        {"AAudioStream_getFramesPerBurst", address_of(&pk_aaudio_stream_get_frames_per_burst)},
        {"AAudioStream_getFramesPerDataCallback",
         address_of(&pk_aaudio_stream_get_frames_per_data_callback)},
        {"AAudioStream_getXRunCount", address_of(&pk_aaudio_stream_get_x_run_count)},
        {"AAudioStream_getDeviceId", address_of(&pk_aaudio_stream_get_device_id)},
        {"AAudioStream_getFormat", address_of(&pk_aaudio_stream_get_format)},
        {"AAudioStream_getHardwareFormat", address_of(&pk_aaudio_stream_get_hardware_format)},
        {"AAudioStream_getSharingMode", address_of(&pk_aaudio_stream_get_sharing_mode)},
        {"AAudioStream_getPerformanceMode", address_of(&pk_aaudio_stream_get_performance_mode)},
        {"AAudioStream_getDirection", address_of(&pk_aaudio_stream_get_direction)},
        {"AAudioStream_getFramesWritten", address_of(&pk_aaudio_stream_get_frames_written)},
        {"AAudioStream_getFramesRead", address_of(&pk_aaudio_stream_get_frames_read)},
        {"AAudioStream_getState", address_of(&pk_aaudio_stream_get_state)},
        {"AAudioStream_requestStart", address_of(&pk_aaudio_stream_request_start)},
        {"AAudioStream_requestPause", address_of(&pk_aaudio_stream_request_pause)},
        {"AAudioStream_requestStop", address_of(&pk_aaudio_stream_request_stop)},
        {"AAudioStream_requestFlush", address_of(&pk_aaudio_stream_request_flush)},
        {"AAudioStream_close", address_of(&pk_aaudio_stream_close)},
        {"AAudioStream_release", address_of(&pk_aaudio_stream_close)},
        {"AAudioStream_setBufferSizeInFrames", address_of(&stream_set_buffer_size)},
        {"AAudioStream_getTimestamp", address_of(&pk_aaudio_stream_get_timestamp)},
        {"AAudioStream_waitForStateChange",
         address_of(&pk_aaudio_stream_wait_for_state_change)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

void shutdown_aaudio_front() {
    auto& reg = registry();
    std::vector<StreamData*> streams;
    {
        std::lock_guard<std::mutex> lock(reg.mutex);
        streams.assign(reg.streams.begin(), reg.streams.end());
        reg.streams.clear();
    }
    AudioHost* audio = audio_host();
    for (StreamData* stream : streams) {
        if (audio != nullptr && stream->host_stream != nullptr) {
            (void)audio->stop(stream->host_stream);
            audio->close(stream->host_stream);
        }
        delete stream;
    }
    std::vector<BuilderData*> builders;
    {
        std::lock_guard<std::mutex> lock(reg.mutex);
        builders.assign(reg.builders.begin(), reg.builders.end());
        reg.builders.clear();
    }
    for (BuilderData* builder : builders) delete builder;
}

}  // namespace peakarium::guest::detail
