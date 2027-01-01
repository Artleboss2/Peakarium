// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace peakarium::guest::detail {
namespace {

using SLresult = std::uint32_t;
using SLboolean = std::uint8_t;

constexpr SLresult kSlSuccess = 0;
constexpr SLresult kSlPreconditionViolated = 1;
constexpr SLresult kSlParameterInvalid = 2;
constexpr SLresult kSlMemoryFailure = 3;
constexpr SLresult kSlResourceError = 4;
constexpr SLresult kSlFeatureUnsupported = 12;
constexpr SLresult kSlInternalError = 13;

constexpr std::uint32_t kObjectStateUnrealized = 1;
constexpr std::uint32_t kObjectStateRealized = 2;

constexpr std::uint32_t kPlayStateStopped = 1;
constexpr std::uint32_t kPlayStatePaused = 2;
constexpr std::uint32_t kPlayStatePlaying = 3;

constexpr std::uint32_t kDataLocatorOutputMix = 4;
constexpr std::uint32_t kDataLocatorAndroidSimpleBufferQueue = 0x800007BD;
constexpr std::uint32_t kDataFormatPcm = 2;
constexpr std::uint32_t kByteOrderLittleEndian = 2;

struct Uuid {
    std::uint32_t time_low;
    std::uint16_t time_mid;
    std::uint16_t time_hi_and_version;
    std::uint8_t clock_seq[2];
    std::uint8_t node[6];
};

const Uuid g_uuid_engine = {0x05000001, 0x0000, 0x1000, {0x80, 0x00}, {0x00, 0x02, 0x00, 0x00, 0x00, 0x01}};
const Uuid g_uuid_play = {0x05000004, 0x0000, 0x1000, {0x80, 0x00}, {0x00, 0x02, 0x00, 0x00, 0x00, 0x02}};
const Uuid g_uuid_bufferqueue = {0x05000005, 0x0000, 0x1000, {0x80, 0x00}, {0x00, 0x02, 0x00, 0x00, 0x00, 0x04}};
const Uuid g_uuid_android_simple_buffer_queue = {
    0x2A6E3A6A, 0x0000, 0x1000, {0x80, 0x00}, {0x00, 0x02, 0x00, 0x00, 0x00, 0x05}};

// The NDK declares SL_IID_* as `const SLInterfaceID` variables whose value
// points to a private UUID. Guest code loads the variable, so the host table
// exposes the address of the variable.
const void* const g_sl_iid_engine = &g_uuid_engine;
const void* const g_sl_iid_play = &g_uuid_play;
const void* const g_sl_iid_bufferqueue = &g_uuid_bufferqueue;
const void* const g_sl_iid_android_simple_buffer_queue = &g_uuid_android_simple_buffer_queue;

struct SLObjectVtable {
    SLresult (*Realize)(void* self, SLboolean async);
    SLresult (*Resume)(void* self, SLboolean async);
    SLresult (*GetState)(void* self, std::uint32_t* state);
    SLresult (*GetInterface)(void* self, const void* iid, void** interface_out);
    SLresult (*Destroy)(void* self);
};

struct SLPlayVtable {
    SLresult (*SetPlayState)(void* self, std::uint32_t state);
    SLresult (*GetPlayState)(void* self, std::uint32_t* state);
    SLresult (*GetPosition)(void* self, std::uint32_t* position);
    SLresult (*GetDuration)(void* self, std::uint32_t* duration);
};

struct SLBufferQueueVtable {
    SLresult (*Enqueue)(void* self, const void* buffer, std::uint32_t size);
    SLresult (*Clear)(void* self);
    SLresult (*GetState)(void* self, void* state);
    SLresult (*RegisterCallback)(void* self, void* callback, void* context);
};

struct Engine;
struct OutputMix;
struct Player;

struct SLEngineVtable {
    SLresult (*CreateLEDDevice)(void* self, void* out, std::uint32_t device_id,
                                std::uint32_t num_interfaces, const void* ids,
                                const void* required);
    SLresult (*CreateVibraDevice)(void* self, void* out, std::uint32_t device_id,
                                  std::uint32_t num_interfaces, const void* ids,
                                  const void* required);
    SLresult (*CreateAudioPlayer)(void* self, void* player_out, const void* source,
                                  const void* sink, std::uint32_t num_interfaces, const void* ids,
                                  const void* required);
    SLresult (*CreateAudioRecorder)(void* self, void* recorder_out, const void* source,
                                    const void* sink, std::uint32_t num_interfaces,
                                    const void* ids, const void* required);
    SLresult (*CreateMidiPlayer)(void* self, void* player_out, const void* midi_source,
                                 const void* bank_source, const void* audio_sink,
                                 const void* vibra_sink, const void* led_sink,
                                 std::uint32_t num_interfaces, const void* ids,
                                 const void* required);
    SLresult (*CreateListener)(void* self, void* listener_out, std::uint32_t num_interfaces,
                               const void* ids, const void* required);
    SLresult (*Create3DGroup)(void* self, void* group_out, std::uint32_t num_interfaces,
                              const void* ids, const void* required);
    SLresult (*CreateOutputMix)(void* self, void* mix_out, std::uint32_t num_interfaces,
                                const void* ids, const void* required);
    SLresult (*CreateMetadataExtractor)(void* self, void* extractor_out, const void* data_source,
                                        std::uint32_t num_interfaces, const void* ids,
                                        const void* required);
    SLresult (*CreateExtensionObject)(void* self, void* object_out, void* parameters,
                                      std::uint32_t object_id, std::uint32_t num_interfaces,
                                      const void* ids, const void* required);
    SLresult (*QueryNumSupportedInterfaces)(void* self, std::uint32_t object_id,
                                            std::uint32_t* count);
    SLresult (*QuerySupportedInterfaces)(void* self, std::uint32_t object_id, std::uint32_t index,
                                         void** interface_id_out);
    SLresult (*QueryNumSupportedExtensions)(void* self, std::uint32_t* count);
    SLresult (*QuerySupportedExtension)(void* self, std::uint32_t index, char* name,
                                        std::int16_t* name_length);
    SLresult (*IsExtensionSupported)(void* self, const char* name, SLboolean* supported);
};

struct EngineInterface {
    const SLEngineVtable* vtable;
    Engine* owner;
};

struct Engine {
    const SLObjectVtable* vtable;
    std::uint32_t state;
    EngineInterface engine_interface;
};

struct OutputMix {
    const SLObjectVtable* vtable;
    std::uint32_t state;
};

struct PlayInterface {
    const SLPlayVtable* vtable;
    Player* owner;
};

struct BufferQueueInterface {
    const SLBufferQueueVtable* vtable;
    Player* owner;
};

struct Player {
    const SLObjectVtable* vtable;
    std::uint32_t state;
    std::uint32_t play_state;
    std::uint32_t sample_rate;
    std::uint32_t channels;
    std::uint32_t bytes_per_frame;
    std::uint32_t queue_index;
    std::int64_t frames_written;
    void* host_stream;
    PlayInterface play;
    BufferQueueInterface buffer_queue;
    std::vector<std::vector<std::uint8_t>> pending;
};

// Vtables are defined after the object methods below.
extern const SLObjectVtable g_engine_object_vtable;
extern const SLEngineVtable g_engine_vtable;
extern const SLObjectVtable g_mix_vtable;
extern const SLObjectVtable g_player_object_vtable;
extern const SLPlayVtable g_play_vtable;
extern const SLBufferQueueVtable g_queue_vtable;

struct OpenslRegistry {
    std::mutex mutex;
    std::unordered_set<Engine*> engines;
    std::unordered_set<OutputMix*> mixes;
    std::unordered_set<Player*> players;
};

OpenslRegistry& registry() {
    static OpenslRegistry value;
    return value;
}

Engine* find_engine_locked(const void* pointer) {
    if (pointer == nullptr) return nullptr;
    auto* engine = static_cast<Engine*>(const_cast<void*>(pointer));
    return registry().engines.count(engine) != 0 ? engine : nullptr;
}

OutputMix* find_mix_locked(const void* pointer) {
    if (pointer == nullptr) return nullptr;
    auto* mix = static_cast<OutputMix*>(const_cast<void*>(pointer));
    return registry().mixes.count(mix) != 0 ? mix : nullptr;
}

Player* find_player_locked(const void* pointer) {
    if (pointer == nullptr) return nullptr;
    auto* player = static_cast<Player*>(const_cast<void*>(pointer));
    return registry().players.count(player) != 0 ? player : nullptr;
}

bool is_iid(const void* iid, const void* expected) { return iid == expected; }

bool supported_player_iid(const void* iid) {
    return is_iid(iid, g_sl_iid_play) || is_iid(iid, g_sl_iid_bufferqueue) ||
           is_iid(iid, g_sl_iid_android_simple_buffer_queue);
}

AudioHost* audio_host() {
    FrontState* state = active_state();
    if (state == nullptr || state->host == nullptr) return nullptr;
    return state->host->audio();
}

SLresult validate_player_interfaces(const void* ids, std::uint32_t count) {
    if (count == 0) return kSlSuccess;
    if (ids == nullptr) return kSlParameterInvalid;
    const auto* interfaces = static_cast<const void* const*>(ids);
    for (std::uint32_t index = 0; index < count; ++index) {
        if (!supported_player_iid(interfaces[index])) return kSlFeatureUnsupported;
    }
    return kSlSuccess;
}

// Caller holds the registry mutex.
SLresult write_frames_locked(Player* player, const std::uint8_t* data, std::uint32_t size) {
    if (player->bytes_per_frame == 0 || data == nullptr || size == 0) {
        return kSlParameterInvalid;
    }
    const std::uint32_t frames = size / player->bytes_per_frame;
    if (frames == 0) return kSlParameterInvalid;
    if (player->play_state != kPlayStatePlaying) return kSlSuccess;
    AudioHost* audio = audio_host();
    if (audio == nullptr || player->host_stream == nullptr) return kSlInternalError;
    std::uint32_t remaining = frames;
    const std::uint8_t* cursor = data;
    while (remaining > 0) {
        const std::int32_t written = audio->write(player->host_stream, cursor,
                                                  static_cast<std::int32_t>(remaining));
        if (written <= 0 || static_cast<std::uint32_t>(written) > remaining) {
            return kSlInternalError;
        }
        remaining -= static_cast<std::uint32_t>(written);
        cursor += static_cast<std::size_t>(written) * player->bytes_per_frame;
    }
    player->frames_written += frames;
    return kSlSuccess;
}

SLresult flush_pending_locked(Player* player) {
    std::vector<std::vector<std::uint8_t>> pending = std::move(player->pending);
    player->pending.clear();
    for (const auto& buffer : pending) {
        const SLresult result = write_frames_locked(player, buffer.data(),
                                                    static_cast<std::uint32_t>(buffer.size()));
        if (result != kSlSuccess) return result;
    }
    return kSlSuccess;
}

// --- Engine object -------------------------------------------------------

SLresult engine_realize(void* self, SLboolean async) {
    (void)async;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Engine* engine = find_engine_locked(self);
    if (engine == nullptr) return kSlParameterInvalid;
    engine->state = kObjectStateRealized;
    return kSlSuccess;
}

SLresult engine_resume(void* self, SLboolean async) {
    (void)async;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Engine* engine = find_engine_locked(self);
    if (engine == nullptr) return kSlParameterInvalid;
    return engine->state == kObjectStateRealized ? kSlSuccess : kSlPreconditionViolated;
}

SLresult engine_get_state(void* self, std::uint32_t* state) {
    if (state == nullptr) return kSlParameterInvalid;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Engine* engine = find_engine_locked(self);
    if (engine == nullptr) return kSlParameterInvalid;
    *state = engine->state;
    return kSlSuccess;
}

SLresult engine_get_interface(void* self, const void* iid, void** interface_out) {
    if (interface_out == nullptr) return kSlParameterInvalid;
    *interface_out = nullptr;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Engine* engine = find_engine_locked(self);
    if (engine == nullptr) return kSlParameterInvalid;
    if (!is_iid(iid, g_sl_iid_engine)) return kSlFeatureUnsupported;
    *interface_out = &engine->engine_interface;
    return kSlSuccess;
}

SLresult engine_destroy(void* self) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    Engine* engine = find_engine_locked(self);
    if (engine == nullptr) return kSlParameterInvalid;
    registry().engines.erase(engine);
    delete engine;
    return kSlSuccess;
}

// --- Engine interface ----------------------------------------------------

Engine* engine_from_interface_locked(void* self) {
    if (self == nullptr) return nullptr;
    auto* iface = static_cast<EngineInterface*>(self);
    return find_engine_locked(iface->owner);
}

SLresult unsupported_engine_call(void* self) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    if (engine_from_interface_locked(self) == nullptr) return kSlParameterInvalid;
    return kSlFeatureUnsupported;
}

SLresult create_led_device(void* self, void* out, std::uint32_t device_id,
                           std::uint32_t num_interfaces, const void* ids, const void* required) {
    (void)device_id;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_vibra_device(void* self, void* out, std::uint32_t device_id,
                             std::uint32_t num_interfaces, const void* ids,
                             const void* required) {
    (void)device_id;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_audio_player(void* self, void* player_out, const void* source,
                             const void* sink, std::uint32_t num_interfaces, const void* ids,
                             const void* required);

SLresult create_audio_recorder(void* self, void* out, const void* source, const void* sink,
                               std::uint32_t num_interfaces, const void* ids,
                               const void* required) {
    (void)source;
    (void)sink;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_midi_player(void* self, void* out, const void* midi_source,
                            const void* bank_source, const void* audio_sink,
                            const void* vibra_sink, const void* led_sink,
                            std::uint32_t num_interfaces, const void* ids, const void* required) {
    (void)midi_source;
    (void)bank_source;
    (void)audio_sink;
    (void)vibra_sink;
    (void)led_sink;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_listener(void* self, void* out, std::uint32_t num_interfaces, const void* ids,
                         const void* required) {
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_3d_group(void* self, void* out, std::uint32_t num_interfaces, const void* ids,
                         const void* required) {
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_output_mix(void* self, void* mix_out, std::uint32_t num_interfaces,
                           const void* ids, const void* required) {
    (void)required;
    if (mix_out == nullptr) return kSlParameterInvalid;
    auto* out = static_cast<void**>(mix_out);
    *out = nullptr;
    if (num_interfaces != 0) {
        if (ids == nullptr) return kSlParameterInvalid;
        const auto* interfaces = static_cast<const void* const*>(ids);
        for (std::uint32_t index = 0; index < num_interfaces; ++index) {
            (void)interfaces[index];
            return kSlFeatureUnsupported;
        }
    }
    auto mix = std::make_unique<OutputMix>();
    OutputMix* raw = mix.get();
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        Engine* engine = engine_from_interface_locked(self);
        if (engine == nullptr) return kSlParameterInvalid;
        if (engine->state != kObjectStateRealized) return kSlPreconditionViolated;
        mix->vtable = &g_mix_vtable;
        mix->state = kObjectStateUnrealized;
        reg.mixes.insert(raw);
    }
    *out = mix.release();
    return kSlSuccess;
}

SLresult create_metadata_extractor(void* self, void* out, const void* data_source,
                                   std::uint32_t num_interfaces, const void* ids,
                                   const void* required) {
    (void)data_source;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult create_extension_object(void* self, void* out, void* parameters, std::uint32_t object_id,
                                 std::uint32_t num_interfaces, const void* ids,
                                 const void* required) {
    (void)parameters;
    (void)object_id;
    (void)num_interfaces;
    (void)ids;
    (void)required;
    if (out != nullptr) *static_cast<void**>(out) = nullptr;
    return unsupported_engine_call(self);
}

SLresult query_num_interfaces(void* self, std::uint32_t object_id, std::uint32_t* count) {
    (void)object_id;
    if (count != nullptr) *count = 0;
    return unsupported_engine_call(self);
}

SLresult query_supported_interfaces(void* self, std::uint32_t object_id, std::uint32_t index,
                                    void** interface_id_out) {
    (void)object_id;
    (void)index;
    if (interface_id_out != nullptr) *interface_id_out = nullptr;
    return unsupported_engine_call(self);
}

SLresult query_num_extensions(void* self, std::uint32_t* count) {
    if (count != nullptr) *count = 0;
    return unsupported_engine_call(self);
}

SLresult query_supported_extension(void* self, std::uint32_t index, char* name,
                                   std::int16_t* name_length) {
    (void)index;
    (void)name;
    if (name_length != nullptr) *name_length = 0;
    return unsupported_engine_call(self);
}

SLresult is_extension_supported(void* self, const char* name, SLboolean* supported) {
    (void)name;
    if (supported != nullptr) *supported = 0;
    return unsupported_engine_call(self);
}

// --- Output mix ----------------------------------------------------------

SLresult mix_realize(void* self, SLboolean async) {
    (void)async;
    std::lock_guard<std::mutex> lock(registry().mutex);
    OutputMix* mix = find_mix_locked(self);
    if (mix == nullptr) return kSlParameterInvalid;
    mix->state = kObjectStateRealized;
    return kSlSuccess;
}

SLresult mix_resume(void* self, SLboolean async) {
    (void)async;
    std::lock_guard<std::mutex> lock(registry().mutex);
    OutputMix* mix = find_mix_locked(self);
    if (mix == nullptr) return kSlParameterInvalid;
    return mix->state == kObjectStateRealized ? kSlSuccess : kSlPreconditionViolated;
}

SLresult mix_get_state(void* self, std::uint32_t* state) {
    if (state == nullptr) return kSlParameterInvalid;
    std::lock_guard<std::mutex> lock(registry().mutex);
    OutputMix* mix = find_mix_locked(self);
    if (mix == nullptr) return kSlParameterInvalid;
    *state = mix->state;
    return kSlSuccess;
}

SLresult mix_get_interface(void* self, const void* iid, void** interface_out) {
    (void)iid;
    if (interface_out == nullptr) return kSlParameterInvalid;
    *interface_out = nullptr;
    std::lock_guard<std::mutex> lock(registry().mutex);
    if (find_mix_locked(self) == nullptr) return kSlParameterInvalid;
    return kSlFeatureUnsupported;
}

SLresult mix_destroy(void* self) {
    std::lock_guard<std::mutex> lock(registry().mutex);
    OutputMix* mix = find_mix_locked(self);
    if (mix == nullptr) return kSlParameterInvalid;
    registry().mixes.erase(mix);
    delete mix;
    return kSlSuccess;
}

// --- Audio player --------------------------------------------------------

SLresult create_audio_player(void* self, void* player_out, const void* source,
                             const void* sink, std::uint32_t num_interfaces, const void* ids,
                             const void* required) {
    (void)required;
    if (player_out == nullptr) return kSlParameterInvalid;
    auto* out = static_cast<void**>(player_out);
    *out = nullptr;
    if (source == nullptr) return kSlParameterInvalid;
    const SLresult interfaces = validate_player_interfaces(ids, num_interfaces);
    if (interfaces != kSlSuccess) return interfaces;

    const auto* source_bytes = static_cast<const std::uint8_t*>(source);
    const void* locator = nullptr;
    const void* format = nullptr;
    std::memcpy(&locator, source_bytes + 0, sizeof locator);
    std::memcpy(&format, source_bytes + 8, sizeof format);
    if (locator == nullptr || format == nullptr) return kSlParameterInvalid;

    std::uint32_t locator_type = 0;
    std::uint32_t num_buffers = 0;
    std::memcpy(&locator_type, locator, sizeof locator_type);
    std::memcpy(&num_buffers, static_cast<const std::uint8_t*>(locator) + 4, sizeof num_buffers);
    if (locator_type != kDataLocatorAndroidSimpleBufferQueue) return kSlFeatureUnsupported;
    if (num_buffers == 0) return kSlParameterInvalid;

    std::uint32_t format_type = 0;
    std::uint32_t channels = 0;
    std::uint32_t samples_per_sec = 0;
    std::uint32_t bits_per_sample = 0;
    std::uint32_t container_size = 0;
    std::uint32_t channel_mask = 0;
    std::uint32_t endianness = 0;
    const auto* format_bytes = static_cast<const std::uint8_t*>(format);
    std::memcpy(&format_type, format_bytes + 0, sizeof format_type);
    std::memcpy(&channels, format_bytes + 4, sizeof channels);
    std::memcpy(&samples_per_sec, format_bytes + 8, sizeof samples_per_sec);
    std::memcpy(&bits_per_sample, format_bytes + 12, sizeof bits_per_sample);
    std::memcpy(&container_size, format_bytes + 16, sizeof container_size);
    std::memcpy(&channel_mask, format_bytes + 20, sizeof channel_mask);
    std::memcpy(&endianness, format_bytes + 24, sizeof endianness);
    (void)channel_mask;
    if (format_type != kDataFormatPcm) return kSlFeatureUnsupported;
    if (channels < 1 || channels > 8) return kSlParameterInvalid;
    if (bits_per_sample != 16 || container_size != 16) return kSlParameterInvalid;
    if (endianness != kByteOrderLittleEndian) return kSlParameterInvalid;
    if (samples_per_sec == 0 || samples_per_sec % 1000 != 0 || samples_per_sec / 1000 > 192000) {
        return kSlParameterInvalid;
    }

    // The sink must be an OutputMix locator when supplied.
    if (sink != nullptr) {
        const auto* sink_bytes = static_cast<const std::uint8_t*>(sink);
        const void* sink_locator = nullptr;
        std::memcpy(&sink_locator, sink_bytes + 0, sizeof sink_locator);
        if (sink_locator != nullptr) {
            std::uint32_t sink_type = 0;
            std::memcpy(&sink_type, sink_locator, sizeof sink_type);
            if (sink_type != kDataLocatorOutputMix) return kSlFeatureUnsupported;
            void* mix_pointer = nullptr;
            std::memcpy(&mix_pointer, static_cast<const std::uint8_t*>(sink_locator) + 8,
                        sizeof mix_pointer);
            std::lock_guard<std::mutex> lock(registry().mutex);
            if (find_mix_locked(mix_pointer) == nullptr) return kSlParameterInvalid;
        }
    }

    auto player = std::make_unique<Player>();
    player->vtable = &g_player_object_vtable;
    player->state = kObjectStateUnrealized;
    player->play_state = kPlayStateStopped;
    player->sample_rate = samples_per_sec / 1000;
    player->channels = channels;
    player->bytes_per_frame = channels * 2;
    player->queue_index = 0;
    player->frames_written = 0;
    player->host_stream = nullptr;
    player->play.vtable = &g_play_vtable;
    player->play.owner = player.get();
    player->buffer_queue.vtable = &g_queue_vtable;
    player->buffer_queue.owner = player.get();

    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        Engine* engine = engine_from_interface_locked(self);
        if (engine == nullptr) return kSlParameterInvalid;
        if (engine->state != kObjectStateRealized) return kSlPreconditionViolated;
        reg.players.insert(player.get());
    }
    *out = player.release();
    return kSlSuccess;
}

SLresult player_realize(void* self, SLboolean async) {
    (void)async;
    Player* player = nullptr;
    {
        std::lock_guard<std::mutex> lock(registry().mutex);
        player = find_player_locked(self);
        if (player == nullptr) return kSlParameterInvalid;
        if (player->state == kObjectStateRealized) return kSlSuccess;
    }
    AudioHost* audio = audio_host();
    if (audio == nullptr) return kSlFeatureUnsupported;
    void* stream = audio->open_output(static_cast<int>(player->sample_rate),
                                      static_cast<int>(player->channels), kAudioFormatPcmI16);
    if (stream == nullptr) return kSlInternalError;
    std::lock_guard<std::mutex> lock(registry().mutex);
    player = find_player_locked(self);
    if (player == nullptr) {
        audio->close(stream);
        return kSlParameterInvalid;
    }
    player->host_stream = stream;
    player->state = kObjectStateRealized;
    return kSlSuccess;
}

SLresult player_resume(void* self, SLboolean async) {
    (void)async;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(self);
    if (player == nullptr) return kSlParameterInvalid;
    return player->state == kObjectStateRealized ? kSlSuccess : kSlPreconditionViolated;
}

SLresult player_get_state(void* self, std::uint32_t* state) {
    if (state == nullptr) return kSlParameterInvalid;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(self);
    if (player == nullptr) return kSlParameterInvalid;
    *state = player->state;
    return kSlSuccess;
}

SLresult player_get_interface(void* self, const void* iid, void** interface_out) {
    if (interface_out == nullptr) return kSlParameterInvalid;
    *interface_out = nullptr;
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(self);
    if (player == nullptr) return kSlParameterInvalid;
    if (is_iid(iid, g_sl_iid_play)) {
        *interface_out = &player->play;
        return kSlSuccess;
    }
    if (is_iid(iid, g_sl_iid_bufferqueue) ||
        is_iid(iid, g_sl_iid_android_simple_buffer_queue)) {
        *interface_out = &player->buffer_queue;
        return kSlSuccess;
    }
    return kSlFeatureUnsupported;
}

SLresult player_destroy(void* self) {
    Player* player = nullptr;
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        player = find_player_locked(self);
        if (player == nullptr) return kSlParameterInvalid;
        reg.players.erase(player);
    }
    AudioHost* audio = audio_host();
    if (audio != nullptr && player->host_stream != nullptr) {
        (void)audio->stop(player->host_stream);
        audio->close(player->host_stream);
    }
    delete player;
    return kSlSuccess;
}

// --- Play interface ------------------------------------------------------

SLresult play_set_play_state(void* self, std::uint32_t state) {
    if (state != kPlayStateStopped && state != kPlayStatePaused && state != kPlayStatePlaying) {
        return kSlParameterInvalid;
    }
    if (self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<PlayInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    if (player->state != kObjectStateRealized) return kSlPreconditionViolated;
    AudioHost* audio = audio_host();
    if (state == kPlayStatePlaying) {
        if (audio == nullptr || player->host_stream == nullptr) return kSlInternalError;
        if (!audio->start(player->host_stream)) return kSlInternalError;
        player->play_state = kPlayStatePlaying;
        return flush_pending_locked(player);
    }
    if (state == kPlayStatePaused) {
        if (audio != nullptr && player->host_stream != nullptr) {
            if (!audio->pause(player->host_stream)) return kSlInternalError;
        }
        player->play_state = kPlayStatePaused;
        return kSlSuccess;
    }
    if (audio != nullptr && player->host_stream != nullptr) {
        if (!audio->stop(player->host_stream)) return kSlInternalError;
    }
    player->play_state = kPlayStateStopped;
    player->pending.clear();
    return kSlSuccess;
}

SLresult play_get_play_state(void* self, std::uint32_t* state) {
    if (state == nullptr || self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<PlayInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    *state = player->play_state;
    return kSlSuccess;
}

SLresult play_get_position(void* self, std::uint32_t* position) {
    if (position == nullptr || self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<PlayInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    if (player->sample_rate == 0) return kSlInternalError;
    *position = static_cast<std::uint32_t>(
        (player->frames_written * 1000) / static_cast<std::int64_t>(player->sample_rate));
    return kSlSuccess;
}

SLresult play_get_duration(void* self, std::uint32_t* duration) {
    if (duration == nullptr || self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<PlayInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    *duration = 0;
    return kSlFeatureUnsupported;
}

// --- Buffer queue interface ---------------------------------------------

SLresult queue_enqueue(void* self, const void* buffer, std::uint32_t size) {
    if (buffer == nullptr || size == 0 || self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<BufferQueueInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    if (player->state != kObjectStateRealized) return kSlPreconditionViolated;
    if (player->bytes_per_frame == 0 || size / player->bytes_per_frame == 0) {
        return kSlParameterInvalid;
    }
    const auto* bytes = static_cast<const std::uint8_t*>(buffer);
    ++player->queue_index;
    if (player->play_state == kPlayStatePlaying) {
        return write_frames_locked(player, bytes, size);
    }
    player->pending.emplace_back(bytes, bytes + size);
    return kSlSuccess;
}

SLresult queue_clear(void* self) {
    if (self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<BufferQueueInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    player->pending.clear();
    return kSlSuccess;
}

struct BufferQueueState {
    std::uint32_t count;
    std::uint32_t index;
};

SLresult queue_get_state(void* self, void* state) {
    if (state == nullptr || self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<BufferQueueInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    BufferQueueState result{};
    result.count = static_cast<std::uint32_t>(player->pending.size());
    result.index = player->queue_index;
    std::memcpy(state, &result, sizeof result);
    return kSlSuccess;
}

SLresult queue_register_callback(void* self, void* callback, void* context) {
    (void)context;
    if (self == nullptr) return kSlParameterInvalid;
    auto* iface = static_cast<BufferQueueInterface*>(self);
    std::lock_guard<std::mutex> lock(registry().mutex);
    Player* player = find_player_locked(iface->owner);
    if (player == nullptr) return kSlParameterInvalid;
    if (callback != nullptr) {
        // v0 has no audio callback thread: synchronous Enqueue writes all
        // frames at once, so a non-null callback is refused instead of
        // silently never firing. Passing null clears the callback.
        return kSlFeatureUnsupported;
    }
    return kSlSuccess;
}

const SLObjectVtable g_engine_object_vtable = {
    &engine_realize, &engine_resume, &engine_get_state, &engine_get_interface, &engine_destroy};
const SLEngineVtable g_engine_vtable = {
    &create_led_device,
    &create_vibra_device,
    &create_audio_player,
    &create_audio_recorder,
    &create_midi_player,
    &create_listener,
    &create_3d_group,
    &create_output_mix,
    &create_metadata_extractor,
    &create_extension_object,
    &query_num_interfaces,
    &query_supported_interfaces,
    &query_num_extensions,
    &query_supported_extension,
    &is_extension_supported,
};
const SLObjectVtable g_mix_vtable = {
    &mix_realize, &mix_resume, &mix_get_state, &mix_get_interface, &mix_destroy};
const SLObjectVtable g_player_object_vtable = {
    &player_realize, &player_resume, &player_get_state, &player_get_interface, &player_destroy};
const SLPlayVtable g_play_vtable = {
    &play_set_play_state, &play_get_play_state, &play_get_position, &play_get_duration};
const SLBufferQueueVtable g_queue_vtable = {&queue_enqueue, &queue_clear, &queue_get_state,
                                           &queue_register_callback};

SLresult pk_sl_create_engine(void* engine_out, std::uint32_t num_options, const void* options,
                             std::uint32_t num_interfaces, const void* ids, const void* required) {
    (void)num_options;
    (void)options;
    (void)required;
    if (engine_out == nullptr) return kSlParameterInvalid;
    auto* out = static_cast<void**>(engine_out);
    *out = nullptr;
    if (num_interfaces != 0) {
        if (ids == nullptr) return kSlParameterInvalid;
        const auto* interfaces = static_cast<const void* const*>(ids);
        for (std::uint32_t index = 0; index < num_interfaces; ++index) {
            if (!is_iid(interfaces[index], g_sl_iid_engine)) return kSlFeatureUnsupported;
        }
    }
    auto engine = std::make_unique<Engine>();
    engine->vtable = &g_engine_object_vtable;
    engine->state = kObjectStateUnrealized;
    engine->engine_interface.vtable = &g_engine_vtable;
    engine->engine_interface.owner = engine.get();
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mutex);
        reg.engines.insert(engine.get());
    }
    *out = engine.release();
    return kSlSuccess;
}

}  // namespace

void register_opensl_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"slCreateEngine", address_of(&pk_sl_create_engine)},
        {"SL_IID_ENGINE", address_of(&g_sl_iid_engine)},
        {"SL_IID_PLAY", address_of(&g_sl_iid_play)},
        {"SL_IID_BUFFERQUEUE", address_of(&g_sl_iid_bufferqueue)},
        {"SL_IID_ANDROIDSIMPLEBUFFERQUEUE",
         address_of(&g_sl_iid_android_simple_buffer_queue)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

void shutdown_opensl_front() {
    auto& reg = registry();
    std::vector<Player*> players;
    std::vector<OutputMix*> mixes;
    std::vector<Engine*> engines;
    {
        std::lock_guard<std::mutex> lock(reg.mutex);
        players.assign(reg.players.begin(), reg.players.end());
        mixes.assign(reg.mixes.begin(), reg.mixes.end());
        engines.assign(reg.engines.begin(), reg.engines.end());
        reg.players.clear();
        reg.mixes.clear();
        reg.engines.clear();
    }
    AudioHost* audio = audio_host();
    for (Player* player : players) {
        if (audio != nullptr && player->host_stream != nullptr) {
            (void)audio->stop(player->host_stream);
            audio->close(player->host_stream);
        }
        delete player;
    }
    for (OutputMix* mix : mixes) delete mix;
    for (Engine* engine : engines) delete engine;
}

}  // namespace peakarium::guest::detail
