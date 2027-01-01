// SPDX-License-Identifier: GPL-2.0-or-later
#include "internal.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <system_error>
#include <unordered_map>
#include <vector>

namespace peakarium::guest::detail {
namespace {

constexpr std::size_t kMaxAssetBytes = 256ULL * 1024ULL * 1024ULL;

struct AssetData {
    std::vector<std::uint8_t> bytes;
    std::size_t position = 0;
};

struct AssetState {
    int manager_token = 0;
    std::mutex mutex;
    std::unordered_map<void*, std::unique_ptr<AssetData>> open_assets;
};

AssetState& asset_state() {
    static AssetState state;
    return state;
}

bool safe_asset_path(const FrontState& state, const char* filename,
                     std::filesystem::path& resolved) {
    if (filename == nullptr) return false;
    const std::string name(filename);
    if (name.empty() || name.front() == '/' || name.find('\\') != std::string::npos) {
        return false;
    }
    std::filesystem::path relative(name);
    for (const auto& part : relative) {
        if (part.empty() || part == "." || part == "..") return false;
    }
    std::error_code ec;
    const std::filesystem::path candidate = state.assets_root / relative;
    const std::filesystem::path canonical = std::filesystem::weakly_canonical(candidate, ec);
    if (ec) return false;
    const std::filesystem::path rel =
        std::filesystem::relative(canonical, state.assets_root, ec);
    if (ec || rel.empty() || *rel.begin() == "..") return false;
    if (!std::filesystem::is_regular_file(canonical, ec) || ec) return false;
    resolved = canonical;
    return true;
}

void* pk_asset_manager_from_java(void* env, void* java_asset_manager) {
    (void)env;
    (void)java_asset_manager;
    FrontState* state = active_state();
    if (state == nullptr || !state->has_assets) return nullptr;
    return &asset_state().manager_token;
}

void* pk_asset_manager_open(void* manager, const char* filename, int mode) {
    FrontState* state = active_state();
    if (state == nullptr || !state->has_assets) return nullptr;
    if (manager != &asset_state().manager_token) return nullptr;
    if (mode < 0 || mode > 3) return nullptr;
    std::filesystem::path path;
    if (!safe_asset_path(*state, filename, path)) return nullptr;

    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec || size > kMaxAssetBytes) return nullptr;
    std::ifstream stream(path, std::ios::binary);
    if (!stream) return nullptr;
    auto asset = std::make_unique<AssetData>();
    asset->bytes.resize(static_cast<std::size_t>(size));
    if (size != 0 && !stream.read(reinterpret_cast<char*>(asset->bytes.data()),
                                  static_cast<std::streamsize>(size))) {
        return nullptr;
    }
    void* handle = asset.get();
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    asset_state().open_assets.emplace(handle, std::move(asset));
    return handle;
}

std::unique_ptr<AssetData>* find_asset(void* handle) {
    if (handle == nullptr) return nullptr;
    auto& assets = asset_state().open_assets;
    const auto it = assets.find(handle);
    return it == assets.end() ? nullptr : &it->second;
}

int pk_asset_read(void* handle, void* buffer, std::size_t count) {
    if (handle == nullptr || (buffer == nullptr && count != 0)) return -1;
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    auto* entry = find_asset(handle);
    if (entry == nullptr) return -1;
    AssetData& asset = **entry;
    const std::size_t remaining = asset.bytes.size() - asset.position;
    const std::size_t amount = count < remaining ? count : remaining;
    if (amount != 0) {
        std::memcpy(buffer, asset.bytes.data() + asset.position, amount);
        asset.position += amount;
    }
    if (amount > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(amount);
}

std::int64_t pk_asset_seek(void* handle, std::int64_t offset, int whence) {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    auto* entry = find_asset(handle);
    if (entry == nullptr) return -1;
    AssetData& asset = **entry;
    std::int64_t base = 0;
    if (whence == 0) {
        base = 0;
    } else if (whence == 1) {
        base = static_cast<std::int64_t>(asset.position);
    } else if (whence == 2) {
        base = static_cast<std::int64_t>(asset.bytes.size());
    } else {
        return -1;
    }
    if ((offset > 0 && base > std::numeric_limits<std::int64_t>::max() - offset) ||
        (offset < 0 && base < std::numeric_limits<std::int64_t>::min() - offset)) {
        return -1;
    }
    const std::int64_t target = base + offset;
    if (target < 0 || target > static_cast<std::int64_t>(asset.bytes.size())) return -1;
    asset.position = static_cast<std::size_t>(target);
    return target;
}

std::int64_t pk_asset_get_length(void* handle) {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    auto* entry = find_asset(handle);
    if (entry == nullptr) return -1;
    return static_cast<std::int64_t>((**entry).bytes.size());
}

std::int64_t pk_asset_get_remaining_length(void* handle) {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    auto* entry = find_asset(handle);
    if (entry == nullptr) return -1;
    const AssetData& asset = **entry;
    return static_cast<std::int64_t>(asset.bytes.size() - asset.position);
}

const void* pk_asset_get_buffer(void* handle) {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    auto* entry = find_asset(handle);
    if (entry == nullptr) return nullptr;
    return (**entry).bytes.data();
}

int pk_asset_is_allocated(void* handle) {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    return find_asset(handle) != nullptr ? 1 : 0;
}

void pk_asset_close(void* handle) {
    if (handle == nullptr) return;
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    asset_state().open_assets.erase(handle);
}

}  // namespace

void register_assets_front(std::vector<HostSymbol>& out) {
    const HostSymbol entries[] = {
        {"AAssetManager_fromJava", address_of(&pk_asset_manager_from_java)},
        {"AAssetManager_open", address_of(&pk_asset_manager_open)},
        {"AAsset_read", address_of(&pk_asset_read)},
        {"AAsset_seek", address_of(&pk_asset_seek)},
        {"AAsset_getLength", address_of(&pk_asset_get_length)},
        {"AAsset_getRemainingLength", address_of(&pk_asset_get_remaining_length)},
        {"AAsset_getBuffer", address_of(&pk_asset_get_buffer)},
        {"AAsset_isAllocated", address_of(&pk_asset_is_allocated)},
        {"AAsset_close", address_of(&pk_asset_close)},
    };
    out.insert(out.end(), entries, entries + sizeof(entries) / sizeof(entries[0]));
}

void shutdown_assets_front() {
    std::lock_guard<std::mutex> lock(asset_state().mutex);
    asset_state().open_assets.clear();
}

}  // namespace peakarium::guest::detail
