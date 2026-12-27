// Hash tables and lookup. Each table is sorted by hash for binary search.
#pragma once

#include <array>
#include <byeovd/byeovd.hpp>
#include <cstdint>
#include <span>
#include <string_view>

namespace byeovd::detail {

struct Record {
    std::string_view id;
    std::string_view name;
    DriverCategory category;
    bool verified;
};

template <std::size_t N>
struct HashEntry {
    std::array<std::uint8_t, N> hash;
    std::uint16_t record;  // index into Database::records
};

struct Database {
    std::span<const Record> records;
    std::span<const HashEntry<32>> file_sha256;
    std::span<const HashEntry<32>> authentihash_sha256;
    std::span<const HashEntry<20>> authentihash_sha1;
    std::span<const HashEntry<20>> file_sha1;
};

// Defined in the generated source.
[[nodiscard]] const Database& embedded_database() noexcept;

[[nodiscard]] Checked<std::optional<DatabaseMatch>> match_hashes(
    const Database& database, const FileHashes& hashes,
    std::span<const KnownHash> additional);

}  // namespace byeovd::detail
