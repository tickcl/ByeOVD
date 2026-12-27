#include "database.hpp"

#include <windows.h>

#include <algorithm>
#include <new>

namespace byeovd {
namespace detail {
namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

std::size_t digest_length(HashKind kind) {
    return kind == HashKind::file_sha256 ||
                   kind == HashKind::authentihash_sha256
               ? 32
               : 20;
}

bool is_well_formed(const KnownHash& entry) {
    return entry.hex.size() == digest_length(entry.kind) * 2 &&
           std::ranges::all_of(entry.hex,
                               [](char c) { return hex_value(c) >= 0; });
}

bool equals_hex(std::span<const std::uint8_t> digest, std::string_view hex) {
    for (std::size_t i = 0; i < digest.size(); ++i) {
        const int value =
            hex_value(hex[2 * i]) * 16 + hex_value(hex[2 * i + 1]);
        if (value != digest[i]) {
            return false;
        }
    }
    return true;
}

template <std::size_t N>
std::optional<DatabaseMatch> find(
    const Database& database, std::span<const HashEntry<N>> table,
    std::span<const KnownHash> additional, HashKind kind,
    const Checked<std::array<std::uint8_t, N>>& hash) {
    if (!hash.known()) {
        return std::nullopt;
    }
    const auto& digest = *hash.value();
    for (const KnownHash& entry : additional) {
        if (entry.kind == kind && equals_hex(digest, entry.hex)) {
            return DatabaseMatch{{}, entry.name, entry.category, true, kind};
        }
    }
    const auto found =
        std::ranges::lower_bound(table, digest, {}, &HashEntry<N>::hash);
    if (found == table.end() || found->hash != digest) {
        return std::nullopt;
    }
    const Record& record = database.records[found->record];
    return DatabaseMatch{std::string{record.id}, std::string{record.name},
                         record.category, record.verified, kind};
}

}  // namespace

Checked<std::optional<DatabaseMatch>> match_hashes(
    const Database& database, const FileHashes& hashes,
    std::span<const KnownHash> additional) {
    // A mistyped entry would otherwise never match and look like "not listed".
    if (!std::ranges::all_of(additional, is_well_formed)) {
        return CheckError{Stage::database, ERROR_INVALID_PARAMETER};
    }

    auto match = find(database, database.file_sha256, additional,
                      HashKind::file_sha256, hashes.sha256);
    if (!match) {
        match = find(database, database.authentihash_sha256, additional,
                     HashKind::authentihash_sha256, hashes.authentihash_sha256);
    }
    if (!match) {
        match = find(database, database.authentihash_sha1, additional,
                     HashKind::authentihash_sha1, hashes.authentihash_sha1);
    }
    if (!match) {
        match = find(database, database.file_sha1, additional,
                     HashKind::file_sha1, hashes.sha1);
    }
    if (match) {
        return match;
    }

    // "Not listed" is only true if every hash could be looked up.
    for (const CheckError* error :
         {hashes.sha256.error(), hashes.authentihash_sha256.error(),
          hashes.authentihash_sha1.error(), hashes.sha1.error()}) {
        if (error != nullptr) {
            return *error;
        }
    }
    return std::optional<DatabaseMatch>{};
}

}  // namespace detail

Checked<std::optional<DatabaseMatch>> match_database(
    const FileHashes& hashes, std::span<const KnownHash> additional) noexcept {
    try {
        return detail::match_hashes(detail::embedded_database(), hashes,
                                    additional);
    } catch (const std::bad_alloc&) {
        return CheckError{Stage::database, ERROR_NOT_ENOUGH_MEMORY};
    } catch (...) {
        return CheckError{Stage::database, ERROR_UNHANDLED_EXCEPTION};
    }
}

}  // namespace byeovd
