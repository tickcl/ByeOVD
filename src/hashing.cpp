#include <windows.h>

#include <bcrypt.h>
#include <mscat.h>
#include <winternl.h>

#include <byeovd/byeovd.hpp>
#include <memory>
#include <new>
#include <vector>

namespace byeovd {
namespace {

constexpr DWORD kReadChunk = 64 * 1024;

struct HandleCloser {
    void operator()(HANDLE handle) const noexcept { CloseHandle(handle); }
};
struct HashCloser {
    void operator()(void* hash) const noexcept { BCryptDestroyHash(hash); }
};
struct CatalogCloser {
    void operator()(void* context) const noexcept {
        CryptCATAdminReleaseContext(context, 0);
    }
};
using UniqueFile = std::unique_ptr<void, HandleCloser>;
using UniqueHash = std::unique_ptr<void, HashCloser>;
using UniqueCatalog = std::unique_ptr<void, CatalogCloser>;

CheckError hashing_error(DWORD code) {
    return CheckError{Stage::hashing, code};
}

CheckError status_error(NTSTATUS status) {
    return hashing_error(RtlNtStatusToDosError(status));
}

bool rewind(HANDLE file) {
    return SetFilePointerEx(file, {}, nullptr, FILE_BEGIN) != FALSE;
}

// Reads exactly `size` bytes. A short read means the data is not there.
bool read_exact(HANDLE file, void* out, DWORD size) {
    DWORD read = 0;
    return ReadFile(file, out, size, &read, nullptr) && read == size;
}

// CryptCATAdminCalcHashFromFileHandle2 hashes a non-PE file as plain bytes,
// which must not be reported as an Authenticode hash.
bool is_pe_image(HANDLE file) {
    IMAGE_DOS_HEADER dos{};
    DWORD signature = 0;
    if (!rewind(file) || !read_exact(file, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    LARGE_INTEGER offset{};
    offset.QuadPart = dos.e_lfanew;
    return SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) &&
           read_exact(file, &signature, sizeof(signature)) &&
           signature == IMAGE_NT_SIGNATURE;
}

template <class Digest>
Checked<Digest> flat_hash(HANDLE file, BCRYPT_ALG_HANDLE algorithm) {
    if (!rewind(file)) {
        return hashing_error(GetLastError());
    }
    BCRYPT_HASH_HANDLE raw = nullptr;
    NTSTATUS status =
        BCryptCreateHash(algorithm, &raw, nullptr, 0, nullptr, 0, 0);
    if (status < 0) {
        return status_error(status);
    }
    const UniqueHash hash{raw};

    std::vector<std::uint8_t> chunk(kReadChunk);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file, chunk.data(), kReadChunk, &read, nullptr)) {
            return hashing_error(GetLastError());
        }
        if (read == 0) {
            break;
        }
        status = BCryptHashData(hash.get(), chunk.data(), read, 0);
        if (status < 0) {
            return status_error(status);
        }
    }

    Digest digest{};
    status = BCryptFinishHash(hash.get(), digest.data(),
                              static_cast<ULONG>(digest.size()), 0);
    if (status < 0) {
        return status_error(status);
    }
    return digest;
}

template <class Digest>
Checked<Digest> authentihash(HANDLE file, const wchar_t* algorithm) {
    if (!is_pe_image(file)) {
        return hashing_error(ERROR_BAD_EXE_FORMAT);
    }
    HCATADMIN raw = nullptr;
    if (!CryptCATAdminAcquireContext2(&raw, nullptr, algorithm, nullptr, 0)) {
        return hashing_error(GetLastError());
    }
    const UniqueCatalog context{raw};

    Digest digest{};
    DWORD size = static_cast<DWORD>(digest.size());
    if (!rewind(file) || !CryptCATAdminCalcHashFromFileHandle2(
                             context.get(), file, &size, digest.data(), 0)) {
        return hashing_error(GetLastError());
    }
    if (size != digest.size()) {
        return hashing_error(ERROR_INVALID_DATA);
    }
    return digest;
}

FileHashes all_unknown(DWORD code) {
    const CheckError error = hashing_error(code);
    return {error, error, error, error};
}

}  // namespace

FileHashes hash_file(const std::filesystem::path& file) noexcept {
    try {
        const HANDLE raw = CreateFileW(
            file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            return all_unknown(GetLastError());
        }
        const UniqueFile handle{raw};
        return {
            flat_hash<Sha256Digest>(handle.get(), BCRYPT_SHA256_ALG_HANDLE),
            authentihash<Sha256Digest>(handle.get(), BCRYPT_SHA256_ALGORITHM),
            authentihash<Sha1Digest>(handle.get(), BCRYPT_SHA1_ALGORITHM),
            flat_hash<Sha1Digest>(handle.get(), BCRYPT_SHA1_ALG_HANDLE)};
    } catch (const std::bad_alloc&) {
        return all_unknown(ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        return all_unknown(ERROR_UNHANDLED_EXCEPTION);
    }
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const std::uint8_t byte : bytes) {
        text.push_back(kDigits[byte >> 4]);
        text.push_back(kDigits[byte & 0x0F]);
    }
    return text;
}

}  // namespace byeovd
