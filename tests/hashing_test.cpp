#include <windows.h>

#include <bcrypt.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

class TempFile {
public:
    TempFile(const std::string& name, const Bytes& content)
        : path_(std::filesystem::temp_directory_path() /
                (std::to_string(GetCurrentProcessId()) + "-byeovd-" + name)) {
        std::ofstream out(path_, std::ios::binary);
        out.write(reinterpret_cast<const char*>(content.data()),
                  static_cast<std::streamsize>(content.size()));
    }
    ~TempFile() {
        std::error_code ignored;
        std::filesystem::remove(path_, ignored);
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

Bytes read_all(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

// Our own harmless PE file: this test executable.
Bytes own_image() {
    std::array<wchar_t, 1024> path{};
    GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    return read_all(path.data());
}

std::size_t checksum_offset(const Bytes& image) {
    IMAGE_DOS_HEADER dos;
    std::memcpy(&dos, image.data(), sizeof(dos));
    return dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader.CheckSum);
}

// Independent Authenticode digest for an unsigned image without gaps between
// sections: the whole file except the checksum and the certificate table
// directory entry.
byeovd::Sha256Digest reference_authentihash(const Bytes& image) {
    IMAGE_DOS_HEADER dos;
    std::memcpy(&dos, image.data(), sizeof(dos));
    const std::size_t checksum = checksum_offset(image);
    const std::size_t security =
        dos.e_lfanew +
        offsetof(IMAGE_NT_HEADERS64,
                 OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]);

    Bytes hashed(image.begin(), image.begin() + checksum);
    hashed.insert(hashed.end(), image.begin() + checksum + 4,
                  image.begin() + security);
    hashed.insert(hashed.end(),
                  image.begin() + security + sizeof(IMAGE_DATA_DIRECTORY),
                  image.end());

    // Windows pads an unsigned image with zeros to a multiple of eight bytes.
    hashed.resize(hashed.size() + (8 - image.size() % 8) % 8, 0);

    byeovd::Sha256Digest digest{};
    REQUIRE(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, hashed.data(),
                       static_cast<ULONG>(hashed.size()), digest.data(),
                       static_cast<ULONG>(digest.size())) == 0);
    return digest;
}

}  // namespace

TEST_CASE("file SHA256 matches the published test vector") {
    const TempFile file("abc", {'a', 'b', 'c'});

    const auto hashes = byeovd::hash_file(file.path());

    REQUIRE(hashes.sha256.known());
    CHECK(byeovd::to_hex(*hashes.sha256.value()) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST_CASE("a file that is not a PE image has no Authenticode hash") {
    const TempFile file("text", {'h', 'e', 'l', 'l', 'o'});

    const auto hashes = byeovd::hash_file(file.path());

    CHECK(hashes.sha256.known());
    CHECK_FALSE(hashes.authentihash_sha256.known());
    CHECK_FALSE(hashes.authentihash_sha1.known());
    REQUIRE(hashes.sha1.known());
    CHECK(byeovd::to_hex(*hashes.sha1.value()) ==
          "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
}

TEST_CASE("a missing file leaves every hash unknown") {
    const auto hashes = byeovd::hash_file(L"C:\\byeovd-no-such-file.sys");

    REQUIRE_FALSE(hashes.sha256.known());
    CHECK(hashes.sha256.error()->stage == byeovd::Stage::hashing);
    CHECK(hashes.sha256.error()->win32_code == ERROR_FILE_NOT_FOUND);
    CHECK_FALSE(hashes.authentihash_sha256.known());
    CHECK_FALSE(hashes.authentihash_sha1.known());
}

TEST_CASE("the Authenticode hash matches an independent computation") {
    const Bytes image = own_image();
    const TempFile file("own.exe", image);

    const auto hashes = byeovd::hash_file(file.path());

    REQUIRE(hashes.authentihash_sha256.known());
    CHECK(*hashes.authentihash_sha256.value() == reference_authentihash(image));
    CHECK(hashes.authentihash_sha1.known());
}

TEST_CASE("the Authenticode hash ignores the PE checksum") {
    const Bytes image = own_image();
    Bytes changed = image;
    changed[checksum_offset(changed)] ^= 0xFF;
    const TempFile original("sum-a.exe", image);
    const TempFile modified("sum-b.exe", changed);

    const auto first = byeovd::hash_file(original.path());
    const auto second = byeovd::hash_file(modified.path());

    REQUIRE(first.authentihash_sha256.known());
    REQUIRE(second.authentihash_sha256.known());
    CHECK(*first.authentihash_sha256.value() ==
          *second.authentihash_sha256.value());
    CHECK(*first.sha256.value() != *second.sha256.value());
}

TEST_CASE("an unaligned overlay is covered, padded to eight bytes") {
    Bytes image = own_image();
    image.insert(image.end(), {'x', 'y', 'z'});
    const TempFile file("overlay.exe", image);

    const auto hashes = byeovd::hash_file(file.path());

    REQUIRE(hashes.authentihash_sha256.known());
    CHECK(*hashes.authentihash_sha256.value() == reference_authentihash(image));
}
