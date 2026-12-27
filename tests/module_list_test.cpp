#include "module_list.hpp"

#include <catch2/catch_test_macros.hpp>
#include <cstring>
#include <string>
#include <vector>

using byeovd::detail::kModuleListHeaderSize;
using byeovd::detail::ModuleEntry;
using byeovd::detail::parse_module_list;

namespace {

std::vector<std::byte> make_buffer(std::uint32_t declared_count,
                                   const std::vector<std::string>& paths) {
    std::vector<std::byte> buffer(kModuleListHeaderSize +
                                  paths.size() * sizeof(ModuleEntry));
    std::memcpy(buffer.data(), &declared_count, sizeof(declared_count));
    for (std::size_t i = 0; i < paths.size(); ++i) {
        ModuleEntry entry{};
        std::memcpy(entry.full_path_name, paths[i].data(),
                    std::min(paths[i].size(), sizeof(entry.full_path_name)));
        std::memcpy(
            buffer.data() + kModuleListHeaderSize + i * sizeof(ModuleEntry),
            &entry, sizeof(entry));
    }
    return buffer;
}

}  // namespace

TEST_CASE("module list returns every reported path") {
    const auto result = parse_module_list(make_buffer(
        2, {R"(\SystemRoot\system32\ntoskrnl.exe)", R"(\??\C:\a.sys)"}));

    REQUIRE(result.known());
    CHECK(*result.value() ==
          std::vector<std::string>{R"(\SystemRoot\system32\ntoskrnl.exe)",
                                   R"(\??\C:\a.sys)"});
}

TEST_CASE("a path without a terminator is marked unreadable, not cut") {
    const auto result =
        parse_module_list(make_buffer(1, {std::string(256, 'a')}));

    REQUIRE(result.known());
    CHECK(*result.value() == std::vector<std::string>{""});
}

TEST_CASE("a count larger than the buffer is an error") {
    const auto result = parse_module_list(make_buffer(2, {"a.sys"}));

    REQUIRE_FALSE(result.known());
    CHECK(result.error()->stage == byeovd::Stage::enumeration);
}

TEST_CASE("an empty or too short module list is an error") {
    CHECK_FALSE(parse_module_list(make_buffer(0, {})).known());
    CHECK_FALSE(parse_module_list(std::vector<std::byte>(3)).known());
}
