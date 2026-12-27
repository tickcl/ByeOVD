#include <windows.h>

#include <byeovd/byeovd.hpp>
#include <iostream>
#include <string>

namespace {

std::string to_utf8(const std::filesystem::path& path) {
    const std::u8string text = path.u8string();
    return {text.begin(), text.end()};
}

}  // namespace

int main() {
    SetConsoleOutputCP(CP_UTF8);
    std::cout << "ByeOVD " << byeovd::version() << '\n';

    const auto drivers = byeovd::enumerate_drivers();
    if (!drivers.known()) {
        std::cerr << "driver list: unknown (error "
                  << drivers.error()->win32_code << ")\n";
        return 2;
    }

    std::size_t unresolved = 0;
    for (const byeovd::LoadedDriver& driver : *drivers.value()) {
        if (driver.file.known()) {
            std::cout << to_utf8(*driver.file.value()) << '\n';
        } else {
            ++unresolved;
            std::cout << "unknown (error " << driver.file.error()->win32_code
                      << "): " << to_utf8(driver.reported_path) << '\n';
        }
    }
    std::cout << drivers.value()->size() << " loaded, " << unresolved
              << " without a file\n";
    return 0;
}
