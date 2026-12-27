// NtQuerySystemInformation, loaded at run time as Microsoft recommends for this
// function. Shared by enumeration and the system state queries.
#pragma once

#include <windows.h>
#include <winternl.h>

#include <cstdint>

namespace byeovd::detail {

struct NtResult {
    // Win32 error code, ERROR_SUCCESS if the query worked.
    std::uint32_t error;
    NTSTATUS status;
    ULONG length;
};

inline NtResult query_system_information(int information_class, void* buffer,
                                         ULONG size) noexcept {
    using Query = NTSTATUS(NTAPI*)(int, PVOID, ULONG, PULONG);
    using ToDosError = ULONG(NTAPI*)(NTSTATUS);

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return {GetLastError(), 0, 0};
    }
    const auto query = reinterpret_cast<Query>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    const auto to_dos_error = reinterpret_cast<ToDosError>(
        GetProcAddress(ntdll, "RtlNtStatusToDosError"));
    if (query == nullptr || to_dos_error == nullptr) {
        return {ERROR_PROC_NOT_FOUND, 0, 0};
    }
    ULONG length = 0;
    const NTSTATUS status = query(information_class, buffer, size, &length);
    return {status >= 0 ? ERROR_SUCCESS : to_dos_error(status), status, length};
}

}  // namespace byeovd::detail
