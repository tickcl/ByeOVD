#include <windows.h>

#include <softpub.h>
#include <wintrust.h>

#include <mscat.h>

#include <array>
#include <byeovd/byeovd.hpp>
#include <new>
#include <string>

#include "checks.hpp"
#include "file_handle.hpp"
#include "trust_result.hpp"

namespace byeovd {
namespace detail {

TrustOutcome classify_trust(LONG result, DWORD last_error) noexcept {
    switch (result) {
        case ERROR_SUCCESS:
            return TrustOutcome::trusted;
        case CERT_E_REVOKED:
        case CRYPT_E_REVOKED:
            return TrustOutcome::revoked;
        case TRUST_E_BAD_DIGEST:
        case TRUST_E_EXPLICIT_DISTRUST:
        case TRUST_E_SUBJECT_NOT_TRUSTED:
        case CERT_E_CHAINING:
        case CERT_E_EXPIRED:
        case CERT_E_UNTRUSTEDROOT:
        case CERT_E_UNTRUSTEDTESTROOT:
        case CERT_E_WRONG_USAGE:
            return TrustOutcome::untrusted;
        case TRUST_E_NOSIGNATURE:
            // The same result also covers a signature that could not be read.
            switch (static_cast<LONG>(last_error)) {
                case TRUST_E_NOSIGNATURE:
                case TRUST_E_SUBJECT_FORM_UNKNOWN:
                case TRUST_E_PROVIDER_UNKNOWN:
                    return TrustOutcome::no_signature;
                default:
                    return TrustOutcome::failed;
            }
        case TRUST_E_SUBJECT_FORM_UNKNOWN:
            return TrustOutcome::no_signature;
        default:
            return TrustOutcome::failed;
    }
}

Checked<bool> classify_revocation(LONG result,
                                  std::optional<DWORD> chain_status) noexcept {
    const TrustOutcome outcome = classify_trust(result, 0);
    if (outcome == TrustOutcome::revoked ||
        (chain_status && (*chain_status & CERT_TRUST_IS_REVOKED) != 0)) {
        return true;
    }
    constexpr DWORD kNotChecked =
        CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
    if (outcome != TrustOutcome::trusted) {
        return CheckError{Stage::signature, static_cast<std::uint32_t>(result)};
    }
    if (!chain_status || (*chain_status & kNotChecked) != 0) {
        return CheckError{Stage::signature, static_cast<std::uint32_t>(
                                                CRYPT_E_REVOCATION_OFFLINE)};
    }
    return false;
}

}  // namespace detail

namespace {

using detail::TrustOutcome;

CheckError signature_error(DWORD code) {
    return CheckError{Stage::signature, code};
}

SignatureCheck unknown(DWORD code) {
    return detail::unknown_signature(signature_error(code));
}

struct TrustResult {
    LONG result;
    DWORD last_error;
    // Empty when the provider built no chain.
    std::optional<DWORD> chain_status;
};

std::optional<DWORD> signer_chain_status(HANDLE state) {
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(state);
    if (provider == nullptr) {
        return std::nullopt;
    }
    const CRYPT_PROVIDER_SGNR* signer =
        WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (signer == nullptr || signer->pChainContext == nullptr) {
        return std::nullopt;
    }
    return signer->pChainContext->TrustStatus.dwErrorStatus;
}

TrustResult run_trust(WINTRUST_DATA data, bool check_revocation, bool online) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks =
        check_revocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
    data.dwProvFlags =
        check_revocation ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : 0;
    if (!online) {
        data.dwProvFlags |= WTD_CACHE_ONLY_URL_RETRIEVAL;
    }
    data.dwStateAction = WTD_STATEACTION_VERIFY;

    const HWND no_window = static_cast<HWND>(INVALID_HANDLE_VALUE);
    const LONG result = WinVerifyTrust(no_window, &action, &data);
    const DWORD last_error = GetLastError();
    const std::optional<DWORD> chain_status =
        signer_chain_status(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(no_window, &action, &data);
    return {result, last_error, chain_status};
}

// Turns a signature (embedded or catalog) into the public result.
SignatureCheck evaluate(const WINTRUST_DATA& data, SignatureSource source,
                        const TrustResult& trust,
                        const SignatureOptions& options) {
    const auto code = static_cast<DWORD>(trust.result);
    switch (detail::classify_trust(trust.result, trust.last_error)) {
        case TrustOutcome::trusted: {
            const TrustResult revocation =
                run_trust(data, true, options.online_revocation);
            const Checked<bool> revoked = detail::classify_revocation(
                revocation.result, revocation.chain_status);
            const bool is_revoked = revoked.known() && *revoked.value();
            return {Signature{is_revoked ? SignatureStatus::untrusted
                                         : SignatureStatus::trusted,
                              source},
                    revoked};
        }
        case TrustOutcome::revoked:
            return {Signature{SignatureStatus::untrusted, source}, true};
        case TrustOutcome::untrusted:
            return {Signature{SignatureStatus::untrusted, source},
                    signature_error(code)};
        default:
            return unknown(code);
    }
}

struct CatalogContext {
    HCATADMIN admin = nullptr;
    HCATINFO catalog = nullptr;

    CatalogContext() = default;
    CatalogContext(const CatalogContext&) = delete;
    CatalogContext& operator=(const CatalogContext&) = delete;
    ~CatalogContext() {
        if (catalog != nullptr) {
            CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        }
        if (admin != nullptr) {
            CryptCATAdminReleaseContext(admin, 0);
        }
    }
};

// Empty when no catalog with this algorithm lists the file.
std::optional<SignatureCheck> verify_in_catalog(
    const std::filesystem::path& file, HANDLE handle, const wchar_t* algorithm,
    const SignatureOptions& options) {
    CatalogContext context;
    if (!CryptCATAdminAcquireContext2(&context.admin, nullptr, algorithm,
                                      nullptr, 0)) {
        return unknown(GetLastError());
    }
    std::array<BYTE, 64> hash{};
    DWORD hash_size = static_cast<DWORD>(hash.size());
    if (!SetFilePointerEx(handle, {}, nullptr, FILE_BEGIN) ||
        !CryptCATAdminCalcHashFromFileHandle2(context.admin, handle, &hash_size,
                                              hash.data(), 0)) {
        return unknown(GetLastError());
    }
    context.catalog = CryptCATAdminEnumCatalogFromHash(
        context.admin, hash.data(), hash_size, 0, nullptr);
    if (context.catalog == nullptr) {
        // Anything else, such as a stopped catalog service, is not "unsigned".
        const DWORD error = GetLastError();
        if (error == ERROR_NOT_FOUND) {
            return std::nullopt;
        }
        return unknown(error);
    }

    CATALOG_INFO info{};
    info.cbStruct = sizeof(info);
    if (!CryptCATCatalogInfoFromContext(context.catalog, &info, 0)) {
        return unknown(GetLastError());
    }
    const std::string hex = to_hex({hash.data(), hash_size});
    std::wstring tag(hex.begin(), hex.end());
    CharUpperW(tag.data());

    WINTRUST_CATALOG_INFO member{};
    member.cbStruct = sizeof(member);
    member.pcwszCatalogFilePath = info.wszCatalogFile;
    member.pcwszMemberTag = tag.c_str();
    member.pcwszMemberFilePath = file.c_str();
    member.hMemberFile = handle;
    member.pbCalculatedFileHash = hash.data();
    member.cbCalculatedFileHash = hash_size;
    member.hCatAdmin = context.admin;

    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.pCatalog = &member;
    return evaluate(data, SignatureSource::catalog,
                    run_trust(data, false, options.online_revocation), options);
}

SignatureCheck check_handle(const std::filesystem::path& file, HANDLE handle,
                            const SignatureOptions& options) {
    WINTRUST_FILE_INFO info{};
    info.cbStruct = sizeof(info);
    info.pcwszFilePath = file.c_str();
    info.hFile = handle;

    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &info;

    const TrustResult trust = run_trust(data, false, options.online_revocation);
    if (detail::classify_trust(trust.result, trust.last_error) !=
        TrustOutcome::no_signature) {
        return evaluate(data, SignatureSource::embedded, trust, options);
    }
    for (const wchar_t* algorithm :
         {BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM}) {
        if (auto found = verify_in_catalog(file, handle, algorithm, options)) {
            return *found;
        }
    }
    return {Signature{SignatureStatus::unsigned_file, SignatureSource::none},
            signature_error(ERROR_NOT_SUPPORTED)};
}

}  // namespace

namespace detail {

SignatureCheck unknown_signature(const CheckError& error) noexcept {
    return {error, error};
}

SignatureCheck verify_open_file(const std::filesystem::path& path, HANDLE file,
                                const SignatureOptions& options) {
    return check_handle(path, file, options);
}

}  // namespace detail

SignatureCheck verify_signature(const std::filesystem::path& file,
                                SignatureOptions options) noexcept {
    try {
        const detail::UniqueFile handle = detail::open_for_inspection(file);
        if (!handle) {
            return unknown(GetLastError());
        }
        return detail::verify_open_file(file, handle.get(), options);
    } catch (const std::bad_alloc&) {
        return unknown(ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        return unknown(ERROR_UNHANDLED_EXCEPTION);
    }
}

}  // namespace byeovd
