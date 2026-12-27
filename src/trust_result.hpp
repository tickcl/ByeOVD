// Meaning of WinVerifyTrust results, kept apart so it can be tested without
// files that carry a revoked certificate.
#pragma once

#include <windows.h>

#include <byeovd/byeovd.hpp>

namespace byeovd::detail {

enum class TrustOutcome {
    trusted,
    no_signature,  // nothing embedded, a catalog may still cover the file
    untrusted,
    revoked,
    failed,  // the check did not run, the answer is unknown
};

// `last_error` is GetLastError() right after WinVerifyTrust.
[[nodiscard]] TrustOutcome classify_trust(LONG result,
                                          DWORD last_error) noexcept;

// Result of a verification that asked for revocation checking on a signature
// that is otherwise trusted. chain_status is the error status of the signer's
// certificate chain: WinVerifyTrust can succeed although revocation was never
// checked, so success alone does not mean "not revoked".
[[nodiscard]] Checked<bool> classify_revocation(
    LONG result, std::optional<DWORD> chain_status) noexcept;

}  // namespace byeovd::detail
