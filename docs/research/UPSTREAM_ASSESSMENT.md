# Upstream assessment

Snapshot: 2026-12-12. Public repositories and documentation reviewed; partial source/test reviews are identified below.

| Candidate | Purpose / implementation and tests | PQC / PKI / transition assessment | License / integration |
|---|---|---|---|
| OpenSSL | General-purpose toolkit; TLS and X.509 CLI/library with extensive native tests. | PQC varies by release/provider; mature classical TLS and path checks; no lab-specific transition sequence. | Apache-2.0; executable invoked, no source copied. |
| oqs-provider | OpenSSL provider backed by liboqs; CMake build and ctest scripts. README notes native algorithm overlap and duplicate standardized algorithm disabling on OpenSSL >=3.5. | Algorithm availability is version/provider-specific; integration alone is not transition assurance. | MIT, verified from GitHub repository license endpoint; optional future adapter, not integrated. |
| oqs-demos | PQC setup/application integration examples with demo-specific tests; README states modifications use liboqs license terms. | Useful reference, not full PKI transition suite. | No root license file detected by GitHub API; no code copied. |
| KEMtrail | Rust scanner for PQC readiness; metadata describes service scanning and classical cryptography detection. Test modules include `tests/cli.rs`, `tests/interop.rs`, and `tests/scan.rs`; ML-DSA fixture present. Latest release v0.3.0 (2026-12-03), two open issues at snapshot. | Existing scanner and interop testing overlaps protocol observation; lab focuses on separate transition invariants/trust decisions. No reuse. | Apache-2.0 verified by GitHub API. |
| CCTV | C2SP Community Cryptography Test Vectors; tree includes ML-KEM and other vector/data directories. Eight open issues; latest-release endpoint returned none at snapshot. | Vector corpus supports algorithm implementation testing, not path validation/historical trust decision. | GitHub API detected no license file; no reuse. |
| pyca/cryptography | Python bindings to cryptographic libraries; broad automated project tests. | Uses backend-supported crypto/X.509 APIs; this project uses key/cert generation and signature verification, with OpenSSL CLI for path validation. | Apache-2.0 OR BSD-3-Clause; dependency only. |

## Standards context

NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA) were finalized August 2024. This repo exercises OpenSSL's TLS group named `X25519MLKEM768` but does not independently test FIPS algorithm conformance. [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958) is Informational engineering guidance, not a protocol specification. TLS hybrid specifications and drafts change; this release makes no conformance claim.

## Reuse and attribution register

OpenSSL executable and pyca/cryptography APIs are used; no source is vendored or adapted. Links and dependency metadata provide attribution. Licensing compatibility must be reviewed before incorporating source. License metadata for CCTV and OQS demos was not detected, so source reuse is excluded.
