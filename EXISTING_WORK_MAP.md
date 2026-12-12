# Existing work map

Assessment date: 2026-12-12. Public project documentation and source entry points reviewed; this is not a line-by-line audit of every upstream test or issue.

| Project | Verified capability / test scope | Relationship and limits |
|---|---|---|
| [OpenSSL](https://github.com/openssl/openssl) | General crypto toolkit and TLS/X.509 CLI with extensive upstream tests. | External executable for local TLS and classical path validation; no code copied. |
| [OQS Provider](https://github.com/open-quantum-safe/oqs-provider) | OpenSSL provider backed by liboqs, with CMake/ctest. Its current README describes native OpenSSL >=3.5 overlap and duplicate algorithm disablement. | Optional future adapter; not integrated. MIT license verified via GitHub API; no code copied. |
| [OQS demos](https://github.com/open-quantum-safe/oqs-demos) | Integration examples; README says its modifications use liboqs terms. Demo-specific rather than comprehensive transition assurance. | Reference only. Root repository has no GitHub-detected license file; no code copied. |
| [KEMtrail](https://github.com/Nextron-Labs/KEMtrail) | Rust scanner for PQC readiness; tests are organized in `tests/cli.rs`, `tests/interop.rs`, and `tests/scan.rs`, with an ML-DSA fixture. Latest release observed v0.3.0 (2026-12-03); two open issues at review. | Apache-2.0 verified via GitHub API. Scanning/interop differs from transition state and historical trust invariants. No dependency or reuse. |
| [CCTV](https://github.com/C2SP/CCTV) | Community Cryptography Test Vectors per metadata; repository tree contains algorithm/vector packages, including ML-KEM. No latest release endpoint found; eight open issues at review. | Not a general historical signature trust engine. No repository license detected by GitHub API; no code copied or reused. |
| [cryptography](https://github.com/pyca/cryptography) | Python crypto/X.509 APIs with broad automated tests; backend support varies. | Used for disposable ECDSA keys/certificates/signatures. Path validation is delegated to OpenSSL CLI. |

## Added value and limitations

This release combines a policy evaluator, explicit non-pass unknown states, real local TLS group negotiation probes, synthetic anchored path check and separated historical/current evidence fields in one CLI. It does not claim novelty or claim upstream tools lack related tests. Differentiation remains a hypothesis pending broader comparative test review.

## Licensing and attribution

Apache-2.0; no upstream code copied. `cryptography` is a dependency under its own license; OpenSSL is an optional external executable. Verify exact upstream notices before any future code reuse. CCTV has no GitHub-detected license metadata, so code reuse is out of scope absent a license grant.
