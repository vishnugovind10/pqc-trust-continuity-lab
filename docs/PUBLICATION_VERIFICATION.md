# Publication verification

Verified: 2026-12-12.

## Repository

- URL: https://github.com/vishnugovind10/pqc-trust-continuity-lab
- Visibility: public; default branch `main`; GitHub template flag enabled.
- License: Apache-2.0.
- Topics: post-quantum-cryptography, pqc, cryptographic-agility, tls, pki, hybrid-cryptography, openssl, security-testing, certificate-validation, trust-anchor, cryptographic-assurance, python.

## Published checks

- Commit `b588f63` CI run `48906163591`: passed on Python 3.11 and 3.12. Each clean GitHub Actions checkout installed the package, ran pytest, listed scenarios, ran the core suite and validated the synthetic trust-anchor scenario.
- Initial commit CI run `48905426964`: passed on Python 3.11 and 3.12.
- Release `v0.1.0`: https://github.com/vishnugovind10/pqc-trust-continuity-lab/releases/tag/v0.1.0
- Release workflow run `48905500205`: passed tests, built the source distribution and wheel, and attached both assets.
- Local build on Windows produced a wheel and source distribution. Local tests: 9 passed with OpenSSL 3.5.9 available from the Git for Windows toolchain.

## Real execution observed

- TLS 1.2 classical baseline: PASS.
- TLS 1.3 `X25519MLKEM768` hybrid key-establishment handshake: PASS; the actual negotiated group was recorded from OpenSSL output. Server certificate signature remained ECDSA P-256.
- Client restricted to `X25519MLKEM768` against an X25519-only server: handshake failed closed.
- Client permitted `X25519MLKEM768` and X25519 against an X25519-only server: negotiated X25519; hybrid-required assurance findings report FAIL as a detected policy violation.
- Synthetic ECDSA P-256 root and leaf path validation by OpenSSL: PASS.

## Clean-clone note

The public repository was checked out by both passing GitHub Actions jobs; their install, test and quick-start commands passed. A separate local temporary-clone install attempt was blocked by a PyPI connection timeout. The local OpenSSL execution and package tests were run from the development checkout, while the remote CI runs verified clean checkout installation on Python 3.11 and 3.12.

## Limitations

The hybrid TLS result validates the configured OpenSSL execution and observed group only. It is not a FIPS conformance test, production security assurance, PQC certificate-signature validation, full downgrade attacker simulation, historical trust proof, or comprehensive PKIX validation. OpenSSL GitHub Actions warnings note that the selected action versions target Node.js 20 and are currently being run on Node.js 24; checks completed successfully.
