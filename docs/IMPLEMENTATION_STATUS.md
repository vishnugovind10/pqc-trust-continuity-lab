# Implementation status

Initial scope review: 2026-12-12.

## Implemented

- Transition allowlist; downgrade, negotiation-truthfulness and unknown-is-not-pass evaluation.
- OpenSSL discovery and capability probe through bounded subprocess calls.
- Local classical TLS baseline, conditional real TLS 1.3 X25519MLKEM768 handshake, group-restriction fallback probe, and synthetic classical path validation adapters.
- Synthetic ECDSA signature math, evidence sufficiency and separate historical/current trust fields.
- JSON and HTML evidence derived from a common structured result.

## Modelled only

- Classical fallback rejection under hybrid-required policy.
- Historical policy snapshot presence. Not historical certificate-path validation.
- Historical policy snapshot presence. Not historical certificate-path validation.

## Unavailable or deferred

- OQS provider integration and PQC certificate/signature execution.
- Network-path downgrade attacker simulation.
- PKI expiry, revocation, cross-signing, alternate path building and rollover sequences.
- Historical path validation and trusted timestamp evidence.
- Declarative YAML scenario loading and validation.
- Full provenance chain, revocation policy, transition completion-state enforcement (I-08–I-10, I-12).

The hybrid key-establishment execution tested X25519MLKEM768 through OpenSSL 3.5.9 on the development host. Generated certificate/signature cryptography is ECDSA P-256 with SHA-256. Do not infer certificate-signature migration from the TLS key-share test.
