# Threat model

## Purpose and scope

This lab checks selected trust-transition behavior against local policy using synthetic, isolated environments. In scope: policy permitting classical fallback when hybrid is required; mismatch between observed and reported negotiation; missing capability incorrectly presented as success; generated classical certificate path validation against an explicit root; absent historical evidence.

## Out of scope

Cryptanalysis, side channels, production PKI operations, real credentials, distributed attackers, CA governance, revocation services, trusted timestamps, legal validity, full TLS downgrade attack simulation, algorithm conformance, FIPS validation, formal verification and comprehensive security assurance.

## Assumptions

Scenario input and local Python runtime are trusted. OpenSSL is external and version-dependent; its path and version are recorded. TLS demo binds to loopback using temporary certificates. No network-facing service is intended.

## Evidence handling

Reports can contain tool transcripts and environment metadata. Private keys are generated in temporary directories and never serialized. Evidence is diagnostic, not a security certification.
