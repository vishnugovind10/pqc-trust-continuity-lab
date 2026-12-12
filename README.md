# PQC Trust Continuity Lab

An executable assurance harness for testing cryptographic trust transitions. It evaluates explicit invariants across protocol negotiation, certificate trust and historical signed evidence. This is a research testbed, not a migration inventory, production security product or formal verification system.

## Quick start

Requires Python 3.11+, pip, and OpenSSL on `PATH` for real TLS and certificate-path checks.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e '.[dev]'
pqc-trust-lab doctor
pqc-trust-lab scenarios list
pqc-trust-lab run --suite core
pytest -q
```

Results are paired JSON and HTML evidence files under `pqc-trust-results/`; pass `--out DIR` to change the location. JSON includes timestamps; findings and configuration hashes are stable for identical inputs.

## Implemented

- Configurable transition-state graph: classical, hybrid, PQC-preferred, PQC-required, degraded and unknown.
- Executable downgrade, hybrid-policy, negotiation-truthfulness and unknown-is-not-pass checks.
- OpenSSL version, TLS-group and signature-algorithm capability probes.
- Disposable local OpenSSL TLS 1.2 handshake, reported as real execution. This classical baseline does not prove PQC negotiation.
- When OpenSSL advertises `X25519MLKEM768`, a real TLS 1.3 hybrid key-establishment handshake with an ECDSA classical certificate; a controlled server group restriction also exercises classical fallback and fail-closed mismatch.
- Synthetic P-256 root and leaf checked using `openssl verify` against an explicit trust anchor.
- Separate mathematical signature result, historical evidence sufficiency and current-trust result.
- Seven CLI scenarios and JSON/HTML evidence output.

See [implementation status](docs/IMPLEMENTATION_STATUS.md), [upstream assessment](docs/research/UPSTREAM_ASSESSMENT.md), [existing work map](EXISTING_WORK_MAP.md), [threat model](docs/THREAT_MODEL.md), and [publication verification](docs/PUBLICATION_VERIFICATION.md).

## Execution modes and limitations

Scenarios identify `REAL_EXECUTION`, `MODEL_EXECUTION`, `STATIC_ANALYSIS` or `UNAVAILABLE`. The downgrade scenario restricts the local server's permitted TLS group and observes the client's negotiated result; it is a controlled capability-mismatch experiment, not an adversary on a network path. The hybrid test executes only when OpenSSL advertises the exact configured group. Missing support is unavailable, never a pass.

The TLS hybrid test uses X25519MLKEM768 for key establishment and an ECDSA P-256 certificate signature. No PQC certificate signature is tested. The PKI demonstration uses classical ECDSA certificates and does not implement full PKIX policy processing, revocation, cross-signing, or PQC certificates. Historical evidence demonstrates semantic separation only; it does not validate historical certificate paths or establish trusted signing time or legal non-repudiation.

Implemented invariant set: I-01 prohibited downgrade, I-02 negotiation truthfulness, I-03 hybrid enforcement, I-04 explicit anchor selection, I-05 historical/current decision separation, I-06 evidence sufficiency, I-07 certificate-path check, I-11 unknown is not pass. Full I-08 through I-10 and I-12 enforcement are deferred.

## CLI

```text
pqc-trust-lab doctor
pqc-trust-lab capabilities
pqc-trust-lab scenarios list
pqc-trust-lab run --suite core
pqc-trust-lab run --suite adversarial
pqc-trust-lab run --all
pqc-trust-lab run downgrade-policy --json
```

OpenSSL calls use fixed argument lists, temporary directories and timeouts. No shell commands are loaded from scenario data.

## Safety and license

Only disposable generated keys and certificates are used. A passing test is not proof of production security. This release does not claim PQC algorithm execution; no PQC handshake or PQC certificate was verified. Optional OQS integration remains future work. See [SECURITY.md](SECURITY.md). Licensed Apache-2.0.
