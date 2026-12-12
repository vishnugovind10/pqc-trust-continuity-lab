from __future__ import annotations
import argparse, html, json, platform, sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import __version__
from .adapters import make_test_pki, openssl_capabilities, tls_group_smoke, tls_smoke, verify_historical_signature, verify_test_path
from .core import Finding, Mode, ScenarioResult, Status, TrustState, TransitionPolicy, config_hash, evaluate_negotiation, result_status

SCENARIOS = {
 "tls-baseline": ("Classical TLS implementation baseline", "real-tls"),
 "hybrid-negotiation": ("Probe for an implemented hybrid TLS group", "capability"),
 "downgrade-policy": ("Reject classical result under hybrid-required policy", "model-downgrade"),
 "capability-mismatch": ("Classify missing hybrid capability without claiming success", "capability"),
 "trust-anchor-rollover": ("Validate synthetic classical certificate path with selected anchor", "pki"),
 "historical-evidence": ("Keep signature math separate from historical and current trust", "historical"),
 "insufficient-evidence": ("Do not assert historical trust without required evidence", "insufficient"),
}

def execute(scenario: str) -> ScenarioResult:
    title, kind = SCENARIOS[scenario]
    cfg = {"scenario": scenario, "policy": "hybrid-required" if kind == "model-downgrade" else "explicit"}
    findings: list[Finding] = []; evidence = {}; mode = Mode.MODEL_EXECUTION; observed = ""; expected = ""
    if kind == "model-downgrade" and scenario != "downgrade-policy":
        findings = evaluate_negotiation(required="HYBRID_REQUIRED", negotiated="CLASSICAL", reported="CLASSICAL")
        findings[0].invariant_id = "I-01"
        expected = "Classical fallback is rejected by policy"; observed = "Model input represents a classical-only negotiation; no network attack is executed."
    elif kind == "capability" and scenario not in {"hybrid-negotiation", "capability-mismatch"}:
        cap = openssl_capabilities(); evidence["openssl"] = cap; mode = Mode.REAL_EXECUTION if cap["available"] else Mode.UNAVAILABLE
        groups = cap.get("tls_groups", "")
        hybrid = any(x in groups.lower() for x in ("mlkem", "kyber"))
        status = Status.PASS if hybrid else Status.UNAVAILABLE
        findings = [Finding("I-11", status, "Hybrid TLS group is listed by the installed OpenSSL." if hybrid else "No verified hybrid TLS group capability; no PQC negotiation claimed.", {"hybrid_group_observed": hybrid})]
        observed = "Capability probe only; no hybrid handshake executed."; expected = "Report real observed support or UNAVAILABLE"
    elif scenario == "hybrid-negotiation":
        evidence = tls_group_smoke(client_groups=("X25519MLKEM768",), server_groups=("X25519MLKEM768",))
        mode = Mode(evidence["mode"]); status = Status(evidence["status"])
        hybrid_observed = evidence.get("negotiated_group") == "X25519MLKEM768"
        hybrid_status = status if hybrid_observed or mode == Mode.UNAVAILABLE else Status.FAIL
        findings = [Finding("I-02", status, "Observed TLS 1.3 key-share group recorded by OpenSSL trace.", evidence),
                    Finding("I-03", hybrid_status,
                            "Required hybrid group negotiated." if hybrid_observed else ("Hybrid capability unavailable." if mode == Mode.UNAVAILABLE else "Observed group did not meet the hybrid requirement."))]
        observed = f"TLS 1.3 negotiated key-share group: {evidence.get('negotiated_group') or 'not observed'}"; expected = "X25519MLKEM768 negotiated in a real local TLS 1.3 handshake"
    elif scenario == "downgrade-policy":
        evidence = tls_group_smoke(client_groups=("X25519MLKEM768", "X25519"), server_groups=("X25519",))
        mode = Mode(evidence["mode"])
        group = evidence.get("negotiated_group")
        if mode == Mode.UNAVAILABLE:
            findings = [Finding("I-11", Status.UNAVAILABLE, "Required hybrid capability unavailable; fallback was not tested.", evidence)]
        elif group == "X25519":
            findings = [Finding("I-01", Status.FAIL, "Controlled capability mismatch produced classical-only TLS despite hybrid-required policy.", evidence),
                        Finding("I-03", Status.FAIL, "Hybrid-required policy would reject the observed classical-only result.", {"negotiated_group": group})]
        elif evidence.get("failed_closed"):
            findings = [Finding("I-01", Status.PASS, "TLS negotiation failed instead of accepting a classical-only fallback.", evidence)]
        else:
            findings = [Finding("I-11", Status.UNKNOWN, "No negotiated group observed; downgrade outcome is unknown.", evidence)]
        observed = f"Controlled server capability mismatch; negotiated group: {group or 'no TLS group observed'}"
        expected = "No classical-only session may be accepted under hybrid-required policy"
    elif scenario == "capability-mismatch":
        evidence = tls_group_smoke(client_groups=("X25519MLKEM768",), server_groups=("X25519",))
        mode = Mode(evidence["mode"])
        status = Status.UNAVAILABLE if mode == Mode.UNAVAILABLE else (Status.PASS if evidence.get("failed_closed") else Status.FAIL)
        findings = [Finding("I-03", status, "Mismatched hybrid capability fails closed." if status == Status.PASS else "Unexpected negotiation or capability unavailable.", evidence)]
        observed = f"Client requires hybrid group; server permits classical X25519; observed: {evidence.get('negotiated_group') or 'no group'}"
        expected = "Handshake fails closed when no common required group exists"
    elif kind == "real-tls":
        evidence = tls_smoke(); mode = Mode(evidence["mode"]); status = Status(evidence["status"])
        findings = [Finding("I-02", status, "Local OpenSSL TLS 1.2 handshake result recorded.", evidence)]; observed = "Local TLS handshake executed with installed OpenSSL."; expected = "Capture actual TLS handshake outcome"
    elif kind == "pki":
        pki = make_test_pki(); evidence = verify_test_path(pki); mode = Mode(evidence["mode"])
        status = Status(evidence["status"]); findings = [Finding("I-04", status, "Synthetic root-to-leaf path checked by OpenSSL.", evidence), Finding("I-07", status, "Certificate path checked against explicit test trust anchor.", {"trust_anchor": "synthetic test root"})]
        observed = "Synthetic classical P-256 leaf and root validated by OpenSSL."; expected = "Path accepted only under supplied test root"
    elif kind in ("historical", "insufficient"):
        pki = make_test_pki(); payload = b"synthetic historical evidence payload"
        signature = pki["leaf_key"].sign(payload, ec.ECDSA(hashes.SHA256()))
        has = kind == "historical"
        evidence = verify_historical_signature(payload, signature, pki["leaf_key"].public_key(), {"policy_snapshot": "synthetic"} if has else None, current_trust=False)
        st = Status.PASS if has and evidence["mathematical_signature"] == "SIGNATURE_VALID" else Status.UNKNOWN
        findings = [Finding("I-05", st, "Mathematical signature and trust decisions are separate fields.", evidence), Finding("I-06", Status.PASS if has else Status.UNKNOWN, "Historical trust is not asserted without evidence." if not has else "Evidence bundle contains a synthetic policy snapshot."), Finding("I-11", Status.UNKNOWN if not has else Status.PASS, "Insufficient evidence remains unknown." if not has else "Evidence sufficiency is explicit.")]
        observed = json.dumps(evidence, sort_keys=True); expected = "Separate cryptographic validity, historical trust and current trust"
    findings_status = result_status(findings)
    return ScenarioResult(scenario, mode, findings_status, observed, expected, config_hash(cfg), findings,
                          {"title": title, **evidence})

def write_result(result: ScenarioResult, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = out / f"{result.scenario_id}-{stamp}.json"
    doc = {"run_id": f"{result.scenario_id}-{stamp}", "executed_at_utc": datetime.now(timezone.utc).isoformat(),
           "python": platform.python_version(), "result": result.to_dict()}
    dest.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    body = "".join(f"<tr><td>{html.escape(f.invariant_id)}</td><td>{html.escape(f.status.value)}</td><td>{html.escape(f.summary)}</td></tr>" for f in result.findings)
    page = f"<!doctype html><meta charset='utf-8'><title>PQC Trust Lab Evidence</title><h1>{html.escape(result.scenario_id)}</h1><p>Status: {result.status.value} · Mode: {result.execution_mode.value}</p><p>Configuration SHA-256: <code>{result.config_sha256}</code></p><table><thead><tr><th>Invariant</th><th>Status</th><th>Finding</th></tr></thead><tbody>{body}</tbody></table><pre>{html.escape(result.observed)}</pre>"
    dest.with_suffix(".html").write_text(page, encoding="utf-8")
    return dest

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqc-trust-lab", description="Adversarial assurance for cryptographic trust transitions")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor"); sub.add_parser("capabilities")
    s = sub.add_parser("scenarios"); ss = s.add_subparsers(dest="scenario_command", required=True); ss.add_parser("list")
    r = sub.add_parser("run"); r.add_argument("scenario", nargs="?", choices=SCENARIOS); r.add_argument("--scenario", dest="scenario_option", choices=SCENARIOS); r.add_argument("--suite", choices=["core", "adversarial", "all"]); r.add_argument("--all", action="store_true"); r.add_argument("--out", type=Path, default=Path("pqc-trust-results")); r.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.command == "doctor": print(json.dumps({"python": platform.python_version(), "openssl": openssl_capabilities()}, indent=2)); return 0
    if args.command == "capabilities": print(json.dumps(openssl_capabilities(), indent=2)); return 0
    if args.command == "scenarios":
        for sid, (title, _) in SCENARIOS.items(): print(f"{sid:24} {title}")
        return 0
    if args.command == "run":
        chosen = args.scenario_option or args.scenario
        ids = [chosen] if chosen else list(SCENARIOS)
        if args.all: ids = list(SCENARIOS)
        if args.suite == "core": ids = ["tls-baseline", "trust-anchor-rollover", "historical-evidence", "insufficient-evidence"]
        if args.suite == "adversarial": ids = ["downgrade-policy", "capability-mismatch", "trust-anchor-rollover", "insufficient-evidence"]
        results = [execute(x) for x in ids]
        for res in results:
            path = write_result(res, args.out)
            print(json.dumps(res.to_dict(), indent=2) if args.json else f"{res.status.value:12} {res.scenario_id} [{res.execution_mode.value}] -> {path}")
        return 1 if any(x.status == Status.FAIL for x in results) else 0
    return 2

if __name__ == "__main__": raise SystemExit(main())
