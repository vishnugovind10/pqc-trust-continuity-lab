from pqc_trust_lab.core import Status, TrustState, TransitionPolicy, evaluate_negotiation, result_status

def test_transition_policy_and_recovery():
    policy = TransitionPolicy()
    assert policy.permits(TrustState.CLASSICAL, TrustState.HYBRID)
    assert not policy.permits(TrustState.CLASSICAL, TrustState.PQC_REQUIRED)
    assert policy.permits(TrustState.DEGRADED, TrustState.PQC_REQUIRED)

def test_classical_fallback_fails_hybrid_policy():
    findings = evaluate_negotiation(required="HYBRID_REQUIRED", negotiated="CLASSICAL")
    assert any(f.invariant_id == "I-01" and f.status == Status.FAIL for f in findings)
    assert result_status(findings) == Status.FAIL

def test_unknown_never_becomes_pass():
    assert result_status(evaluate_negotiation(required="PQC", negotiated=None)) == Status.UNKNOWN
    assert result_status(evaluate_negotiation(required="PQC", negotiated=None, available=False)) == Status.UNAVAILABLE

def test_negotiation_truthfulness():
    findings = evaluate_negotiation(required="CLASSICAL", negotiated="CLASSICAL", reported="PQC")
    assert any(f.invariant_id == "I-02" and f.status == Status.FAIL for f in findings)
