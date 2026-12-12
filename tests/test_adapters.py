from pqc_trust_lab.adapters import make_test_pki, openssl_capabilities, tls_group_smoke, verify_historical_signature, verify_test_path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

def test_synthetic_pki_path():
    result = verify_test_path(make_test_pki())
    assert result["status"] in {"PASS", "UNAVAILABLE"}

def test_historical_trust_requires_evidence():
    pki = make_test_pki(); payload = b"record"
    sig = pki["leaf_key"].sign(payload, ec.ECDSA(hashes.SHA256()))
    result = verify_historical_signature(payload, sig, pki["leaf_key"].public_key(), None, False)
    assert result["mathematical_signature"] == "SIGNATURE_VALID"
    assert result["historical_trust"] == "INSUFFICIENT_EVIDENCE"
    assert result["current_trust"] == "CURRENT_TRUST_REJECTED"

def test_real_hybrid_tls_when_openssl_advertises_group():
    if "X25519MLKEM768" not in openssl_capabilities().get("tls_groups", ""):
        import pytest
        pytest.skip("installed OpenSSL does not advertise X25519MLKEM768")
    result = tls_group_smoke(client_groups=("X25519MLKEM768",), server_groups=("X25519MLKEM768",))
    assert result["mode"] == "REAL_EXECUTION"
    assert result["status"] == "PASS"
    assert result["negotiated_group"] == "X25519MLKEM768"

def test_group_mismatch_is_observed_as_fail_closed():
    if "X25519MLKEM768" not in openssl_capabilities().get("tls_groups", ""):
        import pytest
        pytest.skip("installed OpenSSL does not advertise X25519MLKEM768")
    result = tls_group_smoke(client_groups=("X25519MLKEM768",), server_groups=("X25519",))
    assert result["mode"] == "REAL_EXECUTION"
    assert result["failed_closed"] is True
    assert result["negotiated_group"] is None

def test_group_restriction_exposes_classical_fallback():
    if "X25519MLKEM768" not in openssl_capabilities().get("tls_groups", ""):
        import pytest
        pytest.skip("installed OpenSSL does not advertise X25519MLKEM768")
    result = tls_group_smoke(client_groups=("X25519MLKEM768", "X25519"), server_groups=("X25519",))
    assert result["mode"] == "REAL_EXECUTION"
    assert result["handshake_completed"] is True
    assert result["negotiated_group"] == "X25519"
