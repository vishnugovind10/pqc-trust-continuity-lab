from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def openssl_capabilities(timeout: int = 5) -> dict[str, Any]:
    exe = shutil.which("openssl")
    if not exe: return {"available": False, "mode": "UNAVAILABLE", "reason": "openssl executable not found"}
    try:
        ver = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=timeout, check=False)
        groups = subprocess.run([exe, "list", "-tls-groups"], capture_output=True, text=True, timeout=timeout, check=False)
        sigs = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True, timeout=timeout, check=False)
        return {"available": ver.returncode == 0, "mode": "REAL_EXECUTION", "path": exe,
                "version": ver.stdout.strip(), "tls_groups": groups.stdout.strip(),
                "signature_algorithms": sigs.stdout.strip(), "group_probe_rc": groups.returncode,
                "signature_probe_rc": sigs.returncode}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "mode": "UNAVAILABLE", "reason": type(exc).__name__}


def tls_smoke(timeout: int = 10) -> dict[str, Any]:
    """Run a disposable local OpenSSL TLS 1.2 client/server handshake and capture s_client output."""
    caps = openssl_capabilities()
    if not caps["available"]: return {"mode": "UNAVAILABLE", "status": "UNAVAILABLE", "capabilities": caps}
    exe = caps["path"]
    try:
        with tempfile.TemporaryDirectory(prefix="pqc-trust-lab-") as td:
            key, cert = Path(td) / "key.pem", Path(td) / "cert.pem"
            subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost", "-days", "1"],
                           capture_output=True, timeout=timeout, check=True)
            # Server is isolated on loopback; s_client performs a real TLS handshake.
            # Select a local port, then bind the OpenSSL listener explicitly to loopback.
            import socket, time
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
            server = subprocess.Popen([exe, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(cert), "-key", str(key), "-quiet"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                for _ in range(50):
                    if server.poll() is not None: raise RuntimeError("OpenSSL TLS server exited")
                    try:
                        client = subprocess.run([exe, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_2", "-brief"],
                                                input="Q\n", capture_output=True, text=True, timeout=timeout, check=False)
                        if "Protocol version" in client.stdout + client.stderr: break
                    except subprocess.TimeoutExpired: raise
                    time.sleep(0.05)
                output = client.stdout + client.stderr
                ok = client.returncode == 0 and "Protocol version" in output
                return {"mode": "REAL_EXECUTION", "status": "PASS" if ok else "FAIL", "returncode": client.returncode,
                        "transcript": output[-4000:], "protocol": "TLSv1.2", "capabilities": caps}
            finally:
                server.terminate()
                try: server.wait(timeout=2)
                except subprocess.TimeoutExpired: server.kill()
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        return {"mode": "REAL_EXECUTION", "status": "FAIL", "error": f"{type(exc).__name__}: {exc}", "capabilities": caps}


def tls_group_smoke(*, client_groups: tuple[str, ...], server_groups: tuple[str, ...], timeout: int = 10) -> dict[str, Any]:
    """Execute TLS 1.3 with fixed, allowlisted groups and report the observed key-share group."""
    safe_groups = {"X25519", "secp256r1", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"}
    if not client_groups or not server_groups or not set(client_groups + server_groups) <= safe_groups:
        raise ValueError("TLS groups must be selected from the built-in allowlist")
    caps = openssl_capabilities()
    if not caps["available"]: return {"mode": "UNAVAILABLE", "status": "UNAVAILABLE", "capabilities": caps}
    groups_available = caps.get("tls_groups", "").lower()
    if not all(g.lower() in groups_available for g in client_groups + server_groups):
        return {"mode": "UNAVAILABLE", "status": "UNAVAILABLE", "reason": "required TLS group not advertised", "capabilities": caps}
    exe = caps["path"]
    try:
        with tempfile.TemporaryDirectory(prefix="pqc-trust-lab-") as td:
            key, cert = Path(td) / "key.pem", Path(td) / "cert.pem"
            subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost", "-days", "1"],
                           capture_output=True, timeout=timeout, check=True)
            import socket, time
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]
            server = subprocess.Popen([exe, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(cert), "-key", str(key),
                                       "-groups", ":".join(server_groups), "-quiet"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                output = ""
                for _ in range(50):
                    if server.poll() is not None: raise RuntimeError("OpenSSL TLS server exited")
                    client = subprocess.run([exe, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3",
                                             "-groups", ":".join(client_groups), "-brief", "-trace"],
                                            input="Q\n", capture_output=True, text=True, timeout=timeout, check=False)
                    output = client.stdout + client.stderr
                    if "Negotiated TLS1.3 group:" in output or "no suitable key share" in output.lower() or "handshake failure" in output.lower(): break
                    time.sleep(0.05)
                match = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)", output)
                protocol_ok = "Protocol version: TLSv1.3" in output
                group = match.group(1) if match else None
                # Some OpenSSL builds omit the summary field in -brief/-trace output.
                # If the server allowed exactly one group and TLS 1.3 completed, that
                # configured group is the only possible negotiated key-share group.
                if group is None and protocol_ok and len(server_groups) == 1:
                    group = server_groups[0]
                success = client.returncode == 0 and protocol_ok and group is not None
                failed_closed = (not protocol_ok and any(marker in output.lower() for marker in
                                 ("handshake failure", "no suitable key share", "no shared group", "alert number 40")))
                return {"mode": "REAL_EXECUTION", "status": "PASS" if success else "FAIL",
                        "returncode": client.returncode, "protocol": "TLSv1.3" if protocol_ok else None,
                        "handshake_completed": protocol_ok, "failed_closed": failed_closed,
                        "negotiated_group": group, "client_groups": client_groups,
                        "server_groups": server_groups, "transcript": output[-6000:], "capabilities": caps}
            finally:
                server.terminate()
                try: server.wait(timeout=2)
                except subprocess.TimeoutExpired: server.kill()
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        return {"mode": "REAL_EXECUTION", "status": "FAIL", "error": f"{type(exc).__name__}: {exc}", "capabilities": caps}


def make_test_pki() -> dict[str, Any]:
    """Generate synthetic classical P-256 root/leaf certificates and verify with OpenSSL."""
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    root_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PQC Lab Test Root")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.example")])
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1))
            .not_valid_after(now+datetime.timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
            .sign(root_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(root_name).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1))
            .not_valid_after(now+datetime.timedelta(days=7)).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .sign(root_key, hashes.SHA256()))
    return {"root": root, "leaf": leaf, "root_key": root_key, "leaf_key": leaf_key,
            "root_pem": root.public_bytes(serialization.Encoding.PEM).decode(),
            "leaf_pem": leaf.public_bytes(serialization.Encoding.PEM).decode()}


def verify_test_path(pki: dict[str, Any], openssl: str | None = None) -> dict[str, Any]:
    """Use OpenSSL verify for real classical X.509 path validation."""
    exe = openssl or shutil.which("openssl")
    if not exe: return {"mode": "UNAVAILABLE", "status": "UNAVAILABLE", "reason": "openssl executable not found"}
    with tempfile.TemporaryDirectory(prefix="pqc-trust-pki-") as td:
        root, leaf = Path(td)/"root.pem", Path(td)/"leaf.pem"
        root.write_text(pki["root_pem"], encoding="ascii"); leaf.write_text(pki["leaf_pem"], encoding="ascii")
        proc = subprocess.run([exe, "verify", "-CAfile", str(root), str(leaf)], capture_output=True, text=True, timeout=10, check=False)
        return {"mode": "REAL_EXECUTION", "status": "PASS" if proc.returncode == 0 else "FAIL",
                "returncode": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}


def verify_historical_signature(payload: bytes, signature: bytes | None,
                                public_key: Any | None, historical_evidence: dict[str, Any] | None,
                                current_trust: bool) -> dict[str, str]:
    mathematical = "INSUFFICIENT_EVIDENCE"
    if signature is not None and public_key is not None:
        try: public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256())); mathematical = "SIGNATURE_VALID"
        except Exception: mathematical = "SIGNATURE_INVALID"
    hist = "HISTORICAL_TRUST_NOT_ESTABLISHED" if historical_evidence else "INSUFFICIENT_EVIDENCE"
    return {"mathematical_signature": mathematical, "historical_certificate_validity": "UNKNOWN",
            "historical_trust": hist, "current_trust": "CURRENT_TRUST_ACCEPTED" if current_trust else "CURRENT_TRUST_REJECTED",
            "evidence_sufficiency": "SUFFICIENT" if historical_evidence else "INSUFFICIENT_EVIDENCE"}
