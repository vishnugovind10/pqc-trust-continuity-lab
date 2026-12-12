from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from hashlib import sha256
import json
from typing import Any


class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNAVAILABLE = "UNAVAILABLE"


class Mode(StrEnum):
    REAL_EXECUTION = "REAL_EXECUTION"
    MODEL_EXECUTION = "MODEL_EXECUTION"
    STATIC_ANALYSIS = "STATIC_ANALYSIS"
    UNAVAILABLE = "UNAVAILABLE"


class TrustState(StrEnum):
    CLASSICAL = "CLASSICAL"
    HYBRID = "HYBRID"
    PQC_PREFERRED = "PQC_PREFERRED"
    PQC_REQUIRED = "PQC_REQUIRED"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class TransitionPolicy:
    allowed: dict[str, tuple[str, ...]] = field(default_factory=lambda: {
        "CLASSICAL": ("HYBRID", "DEGRADED"),
        "HYBRID": ("PQC_PREFERRED", "PQC_REQUIRED", "DEGRADED"),
        "PQC_PREFERRED": ("PQC_REQUIRED", "DEGRADED"),
        "PQC_REQUIRED": ("DEGRADED",),
        "DEGRADED": ("CLASSICAL", "HYBRID", "PQC_PREFERRED", "PQC_REQUIRED", "UNKNOWN"),
        "UNKNOWN": ("CLASSICAL", "HYBRID", "PQC_PREFERRED", "PQC_REQUIRED", "DEGRADED"),
    })

    def permits(self, source: TrustState, target: TrustState) -> bool:
        return target.value in self.allowed.get(source.value, ())


@dataclass
class Finding:
    invariant_id: str
    status: Status
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScenarioResult:
    scenario_id: str
    execution_mode: Mode
    status: Status
    observed: str
    expected: str
    config_sha256: str
    findings: list[Finding]
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        def conv(obj: Any) -> Any:
            if isinstance(obj, StrEnum): return obj.value
            if hasattr(obj, "__dataclass_fields__"): return {k: conv(v) for k, v in asdict(obj).items()}
            if isinstance(obj, dict): return {k: conv(v) for k, v in obj.items()}
            if isinstance(obj, (tuple, list)): return [conv(v) for v in obj]
            return obj
        return conv(self)


def config_hash(config: dict[str, Any]) -> str:
    stable = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    return sha256(stable).hexdigest()


def evaluate_negotiation(*, required: str, negotiated: str | None,
                         reported: str | None = None, available: bool = True) -> list[Finding]:
    """Evaluate downgrade, hybrid enforcement, truthful reporting and unknown handling."""
    if not available or negotiated is None:
        return [Finding("I-11", Status.UNAVAILABLE if not available else Status.UNKNOWN,
                        "Negotiation capability or observation is unavailable.")]
    acceptable = negotiated == required or (required == "PQC_PREFERRED" and negotiated in {"HYBRID", "PQC"})
    truthful = reported is None or reported == negotiated
    findings = [
        Finding("I-01", Status.PASS if acceptable else Status.FAIL,
                "Negotiated security meets the configured minimum." if acceptable else "Negotiated security is below the configured minimum.",
                {"required": required, "negotiated": negotiated}),
        Finding("I-03", Status.PASS if required != "HYBRID_REQUIRED" or negotiated == "HYBRID" else Status.FAIL,
                "Hybrid requirement enforced." if required != "HYBRID_REQUIRED" or negotiated == "HYBRID" else "Classical-only result violates hybrid-required policy."),
        Finding("I-02", Status.PASS if truthful else Status.FAIL,
                "Reported properties match observed negotiation." if truthful else "Reported properties differ from observed negotiation.",
                {"reported": reported, "observed": negotiated}),
    ]
    return findings


def result_status(findings: list[Finding]) -> Status:
    # Unknown/unavailable can never be converted to PASS.
    if any(f.status == Status.FAIL for f in findings): return Status.FAIL
    if any(f.status in (Status.UNKNOWN, Status.UNAVAILABLE) for f in findings):
        return Status.UNAVAILABLE if any(f.status == Status.UNAVAILABLE for f in findings) else Status.UNKNOWN
    return Status.PASS
