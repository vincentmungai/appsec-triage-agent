from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Verdict = Literal["CONFIRMED", "FALSE_POSITIVE", "FIXED", "REGRESSED", "ERROR"]
AlertKind = Literal["bola", "missing_auth", "privilege_escalation", "mass_assignment"]


@dataclass(frozen=True)
class CandidateAlert:
    id: str
    title: str
    kind: str
    severity: str
    method: str
    path: str
    remediation: str
    actor_token: str | None = None
    expected_owner: str | None = None
    payload: dict[str, Any] | None = None


@dataclass
class CheckResult:
    alert_id: str
    title: str
    kind: str
    severity: str
    verdict: Verdict
    http_status: int
    expected_status: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class TriageReport:
    target_url: str
    phase: Literal["initial", "reverify"]
    results: list[CheckResult]
    summary: dict[str, int]
