from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import httpx

from .allowlist import ensure_allowed_path, ensure_allowed_target
from .models import CandidateAlert, CheckResult, TriageReport, Verdict


def load_alerts(path: str | Path) -> list[CandidateAlert]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        CandidateAlert(
            id=str(item["id"]),
            title=str(item["title"]),
            kind=str(item["kind"]),
            severity=str(item.get("severity", "high")),
            method=str(item.get("method", "GET")).upper(),
            path=str(item["path"]),
            remediation=str(item.get("remediation", "")),
            actor_token=item.get("actor_token"),
            expected_owner=item.get("expected_owner"),
            payload=item.get("payload"),
        )
        for item in raw
    ]


def _classify(vulnerable: bool, phase: Literal["initial", "reverify"], previously_confirmed: bool) -> Verdict:
    if phase == "reverify" and previously_confirmed:
        return "REGRESSED" if vulnerable else "FIXED"
    return "CONFIRMED" if vulnerable else "FALSE_POSITIVE"


def verify_alerts(
    base_url: str,
    alerts: list[CandidateAlert],
    *,
    client: httpx.Client | None = None,
    phase: Literal["initial", "reverify"] = "initial",
    confirmed_ids: set[str] | None = None,
) -> TriageReport:
    target = ensure_allowed_target(base_url)
    prior = confirmed_ids or set()
    own_client = client is None
    http = client or httpx.Client(base_url=target, timeout=10.0, follow_redirects=False)
    results: list[CheckResult] = []

    try:
        for alert in alerts:
            safe_path = ensure_allowed_path(alert.path)

            if alert.kind == "bola":
                headers = {"Authorization": f"Bearer {alert.actor_token}"} if alert.actor_token else {}
                res = http.request(alert.method, safe_path, headers=headers, follow_redirects=False)
                leaked = False
                if res.status_code == 200:
                    try:
                        body = res.json()
                        leaked = alert.expected_owner is None or body.get("owner") == alert.expected_owner
                    except ValueError:
                        leaked = True
                verdict = _classify(leaked, phase, alert.id in prior)
                results.append(
                    CheckResult(
                        alert_id=alert.id,
                        title=alert.title,
                        kind=alert.kind,
                        severity=alert.severity,
                        verdict=verdict,
                        http_status=res.status_code,
                        expected_status="403",
                        remediation=alert.remediation,
                        evidence={
                            "method": alert.method,
                            "path": safe_path,
                            "authenticated": bool(alert.actor_token),
                            "owner_mismatch": leaked,
                        },
                    )
                )

            elif alert.kind == "missing_auth":
                res = http.request(alert.method, safe_path, follow_redirects=False)
                exposed = res.status_code == 200
                verdict = _classify(exposed, phase, alert.id in prior)
                results.append(
                    CheckResult(
                        alert_id=alert.id,
                        title=alert.title,
                        kind=alert.kind,
                        severity=alert.severity,
                        verdict=verdict,
                        http_status=res.status_code,
                        expected_status="401/403",
                        remediation=alert.remediation,
                        evidence={
                            "method": alert.method,
                            "path": safe_path,
                            "authenticated": False,
                            "unauthenticated_200": exposed,
                        },
                    )
                )

            elif alert.kind == "privilege_escalation":
                headers = {"Authorization": f"Bearer {alert.actor_token}"} if alert.actor_token else {}
                res = http.request(alert.method, safe_path, headers=headers, follow_redirects=False)
                escalated = res.status_code == 200
                verdict = _classify(escalated, phase, alert.id in prior)
                results.append(
                    CheckResult(
                        alert_id=alert.id,
                        title=alert.title,
                        kind=alert.kind,
                        severity=alert.severity,
                        verdict=verdict,
                        http_status=res.status_code,
                        expected_status="403",
                        remediation=alert.remediation,
                        evidence={
                            "method": alert.method,
                            "path": safe_path,
                            "authenticated": bool(alert.actor_token),
                            "low_priv_admin_access": escalated,
                        },
                    )
                )

            elif alert.kind == "mass_assignment":
                headers = {"Authorization": f"Bearer {alert.actor_token}"} if alert.actor_token else {}
                payload = alert.payload if alert.payload is not None else {"role": "admin"}
                res = http.request(alert.method, safe_path, headers=headers, json=payload, follow_redirects=False)
                mutated = False
                if res.status_code in {200, 201}:
                    try:
                        body = res.json()
                        mutated = all(body.get(k) == v for k, v in payload.items())
                    except ValueError:
                        mutated = False
                verdict = _classify(mutated, phase, alert.id in prior)
                results.append(
                    CheckResult(
                        alert_id=alert.id,
                        title=alert.title,
                        kind=alert.kind,
                        severity=alert.severity,
                        verdict=verdict,
                        http_status=res.status_code,
                        expected_status="403",
                        remediation=alert.remediation,
                        evidence={
                            "method": alert.method,
                            "path": safe_path,
                            "authenticated": bool(alert.actor_token),
                            "payload": payload,
                            "privileged_fields_mutated": mutated,
                        },
                    )
                )

            else:
                raise ValueError(f"Unsupported alert kind: {alert.kind}")
    finally:
        if own_client:
            http.close()

    summary: dict[str, int] = {}
    for r in results:
        summary[r.verdict] = summary.get(r.verdict, 0) + 1

    return TriageReport(target_url=target, phase=phase, results=results, summary=summary)
