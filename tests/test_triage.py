from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from demo_api.app import create_demo_app
from triage.advisory import format_advisory_markdown, write_advisory
from triage.allowlist import ensure_allowed_path, ensure_allowed_target
from triage.checks import load_alerts, verify_alerts
from triage.models import CandidateAlert

ALERTS_PATH = Path(__file__).resolve().parent.parent / "alerts" / "sample_alerts.json"


def test_allowlist_blocks_external_hosts_and_protocol_relative_path_bypasses() -> None:
    assert ensure_allowed_target("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert ensure_allowed_target("http://demo-api:8000") == "http://demo-api:8000"
    with pytest.raises(ValueError, match="Refusing non-allowlisted host"):
        ensure_allowed_target("https://example.com")

    assert ensure_allowed_path("/api/invoices/inv-bob-1") == "/api/invoices/inv-bob-1"
    for malicious_path in ["//evil.com/x", "https://evil.com/x", "http://169.254.169.254/", "api/no-leading-slash", "/api\\evil"]:
        with pytest.raises(ValueError, match="Refusing invalid or non-relative alert path"):
            ensure_allowed_path(malicious_path)


def test_verify_alerts_rejects_malicious_path_and_unknown_alert_kind() -> None:
    vuln_client = TestClient(create_demo_app(mode="vulnerable"), base_url="http://127.0.0.1:8000")

    bad_path_alert = CandidateAlert(
        id="ALERT-SSRFPOC",
        title="Path Override Attempt",
        kind="missing_auth",
        severity="high",
        method="GET",
        path="//evil.com/secret",
        remediation="N/A",
    )
    with pytest.raises(ValueError, match="Refusing invalid or non-relative alert path"):
        verify_alerts("http://127.0.0.1:8000", [bad_path_alert], client=vuln_client)

    unknown_kind_alert = CandidateAlert(
        id="ALERT-UNKNOWN",
        title="Unknown Kind",
        kind="graphql_introspection",
        severity="low",
        method="GET",
        path="/api/settings/billing",
        remediation="N/A",
    )
    with pytest.raises(ValueError, match="Unsupported alert kind: graphql_introspection"):
        verify_alerts("http://127.0.0.1:8000", [unknown_kind_alert], client=vuln_client)


def test_initial_triage_confirms_real_issues_emits_curl_pocs_and_drops_false_positive() -> None:
    alerts = load_alerts(ALERTS_PATH)
    vuln_client = TestClient(create_demo_app(mode="vulnerable"), base_url="http://127.0.0.1:8000")
    report = verify_alerts("http://127.0.0.1:8000", alerts, client=vuln_client, phase="initial")

    verdicts = {r.alert_id: r.verdict for r in report.results}
    assert verdicts["ALERT-001"] == "CONFIRMED"
    assert verdicts["ALERT-002"] == "CONFIRMED"
    assert verdicts["ALERT-003"] == "FALSE_POSITIVE"
    assert verdicts["ALERT-004"] == "CONFIRMED"
    assert verdicts["ALERT-005"] == "CONFIRMED"

    md = format_advisory_markdown(report)
    assert "## Remediation Advisory" in md
    for confirmed_id in ("ALERT-001", "ALERT-002", "ALERT-004", "ALERT-005"):
        assert confirmed_id in md
    assert "### ALERT-003" not in md
    assert "curl -i -sS -X PATCH" in md
    assert "<LOW_PRIV_USER_TOKEN>" in md
    assert "demo-token-alice" not in md


def test_patch_loop_reverifies_fixes_after_patching(tmp_path: Path) -> None:
    alerts = load_alerts(ALERTS_PATH)

    vuln_client = TestClient(create_demo_app(mode="vulnerable"), base_url="http://127.0.0.1:8000")
    initial = verify_alerts("http://127.0.0.1:8000", alerts, client=vuln_client, phase="initial")
    confirmed_ids = {r.alert_id for r in initial.results if r.verdict == "CONFIRMED"}
    assert confirmed_ids == {"ALERT-001", "ALERT-002", "ALERT-004", "ALERT-005"}
    write_advisory(initial, tmp_path)

    patched_client = TestClient(create_demo_app(mode="patched"), base_url="http://127.0.0.1:8000")
    reverify = verify_alerts(
        "http://127.0.0.1:8000",
        alerts,
        client=patched_client,
        phase="reverify",
        confirmed_ids=confirmed_ids,
    )
    verdicts = {r.alert_id: r.verdict for r in reverify.results}
    assert verdicts["ALERT-001"] == "FIXED"
    assert verdicts["ALERT-002"] == "FIXED"
    assert verdicts["ALERT-003"] == "FALSE_POSITIVE"
    assert verdicts["ALERT-004"] == "FIXED"
    assert verdicts["ALERT-005"] == "FIXED"

    md_path, json_path = write_advisory(reverify, tmp_path)
    assert md_path.exists() and json_path.exists()
