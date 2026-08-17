from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .models import CheckResult, TriageReport


def build_curl_poc(target_url: str, result: CheckResult) -> str:
    method = str(result.evidence.get("method", "GET")).upper()
    path = str(result.evidence.get("path", "/"))
    url = f"{target_url.rstrip('/')}{path}"

    parts = [f"curl -i -sS -X {method}"]
    if result.evidence.get("authenticated"):
        parts.append('-H "Authorization: Bearer <LOW_PRIV_USER_TOKEN>"')
    payload = result.evidence.get("payload")
    if payload is not None:
        parts.append('-H "Content-Type: application/json"')
        parts.append(f"-d '{json.dumps(payload)}'")
    parts.append(f'"{url}"')
    return " \\\n  ".join(parts)


def format_advisory_markdown(report: TriageReport) -> str:
    lines = [
        f"# AppSec Triage Report (`{report.phase}`)",
        "",
        f"- **Target**: `{report.target_url}`",
        f"- **Summary**: {', '.join(f'{k}={v}' for k, v in sorted(report.summary.items())) or 'none'}",
        "",
        "| Alert | Severity | Kind | Verdict | Status | Expected |",
        "| :--- | :--- | :--- | :--- | ---: | :--- |",
    ]
    for r in report.results:
        lines.append(
            f"| `{r.alert_id}` | {r.severity} | {r.kind} | **{r.verdict}** | {r.http_status} | {r.expected_status} |"
        )

    actionable = [r for r in report.results if r.verdict in {"CONFIRMED", "REGRESSED"}]
    if actionable:
        lines.extend(["", "## Remediation Advisory", ""])
        for r in actionable:
            lines.extend(
                [
                    f"### {r.alert_id}: {r.title}",
                    f"- **Check**: `{r.evidence.get('method')} {r.evidence.get('path')}` returned HTTP `{r.http_status}` (expected `{r.expected_status}`).",
                    f"- **Recommended Fix**: {r.remediation}",
                    "- **Reproducible PoC (`curl`)**:",
                    "",
                    "```bash",
                    build_curl_poc(report.target_url, r),
                    "```",
                    "",
                ]
            )
    return "\n".join(lines).rstrip() + "\n"


def write_advisory(report: TriageReport, out_dir: str | Path) -> tuple[Path, Path]:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    stem = f"triage-{report.phase}"
    md_path = target / f"{stem}.md"
    json_path = target / f"{stem}.json"
    md_path.write_text(format_advisory_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    return md_path, json_path
