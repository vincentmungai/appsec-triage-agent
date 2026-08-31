from __future__ import annotations

import argparse
import json
from pathlib import Path

from .advisory import format_advisory_markdown, write_advisory
from .checks import load_alerts, verify_alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify scoped AppSec alerts against a local demo API")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--alerts", default=str(Path(__file__).resolve().parent.parent / "alerts" / "sample_alerts.json"))
    parser.add_argument("--phase", choices=["initial", "reverify"], default="initial")
    parser.add_argument("--confirmed-from", default=None, help="Path to prior triage-initial.json report")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    confirmed_ids: set[str] | None = None
    if args.confirmed_from:
        prior = json.loads(Path(args.confirmed_from).read_text(encoding="utf-8"))
        confirmed_ids = {r["alert_id"] for r in prior.get("results", []) if r.get("verdict") == "CONFIRMED"}

    alerts = load_alerts(args.alerts)
    report = verify_alerts(
        args.base_url,
        alerts,
        phase=args.phase,
        confirmed_ids=confirmed_ids,
    )
    print(format_advisory_markdown(report))
    if args.out:
        md_path, json_path = write_advisory(report, args.out)
        print(f"Saved: {md_path}\nSaved: {json_path}")


if __name__ == "__main__":
    main()
