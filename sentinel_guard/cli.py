from __future__ import annotations

import argparse
import json
import sys

from sentinel_guard import __version__
from sentinel_guard.audit import findings_as_dicts, run_audit
from sentinel_guard.response import INCIDENT_RESPONSE_STEPS


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-guard",
        description="Run read-only security checks on this Linux device.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="Print audit findings as JSON.")
    output.add_argument(
        "--incident-response",
        action="store_true",
        help="Print a safe incident-response checklist without running the audit.",
    )
    args = parser.parse_args()

    if args.incident_response:
        print("Incident-response checklist")
        for step in INCIDENT_RESPONSE_STEPS:
            print(f"\n{step}")
        return 0

    findings = run_audit()
    if args.json:
        json.dump(findings_as_dicts(findings), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for finding in findings:
            print(f"[{finding.status.upper()}] {finding.check}: {finding.summary}")
        print("\nReview findings in context; this audit cannot determine with certainty whether a device is compromised.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
