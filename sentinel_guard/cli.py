from __future__ import annotations

import argparse
import json
import sys

from sentinel_guard import __version__
from sentinel_guard.audit import findings_as_dicts, run_audit


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-guard",
        description="Run read-only security checks on this Linux device.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON.")
    args = parser.parse_args()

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
