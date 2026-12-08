"""CLI runner for CI/CD pipelines.

Usage:
    python scan_cli.py https://example.com/api [--fail-under 70] [--jwt <token>] [--json]

Exit codes:
    0  scan completed and score >= --fail-under
    1  scan completed but score < --fail-under (gate failed)
    2  scan could not run (connection/SSRF error)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

# Ensure UTF-8 output so non-ASCII text never crashes a non-UTF console.
try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:  # noqa: BLE001
    pass

from app.core.tls_trust import enable_system_trust  # noqa: E402
from app.scanner import run_scan  # noqa: E402

# Trust the OS certificate store before any outbound TLS context is built, so
# scans work behind TLS-inspecting proxies/antivirus without weakening verification.
enable_system_trust()

_SEV_TAG = {
    "critical": "CRIT", "high": "HIGH", "medium": "MED ",
    "low": "LOW ", "info": "INFO",
}


async def _main() -> int:
    parser = argparse.ArgumentParser(description="API Security Scanner - CLI")
    parser.add_argument("url", help="Target API URL")
    parser.add_argument("--fail-under", type=int, default=70,
                        help="Fail (exit 1) if score is below this (default 70)")
    parser.add_argument("--jwt", default=None, help="JWT token to inspect")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()

    report = await run_scan(args.url, args.jwt)

    if report.error:
        if args.json:
            print(json.dumps({"error": report.error}, ensure_ascii=False))
        else:
            print(f"ERROR: the scan could not run - {report.error}")
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        s = report.summary
        print(f"\n  {args.url}")
        print(f"  Score: {s['grade']}  ({s['score']}/100)   Issues: {s['total_issues']}")
        print(f"  {s['severity_counts']}\n")
        for f in report.findings:
            if f.ok:
                continue
            tag = _SEV_TAG.get(f.severity.value, "----")
            print(f"  [{tag}] {f.category}: {f.title}")

    passed = report.summary["score"] >= args.fail_under
    if not args.json:
        verdict = "PASS" if passed else "FAIL"
        print(f"\n  Threshold {args.fail_under}: {verdict}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
