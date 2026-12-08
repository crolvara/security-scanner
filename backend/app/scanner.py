"""Scan orchestrator.

Fetches a primary response once (shared by header/cookie/auth checks), then runs
every registered check concurrently under a global deadline, emitting a progress
event as each finishes so the API can stream live updates over SSE.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from app.checks import ALL_CHECKS
from app.checks.base import CheckContext, Finding
from app.config import get_settings
from app.core.http_client import SafeHttpClient
from app.core.scoring import score_report
from app.core.severity import Severity

EventCallback = Callable[[dict], Awaitable[None]]


@dataclass
class ScanReport:
    target_url: str
    findings: list[Finding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "target_url": self.target_url,
            "error": self.error,
            **self.summary,
            "findings": [f.to_dict() for f in _sorted(self.findings)],
        }


def _sorted(findings: list[Finding]) -> list[Finding]:
    # Issues first (worst severity first), passed notes last.
    return sorted(findings, key=lambda f: (f.ok, -f.severity.rank, f.category))


async def run_scan(
    target_url: str,
    jwt_token: str | None = None,
    on_event: EventCallback | None = None,
    openapi_endpoints: list | None = None,
    openapi_total: int = 0,
) -> ScanReport:
    settings = get_settings()

    async def emit(event: dict) -> None:
        if on_event is not None:
            await on_event(event)

    async with SafeHttpClient() as client:
        # Primary fetch - also the first SSRF gate. If it fails, the whole scan
        # cannot proceed meaningfully.
        try:
            base_response = await client.request("GET", target_url)
        except Exception as exc:  # noqa: BLE001
            report = ScanReport(target_url=target_url, error=str(exc))
            await emit({"type": "error", "message": str(exc)})
            return report

        ctx = CheckContext(
            target_url=target_url,
            client=client,
            settings=settings,
            base_response=base_response,
            jwt_token=jwt_token,
            openapi_endpoints=openapi_endpoints,
            openapi_total=openapi_total,
        )

        all_findings: list[Finding] = []
        checks = [
            c for c in ALL_CHECKS
            if not (c.id == "jwt" and not jwt_token)
            and not (c.id == "openapi_inventory" and not openapi_endpoints)
        ]
        await emit({"type": "start", "total": len(checks),
                    "categories": [c.category for c in checks]})

        async def run_one(check) -> None:
            await emit({"type": "check_start", "category": check.category})
            try:
                found = await check.run(ctx)
            except Exception as exc:  # noqa: BLE001 - one check must not kill the scan
                # A scanner-side failure is not a target vulnerability, so mark
                # it ok=True: it stays visible as a note without inflating the
                # issue count or (mis)scoring the target at 0 weight.
                found = [Finding(
                    check_id=check.id, category=check.category,
                    title=f"Check “{check.name}” could not run",
                    severity=Severity.INFO, ok=True,
                    description=f"Internal error during execution: {exc}",
                    remediation="Try again; if it recurs, this is a bug in the scanner.",
                )]
            # Record findings the moment the check finishes, not when the
            # as_completed loop awaits it - otherwise a deadline firing between
            # completion and await would drop an already-finished check's findings
            # from the saved report even though they were streamed over SSE.
            all_findings.extend(found)
            await emit({"type": "check_done", "category": check.category,
                        "findings": [f.to_dict() for f in found]})

        tasks = [asyncio.create_task(run_one(c)) for c in checks]
        try:
            async with asyncio.timeout(settings.scan_total_deadline_seconds):
                for coro in asyncio.as_completed(tasks):
                    await coro
        except TimeoutError:
            # Not a target defect - a scanner constraint. ok=True keeps it as a
            # visible note without counting as an issue or scoring at 0 weight.
            all_findings.append(Finding(
                check_id="scanner", category="General",
                title="Scan exceeded the time limit",
                severity=Severity.INFO, ok=True,
                description="Some checks did not finish within the configured timeout.",
                remediation="Try again or increase the timeout for slow targets.",
            ))
        finally:
            # Cancel any checks still in flight so they can't keep hitting the
            # target past the deadline or leak "task exception never retrieved".
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        summary = score_report(all_findings)
        report = ScanReport(target_url=target_url, findings=all_findings, summary=summary)
        await emit({"type": "complete", **summary})
        return report
