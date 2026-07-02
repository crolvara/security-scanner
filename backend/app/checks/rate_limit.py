"""Rate limiting check.

Reads any advertised RateLimit headers, then sends a small, bounded burst of
HEAD requests to see whether the server responds with 429. The burst is
deliberately conservative (configurable) so the scan never behaves like a DoS.
"""
from __future__ import annotations

import asyncio

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

_RATE_HEADERS = (
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
    "x-ratelimit-limit", "x-ratelimit-remaining", "retry-after",
)


class RateLimitCheck(BaseCheck):
    id = "rate_limit"
    category = "Rate Limiting"
    name = "Rate limiting check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        resp = ctx.base_response
        findings: list[Finding] = []
        h = {k.lower(): v for k, v in (resp.headers.items() if resp else [])}

        advertised = {k: h[k] for k in _RATE_HEADERS if k in h}
        if advertised:
            evidence = " | ".join(f"{k}: {v}" for k, v in advertised.items())
            findings.append(self.finding(
                title="The server advertises rate limiting",
                severity=Severity.INFO, ok=True,
                description="RateLimit headers were found — a request throttling policy is in place.",
                remediation="No action required.", evidence=evidence,
                owasp="API4:2023 Unrestricted Resource Consumption",
            ))

        # Bounded burst probe.
        n = max(1, ctx.settings.rate_limit_burst_samples)
        statuses = await self._burst(ctx, n)
        got_429 = any(s == 429 for s in statuses)

        if got_429:
            findings.append(self.finding(
                title="Rate limiting is active",
                severity=Severity.INFO, ok=True,
                description=f"After {n} rapid requests the server returned 429 (Too Many Requests).",
                remediation="No action required.",
                evidence=f"{statuses.count(429)}/{n} requests → 429",
                owasp="API4:2023 Unrestricted Resource Consumption",
            ))
        elif not advertised:
            findings.append(self.finding(
                title="No rate limiting detected",
                severity=Severity.MEDIUM,
                description=f"{n} consecutive requests went through without 429 and without RateLimit headers — abuse/DoS is possible.",
                remediation="Introduce request throttling (per-IP/per-token) and return 429 with Retry-After.",
                evidence=f"Statuses: {_summarize(statuses)}",
                owasp="API4:2023 Unrestricted Resource Consumption", cwe="CWE-770",
            ))
        return findings

    async def _burst(self, ctx: CheckContext, n: int) -> list[int]:
        async def one() -> int:
            try:
                r = await ctx.client.request("HEAD", ctx.target_url)
                return r.status_code
            except Exception:  # noqa: BLE001
                return 0
        return list(await asyncio.gather(*(one() for _ in range(n))))


def _summarize(statuses: list[int]) -> str:
    counts: dict[int, int] = {}
    for s in statuses:
        counts[s] = counts.get(s, 0) + 1
    return ", ".join(f"{code}×{cnt}" for code, cnt in sorted(counts.items()))
