"""OpenAPI endpoint inventory check.

Runs only when a spec was supplied. Enumerates the declared endpoints and, for
the SAFE ones (GET/HEAD), probes them WITHOUT credentials to find endpoints that
return data unauthenticated — a strong signal for Broken Object/Function Level
Authorization and Broken Authentication. Write endpoints (POST/PUT/DELETE) are
never sent; they are only inventoried.
"""
from __future__ import annotations

import asyncio

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity
from app.openapi import is_probe_safe

_CONCURRENCY = 8


class OpenApiInventoryCheck(BaseCheck):
    id = "openapi_inventory"
    category = "API Inventory (OpenAPI)"
    name = "Endpoint inventory"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        endpoints = ctx.openapi_endpoints
        if not endpoints:
            return []

        findings: list[Finding] = []
        total = ctx.openapi_total or len(endpoints)
        methods_summary: dict[str, int] = {}
        for ep in endpoints:
            methods_summary[ep.method] = methods_summary.get(ep.method, 0) + 1

        findings.append(self.finding(
            title=f"Found {total} endpoints in the specification",
            severity=Severity.INFO, ok=True,
            description="Inventory by method: " + ", ".join(f"{m}×{n}" for m, n in sorted(methods_summary.items())) +
                        (f". The first {len(endpoints)} were probed." if total > len(endpoints) else "."),
            remediation="Ensure every publicly declared endpoint is protected according to its intended use.",
            owasp="API9:2023 Improper Inventory Management",
        ))

        safe = [ep for ep in endpoints if is_probe_safe(ep.method)]
        sem = asyncio.Semaphore(_CONCURRENCY)

        async def probe(ep):
            async with sem:
                try:
                    r = await ctx.client.request(ep.method, ep.url)
                    return ep, r.status_code
                except Exception:  # noqa: BLE001
                    return ep, 0

        results = await asyncio.gather(*(probe(ep) for ep in safe)) if safe else []

        unauth = [(ep, code) for ep, code in results if 200 <= code < 300]
        protected = [(ep, code) for ep, code in results if code in (401, 403)]

        if unauth:
            listing = "\n".join(f"{ep.method} {ep.path} → {code}" for ep, code in unauth[:15])
            findings.append(self.finding(
                title=f"{len(unauth)} endpoint(s) respond without authentication",
                severity=Severity.HIGH if len(unauth) > 1 else Severity.MEDIUM,
                description="The following endpoints returned 2xx to a request without credentials. If they are not public, this is an access control gap (BOLA/BFLA/Broken Auth).",
                remediation="Require valid authentication and authorization on every sensitive endpoint; return 401/403 without a valid token.",
                evidence=listing, owasp="API1:2023 Broken Object Level Authorization", cwe="CWE-284",
            ))
        if protected:
            findings.append(self.finding(
                title=f"{len(protected)} endpoint(s) are protected by authentication",
                severity=Severity.INFO, ok=True,
                description="These endpoints correctly returned 401/403 without credentials.",
                remediation="No action required.",
                evidence="\n".join(f"{ep.method} {ep.path} → {code}" for ep, code in protected[:15]),
            ))

        return findings
