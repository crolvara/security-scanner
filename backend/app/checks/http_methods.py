"""HTTP methods / OPTIONS check.

Enumerates allowed methods via OPTIONS and flags dangerous ones. We never send
destructive requests (PUT/DELETE/PATCH) against a third-party target - only the
safe, idempotent OPTIONS and TRACE probes.
"""
from __future__ import annotations

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

OWASP_MISCONFIG = "API8:2023 Security Misconfiguration"
_DANGEROUS = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}


class HttpMethodsCheck(BaseCheck):
    id = "http_methods"
    category = "HTTP Methods"
    name = "Allowed methods check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        allowed: set[str] = set()

        try:
            resp = await ctx.client.request("OPTIONS", ctx.target_url)
            allow = resp.headers.get("allow") or resp.headers.get("access-control-allow-methods")
            if allow:
                allowed = {m.strip().upper() for m in allow.split(",") if m.strip()}
                findings.append(self.finding(
                    title="Allowed HTTP methods",
                    severity=Severity.INFO, ok=True,
                    description=f"The server advertises the following methods: {', '.join(sorted(allowed))}.",
                    remediation="Ensure only the necessary methods are enabled.",
                    evidence=f"Allow: {allow}",
                ))
        except Exception:  # noqa: BLE001
            pass

        dangerous = allowed & _DANGEROUS
        for method in sorted(dangerous):
            sev = Severity.MEDIUM if method in {"PUT", "DELETE", "PATCH", "CONNECT"} else Severity.LOW
            findings.append(self.finding(
                title=f"Potentially dangerous method allowed: {method}",
                severity=sev,
                description=f"The {method} method is advertised as allowed and can be abused without strict authorization.",
                remediation=f"If {method} is not needed on this endpoint, disable it at the server/router level.",
                evidence=f"Method: {method}", owasp=OWASP_MISCONFIG, cwe="CWE-650",
            ))

        # TRACE probe (safe, non-destructive) - detects Cross-Site Tracing exposure.
        try:
            trace = await ctx.client.request("TRACE", ctx.target_url)
            if trace.status_code < 400:
                findings.append(self.finding(
                    title="The TRACE method is enabled",
                    severity=Severity.MEDIUM,
                    description="TRACE echoes the request back and can facilitate Cross-Site Tracing (XST) attacks.",
                    remediation="Disable the TRACE method on the web server.",
                    evidence=f"TRACE → {trace.status_code}", owasp=OWASP_MISCONFIG, cwe="CWE-693",
                ))
        except Exception:  # noqa: BLE001
            pass

        if not findings:
            findings.append(self.finding(
                title="No dangerous methods detected",
                severity=Severity.INFO, ok=True,
                description="OPTIONS revealed no dangerous allowed methods, and TRACE is disabled.",
                remediation="No action required.",
            ))
        return findings
