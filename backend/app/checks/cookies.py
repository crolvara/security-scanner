"""Cookie security attributes check."""
from __future__ import annotations

from http.cookies import SimpleCookie
from urllib.parse import urlparse

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

OWASP_MISCONFIG = "API8:2023 Security Misconfiguration"


class CookiesCheck(BaseCheck):
    id = "cookies"
    category = "Cookies"
    name = "Cookie attributes check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None or not resp.set_cookie:
            return [self.finding(
                title="No cookies set",
                severity=Severity.INFO, ok=True,
                description="The response contains no Set-Cookie headers.",
                remediation="No action required.",
            )]

        is_https = urlparse(resp.url).scheme == "https"
        findings: list[Finding] = []

        for raw in resp.set_cookie:
            jar = SimpleCookie()
            try:
                jar.load(raw)
            except Exception:  # noqa: BLE001
                continue
            for name, morsel in jar.items():
                attrs = {k.lower(): v for k, v in morsel.items()}
                # SimpleCookie lowercases attribute presence into truthy strings.
                secure = bool(morsel["secure"])
                httponly = bool(morsel["httponly"])
                samesite = (attrs.get("samesite") or "").lower()

                issues: list[str] = []
                sev = Severity.LOW

                if is_https and not secure:
                    issues.append("missing `Secure`")
                    sev = _max(sev, Severity.MEDIUM)
                if not httponly:
                    issues.append("missing `HttpOnly` (accessible from JavaScript)")
                    sev = _max(sev, Severity.MEDIUM)
                if not samesite:
                    issues.append("missing `SameSite`")
                    sev = _max(sev, Severity.LOW)
                elif samesite == "none" and not secure:
                    issues.append("`SameSite=None` without `Secure`")
                    sev = _max(sev, Severity.MEDIUM)

                if issues:
                    findings.append(self.finding(
                        title=f"Insecure attributes on cookie `{name}`",
                        severity=sev,
                        description="Issues found: " + "; ".join(issues) + ".",
                        remediation="Set `Secure`, `HttpOnly` and an appropriate `SameSite` (Lax/Strict) for session cookies.",
                        evidence=raw[:200],
                        owasp=OWASP_MISCONFIG, cwe="CWE-1004",
                    ))
                else:
                    findings.append(self.finding(
                        title=f"Cookie `{name}` is configured securely",
                        severity=Severity.INFO, ok=True,
                        description="Secure, HttpOnly and SameSite are present.",
                        remediation="No action required.", evidence=raw[:200],
                    ))
        return findings


def _max(a: Severity, b: Severity) -> Severity:
    return a if a.rank >= b.rank else b
