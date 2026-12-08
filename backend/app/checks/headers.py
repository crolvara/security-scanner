"""HTTP security headers check."""
from __future__ import annotations

from urllib.parse import urlparse

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

OWASP_MISCONFIG = "API8:2023 Security Misconfiguration"

# header -> (purpose, severity if missing, remediation)
_EXPECTED = {
    "content-security-policy": (
        "Restricts script/resource sources and reduces XSS risk.",
        Severity.MEDIUM,
        "Add a Content-Security-Policy with a restrictive policy (e.g. default-src 'none' for a pure API).",
        "CWE-693",
    ),
    "x-content-type-options": (
        "Stops browser MIME-sniffing.",
        Severity.LOW,
        "Add `X-Content-Type-Options: nosniff`.",
        "CWE-693",
    ),
    "x-frame-options": (
        "Protects against clickjacking via iframe embedding.",
        Severity.LOW,
        "Add `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
        "CWE-1021",
    ),
    "referrer-policy": (
        "Controls URL leakage through the Referer header.",
        Severity.LOW,
        "Add `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.",
        "CWE-200",
    ),
}

# Headers that leak stack/version information.
_LEAKY = {
    "server": "Reveals the server software and sometimes its version.",
    "x-powered-by": "Reveals the backend technology (e.g. Express, PHP).",
    "x-aspnet-version": "Reveals the exact ASP.NET version.",
    "x-aspnetmvc-version": "Reveals the ASP.NET MVC version.",
    "x-generator": "Reveals the generator/CMS.",
}


class SecurityHeadersCheck(BaseCheck):
    id = "security_headers"
    category = "HTTP Headers"
    name = "Security headers check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None:
            return []
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in resp.headers.items()}
        is_https = urlparse(resp.url).scheme == "https"

        # HSTS - only meaningful over HTTPS.
        if is_https:
            hsts = headers.get("strict-transport-security")
            if not hsts:
                findings.append(self.finding(
                    title="Missing HSTS header",
                    severity=Severity.MEDIUM,
                    description="Strict-Transport-Security is not set - downgrade attacks to HTTP are possible.",
                    remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                    owasp=OWASP_MISCONFIG, cwe="CWE-319",
                ))
            else:
                max_age = _parse_max_age(hsts)
                if max_age is not None and max_age < 15_552_000:  # < 180 days
                    findings.append(self.finding(
                        title="HSTS with short max-age",
                        severity=Severity.LOW,
                        description=f"HSTS is enabled, but max-age={max_age}s is below the recommended 6 months.",
                        remediation="Increase `max-age` to at least 15552000 (6 months), ideally 31536000.",
                        evidence=hsts, owasp=OWASP_MISCONFIG, cwe="CWE-319",
                    ))
                else:
                    findings.append(self.finding(
                        title="HSTS is correctly configured",
                        severity=Severity.INFO, ok=True,
                        description="Strict-Transport-Security is present with an adequate max-age.",
                        remediation="No action required.", evidence=hsts,
                    ))

        for header, (purpose, sev, remediation, cwe) in _EXPECTED.items():
            if header not in headers:
                findings.append(self.finding(
                    title=f"Missing header `{header}`",
                    severity=sev,
                    description=purpose,
                    remediation=remediation,
                    owasp=OWASP_MISCONFIG, cwe=cwe,
                ))

        # Permissions-Policy is optional (esp. for a pure API): note it as a
        # non-scored recommendation rather than a "problem".
        if "permissions-policy" not in headers:
            findings.append(self.finding(
                title="Optional: `Permissions-Policy` is missing",
                severity=Severity.INFO, ok=True,
                description="Permissions-Policy is not required, but it restricts access to sensitive browser features (camera/geolocation, etc.).",
                remediation="Consider `Permissions-Policy` if the application also serves a browser interface.",
            ))

        for header, why in _LEAKY.items():
            if header in headers:
                findings.append(self.finding(
                    title=f"Information disclosure via `{header}`",
                    severity=Severity.LOW,
                    description=why,
                    remediation=f"Remove or mask the `{header}` header.",
                    evidence=f"{header}: {headers[header]}",
                    owasp="API9:2023 Improper Inventory Management", cwe="CWE-200",
                ))

        if not any(not f.ok for f in findings):
            findings.append(self.finding(
                title="Core security headers are present",
                severity=Severity.INFO, ok=True,
                description="No missing critical headers or version leakage detected.",
                remediation="No action required.",
            ))
        return findings


def _parse_max_age(value: str) -> int | None:
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                return int(part.split("=", 1)[1])
            except ValueError:
                return None
    return None
