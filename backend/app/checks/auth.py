"""Authentication / authorization posture check (passive, no brute force)."""
from __future__ import annotations

from urllib.parse import urlparse

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity


class AuthCheck(BaseCheck):
    id = "auth"
    category = "Authentication"
    name = "Authentication check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        resp = ctx.base_response
        if resp is None:
            return []
        findings: list[Finding] = []
        h = {k.lower(): v for k, v in resp.headers.items()}
        www_auth = h.get("www-authenticate", "")
        is_https = urlparse(resp.url).scheme == "https"

        if resp.status_code in (401, 403):
            findings.append(self.finding(
                title="Endpoint requires authentication",
                severity=Severity.INFO, ok=True,
                description=f"A request without credentials returned {resp.status_code} - a protection mechanism is in place.",
                remediation="No action required.",
                evidence=f"HTTP {resp.status_code}",
                owasp="API2:2023 Broken Authentication",
            ))
        elif 200 <= resp.status_code < 300:
            # A single arbitrary URL returning 2xx without credentials is expected
            # for any public endpoint - we have no signal it *should* be protected,
            # so this is an observation to verify, not a scored defect. (The
            # OpenAPI inventory check, which knows the declared surface, is where
            # unauthenticated access is flagged as a real issue.)
            findings.append(self.finding(
                title="Endpoint is publicly accessible",
                severity=Severity.INFO, ok=True,
                description=f"A request without credentials returned {resp.status_code}. This is expected for public resources; if the endpoint is meant to be protected, access control is missing (check for BOLA/BFLA too).",
                remediation="Verify this endpoint is intended to be public. If not, require authentication and return 401/403 without a valid token.",
                evidence=f"HTTP {resp.status_code}",
                owasp="API2:2023 Broken Authentication",
            ))

        # Basic auth over cleartext HTTP → credentials leak.
        if www_auth.lower().startswith("basic") and not is_https:
            findings.append(self.finding(
                title="HTTP Basic Auth over an unencrypted channel",
                severity=Severity.HIGH,
                description="Basic authentication sends the username/password base64-encoded, which over HTTP is effectively cleartext.",
                remediation="Use Basic Auth only over HTTPS, or switch to token-based authentication.",
                evidence=f"WWW-Authenticate: {www_auth}",
                owasp="API2:2023 Broken Authentication", cwe="CWE-319",
            ))

        return findings
