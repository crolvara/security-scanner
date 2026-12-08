"""CORS misconfiguration check.

Sends a request with an attacker-controlled Origin and inspects the reflected
CORS headers. The dangerous combinations are: reflecting an arbitrary origin
together with credentials, `*` with credentials, or accepting the `null` origin.
"""
from __future__ import annotations

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

PROBE_ORIGIN = "https://scanner-probe.invalid"
OWASP_MISCONFIG = "API8:2023 Security Misconfiguration"


class CorsCheck(BaseCheck):
    id = "cors"
    category = "CORS"
    name = "CORS configuration check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        try:
            resp = await ctx.client.request(
                "GET", ctx.target_url, headers={"Origin": PROBE_ORIGIN}
            )
        except Exception as exc:  # noqa: BLE001
            return [self.finding(
                title="CORS check could not run",
                severity=Severity.INFO, ok=True,
                description=f"The request with an Origin header failed: {exc}",
                remediation="Check the CORS configuration manually.",
            )]

        h = {k.lower(): v for k, v in resp.headers.items()}
        acao = h.get("access-control-allow-origin")
        acac = h.get("access-control-allow-credentials", "").lower() == "true"

        if acao is None:
            return [self.finding(
                title="No CORS headers",
                severity=Severity.INFO, ok=True,
                description="The server does not return Access-Control-Allow-Origin - cross-origin access is restricted by the browser.",
                remediation="No action required if cross-origin access is not needed.",
            )]

        findings: list[Finding] = []
        reflected = acao == PROBE_ORIGIN

        if reflected and acac:
            findings.append(self.finding(
                title="Dangerous CORS configuration: reflected origin + credentials",
                severity=Severity.CRITICAL,
                description="The server reflects an arbitrary Origin and allows credentials - any site can read authenticated responses.",
                remediation="Use a fixed allow-list of trusted origins; never combine a dynamic Origin with Allow-Credentials: true.",
                evidence=f"ACAO: {acao} | ACAC: true", owasp=OWASP_MISCONFIG, cwe="CWE-942",
            ))
        elif acao == "*" and acac:
            findings.append(self.finding(
                title="CORS: wildcard origin with credentials",
                severity=Severity.HIGH,
                description="The `*` + credentials combination is an invalid and dangerous configuration.",
                remediation="Remove Allow-Credentials or replace `*` with a specific trusted origin.",
                evidence=f"ACAO: * | ACAC: true", owasp=OWASP_MISCONFIG, cwe="CWE-942",
            ))
        elif reflected:
            findings.append(self.finding(
                title="CORS reflects an arbitrary Origin",
                severity=Severity.MEDIUM,
                description="The server returns the Origin we supplied - no allow-list validation.",
                remediation="Validate the Origin against a list of allowed domains.",
                evidence=f"ACAO: {acao}", owasp=OWASP_MISCONFIG, cwe="CWE-942",
            ))
        elif acao == "*":
            findings.append(self.finding(
                title="CORS is open to everyone (wildcard)",
                severity=Severity.LOW,
                description="Access-Control-Allow-Origin: * allows reads from any origin (acceptable only for fully public data).",
                remediation="If the data is not public, replace `*` with a specific allow-list.",
                evidence="ACAO: *", owasp=OWASP_MISCONFIG, cwe="CWE-942",
            ))

        if acao and acao.lower() == "null":
            findings.append(self.finding(
                title="CORS accepts the `null` origin",
                severity=Severity.CRITICAL if acac else Severity.HIGH,
                description="The `null` origin (sandbox iframe, local file) is allowed and can be abused."
                + (" Combined with credentials, it allows reading authenticated responses." if acac else ""),
                remediation="Never allow `null` as a valid Origin.",
                evidence=f"ACAO: null | ACAC: {'true' if acac else 'false'}", owasp=OWASP_MISCONFIG, cwe="CWE-942",
            ))

        if not findings:
            findings.append(self.finding(
                title="CORS appears restricted",
                severity=Severity.INFO, ok=True,
                description="No dangerous CORS configuration detected for the supplied test Origin.",
                remediation="No action required.", evidence=f"ACAO: {acao}",
            ))
        return findings
