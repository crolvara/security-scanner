"""JWT inspection check (only runs when the user supplies a token).

We decode the header and payload WITHOUT verifying the signature - this is an
inspection tool, not an attack. It flags the classic JWT weaknesses.
"""
from __future__ import annotations

import jwt

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity

OWASP_AUTH = "API2:2023 Broken Authentication"
_SENSITIVE_KEYS = {"password", "pass", "secret", "ssn", "egn", "credit_card", "card", "cvv", "pin"}
_MAX_REASONABLE_LIFETIME = 24 * 3600  # 24h


class JwtCheck(BaseCheck):
    id = "jwt"
    category = "JWT"
    name = "JWT token analysis"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        token = (ctx.jwt_token or "").strip()
        if not token:
            return []  # no token supplied → skip silently

        token = token.removeprefix("Bearer ").removeprefix("bearer ").strip()
        try:
            header = jwt.get_unverified_header(token)
            payload = jwt.decode(token, options={"verify_signature": False})
        except Exception as exc:  # noqa: BLE001
            return [self.finding(
                title="Invalid JWT token",
                severity=Severity.INFO, ok=True,
                description=f"The supplied token could not be decoded: {exc}",
                remediation="Check that you supplied a valid JWT.",
            )]

        findings: list[Finding] = []
        alg = str(header.get("alg", "")).lower()

        if alg == "none":
            findings.append(self.finding(
                title="JWT uses `alg: none`",
                severity=Severity.CRITICAL,
                description="The token has no signature - anyone can forge a valid token.",
                remediation="Disallow `none`; require a strong algorithm (RS256/ES256) and validate `alg` on the server.",
                evidence=f"alg={header.get('alg')}", owasp=OWASP_AUTH, cwe="CWE-347",
            ))
        elif alg.startswith("hs"):
            findings.append(self.finding(
                title="JWT uses a symmetric algorithm (HMAC)",
                severity=Severity.LOW,
                description="HS256/384/512 rely on a shared secret key; if the key leaks, tokens can be forged. For distributed systems, RS/ES are safer.",
                remediation="Consider an asymmetric algorithm (RS256/ES256) and a strong, rotated key.",
                evidence=f"alg={header.get('alg')}", owasp=OWASP_AUTH, cwe="CWE-326",
            ))

        # Missing standard claims
        for claim, sev, why in (
            ("exp", Severity.HIGH, "Missing `exp` - the token never expires."),
            ("iat", Severity.LOW, "Missing `iat` - no issued-at time."),
            ("aud", Severity.LOW, "Missing `aud` - the token is not bound to a specific audience."),
            ("iss", Severity.LOW, "Missing `iss` - no issuer to validate against."),
        ):
            if claim not in payload:
                findings.append(self.finding(
                    title=f"JWT is missing the `{claim}` claim",
                    severity=sev, description=why,
                    remediation=f"Add and validate the `{claim}` claim.",
                    owasp=OWASP_AUTH, cwe="CWE-613",
                ))

        # Excessive lifetime
        if "exp" in payload and "iat" in payload:
            try:
                lifetime = int(payload["exp"]) - int(payload["iat"])
                if lifetime > _MAX_REASONABLE_LIFETIME:
                    hours = lifetime // 3600
                    findings.append(self.finding(
                        title="JWT with an excessively long lifetime",
                        severity=Severity.MEDIUM,
                        description=f"The token is valid for ~{hours} hours - a stolen token stays usable for a long time.",
                        remediation="Shorten the access token lifetime (e.g. 15 min) and introduce refresh tokens.",
                        evidence=f"lifetime≈{hours}h", owasp=OWASP_AUTH, cwe="CWE-613",
                    ))
            except (ValueError, TypeError):
                pass

        # Sensitive data in payload
        leaked = sorted(_SENSITIVE_KEYS & {str(k).lower() for k in payload})
        if leaked:
            findings.append(self.finding(
                title="Sensitive data in JWT payload",
                severity=Severity.HIGH,
                description=f"The payload contains fields that look sensitive: {', '.join(leaked)}. A JWT payload is only base64, not encrypted.",
                remediation="Do not store sensitive data in a JWT; keep it on the server, bound to a session id.",
                evidence=f"Fields: {', '.join(leaked)}", owasp=OWASP_AUTH, cwe="CWE-312",
            ))

        if not findings:
            findings.append(self.finding(
                title="JWT appears well configured",
                severity=Severity.INFO, ok=True,
                description="No typical JWT weaknesses detected.",
                remediation="No action required.",
                evidence=f"alg={header.get('alg')}",
            ))
        return findings
