"""TLS / SSL transport security check.

Uses the stdlib `ssl` module (avoids the heavyweight sslyze dependency) to
perform two handshakes: one non-verifying handshake to always capture the leaf
certificate and negotiated parameters, and one verifying handshake to detect
chain/hostname trust failures. The certificate is parsed with `cryptography`.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509

from app.checks.base import BaseCheck, CheckContext, Finding
from app.core.severity import Severity
from app.core.ssrf import resolve_and_validate

OWASP_MISCONFIG = "API8:2023 Security Misconfiguration"

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "anon")


class TlsCheck(BaseCheck):
    id = "tls"
    category = "Transport (TLS/SSL)"
    name = "TLS/SSL check"

    async def run(self, ctx: CheckContext) -> list[Finding]:
        parsed = urlparse(ctx.target_url)
        if parsed.scheme != "https":
            return [self.finding(
                title="Connection does not use HTTPS",
                severity=Severity.HIGH,
                description="The API is served over unencrypted HTTP — traffic can be intercepted and tampered with.",
                remediation="Redirect all traffic to HTTPS and enable HSTS.",
                owasp=OWASP_MISCONFIG, cwe="CWE-319",
            )]

        host = parsed.hostname or ""
        port = parsed.port or 443
        timeout = float(getattr(ctx.settings, "scan_per_request_timeout_seconds", 10.0))
        try:
            data = await asyncio.to_thread(_probe_tls, host, port, timeout)
        except Exception as exc:  # noqa: BLE001 — surface as a finding, don't crash the scan
            return [self.finding(
                title="TLS handshake failed",
                severity=Severity.MEDIUM,
                description=f"Could not establish a TLS connection: {exc}",
                remediation="Check the certificate and the server's TLS configuration.",
                owasp=OWASP_MISCONFIG, cwe="CWE-326",
            )]

        findings: list[Finding] = []

        # Protocol version
        proto = data["protocol"]
        if proto in _WEAK_PROTOCOLS:
            findings.append(self.finding(
                title=f"Outdated TLS protocol: {proto}",
                severity=Severity.HIGH,
                description=f"The server negotiated {proto}, which is outdated and vulnerable.",
                remediation="Disable SSLv3/TLS 1.0/1.1 and allow only TLS 1.2 and 1.3.",
                evidence=proto, owasp=OWASP_MISCONFIG, cwe="CWE-326",
            ))
        else:
            findings.append(self.finding(
                title=f"Modern TLS protocol: {proto}",
                severity=Severity.INFO, ok=True,
                description="An acceptable TLS version was negotiated.",
                remediation="No action required.", evidence=proto,
            ))

        # Cipher
        cipher_name = data["cipher"][0] if data["cipher"] else ""
        if any(tok.lower() in cipher_name.lower() for tok in _WEAK_CIPHER_TOKENS):
            findings.append(self.finding(
                title="Weak cipher suite",
                severity=Severity.HIGH,
                description=f"The negotiated cipher `{cipher_name}` is considered weak.",
                remediation="Disable RC4/3DES/DES/NULL/EXPORT ciphers; prefer AEAD (AES-GCM, ChaCha20).",
                evidence=cipher_name, owasp=OWASP_MISCONFIG, cwe="CWE-327",
            ))

        # Certificate trust (verifying handshake result)
        if data["verify_error"]:
            findings.append(self.finding(
                title="Invalid/untrusted certificate",
                severity=Severity.HIGH,
                description=f"The verifying handshake failed: {data['verify_error']}.",
                remediation="Install a valid certificate from a trusted issuer with a correct chain.",
                evidence=data["verify_error"], owasp=OWASP_MISCONFIG, cwe="CWE-295",
            ))

        # Certificate expiry & self-signed (parsed leaf)
        cert: x509.Certificate | None = data["cert"]
        if cert is not None:
            findings.extend(self._cert_findings(cert, host))

        return findings

    def _cert_findings(self, cert: x509.Certificate, host: str) -> list[Finding]:
        out: list[Finding] = []
        now = datetime.now(timezone.utc)
        not_after = cert.not_valid_after_utc
        days_left = (not_after - now).days

        if not_after < now:
            out.append(self.finding(
                title="Certificate has expired",
                severity=Severity.CRITICAL,
                description=f"The certificate expired on {not_after:%Y-%m-%d}.",
                remediation="Renew the certificate immediately and automate renewal (e.g. ACME).",
                evidence=f"notAfter={not_after:%Y-%m-%d}", cwe="CWE-298",
            ))
        elif days_left < 15:
            out.append(self.finding(
                title="Certificate expires soon",
                severity=Severity.MEDIUM,
                description=f"Only {days_left} days remain until the certificate expires.",
                remediation="Renew the certificate and set up automatic renewal.",
                evidence=f"notAfter={not_after:%Y-%m-%d}", cwe="CWE-298",
            ))
        else:
            out.append(self.finding(
                title="Certificate is valid",
                severity=Severity.INFO, ok=True,
                description=f"The certificate is valid for another {days_left} days (until {not_after:%Y-%m-%d}).",
                remediation="No action required.",
            ))

        # Self-signed: issuer == subject
        if cert.issuer == cert.subject:
            out.append(self.finding(
                title="Self-signed certificate",
                severity=Severity.HIGH,
                description="Issuer and subject match — the certificate is self-signed and not trusted by browsers.",
                remediation="Use a certificate from a publicly trusted CA.",
                cwe="CWE-295",
            ))
        return out


def _probe_tls(host: str, port: int, timeout: float = 10.0) -> dict:
    """Blocking TLS probe run in a worker thread.

    The raw socket bypasses `SafeHttpClient`, so we must apply the SSRF gate
    ourselves: `resolve_and_validate` vets the host and returns the exact IP we
    connect to (no rebinding window). SNI/cert validation still use the original
    hostname via `server_hostname`.
    """
    result: dict = {"protocol": None, "cipher": None, "cert": None, "verify_error": None}
    safe_ip = resolve_and_validate(host)

    # 1) Non-verifying handshake — always grab leaf cert + negotiated params.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((safe_ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            result["protocol"] = ssock.version()
            result["cipher"] = ssock.cipher()
            der = ssock.getpeercert(binary_form=True)
            if der:
                result["cert"] = x509.load_der_x509_certificate(der)

    # 2) Verifying handshake — capture trust errors (expired/self-signed/hostname).
    # A transient network error here (OSError) must NOT discard the findings we
    # already collected in step 1, so it is swallowed rather than propagated.
    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((safe_ip, port), timeout=timeout) as sock:
            with vctx.wrap_socket(sock, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as exc:
        result["verify_error"] = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        result["verify_error"] = str(exc)
    except OSError:
        pass  # connection/timeout glitch on the second connect — keep step-1 data

    return result
