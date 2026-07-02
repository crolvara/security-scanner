"""Common contracts for every security check."""
from __future__ import annotations

from dataclasses import dataclass, field

from app.core.http_client import SafeHttpClient, SafeResponse
from app.core.severity import Severity

# The `findings.title` column is VARCHAR(256). Titles can embed server-controlled
# text (e.g. a cookie name), so clamp defensively — otherwise an oversized title
# would raise on INSERT and lose the whole scan. Leave headroom below the limit.
_MAX_TITLE_LEN = 250


def _clamp_title(title: str) -> str:
    return title if len(title) <= _MAX_TITLE_LEN else title[: _MAX_TITLE_LEN - 1] + "…"


@dataclass
class Finding:
    """A single observation. `severity=INFO` with `ok=True` denotes a passed check."""
    check_id: str
    category: str
    title: str                 # user-facing
    severity: Severity
    description: str
    remediation: str
    ok: bool = False           # True => this is a "passed"/positive note, not an issue
    evidence: str | None = None
    owasp: str | None = None   # e.g. "API8:2023 Security Misconfiguration"
    cwe: str | None = None     # e.g. "CWE-693"

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "category": self.category,
            "title": _clamp_title(self.title),
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "ok": self.ok,
            "evidence": self.evidence,
            "owasp": self.owasp,
            "cwe": self.cwe,
        }


@dataclass
class CheckContext:
    target_url: str
    client: SafeHttpClient
    settings: object
    base_response: SafeResponse | None = None
    jwt_token: str | None = None
    openapi_endpoints: list | None = None
    openapi_total: int = 0
    notes: dict = field(default_factory=dict)


class BaseCheck:
    """Base class for all checks. Subclasses set id/category/name and run()."""

    id: str = "base"
    category: str = "General"
    name: str = "Check"

    async def run(self, ctx: CheckContext) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError

    # Convenience factory so subclasses stay terse and consistent.
    def finding(
        self,
        *,
        title: str,
        severity: Severity,
        description: str,
        remediation: str,
        ok: bool = False,
        evidence: str | None = None,
        owasp: str | None = None,
        cwe: str | None = None,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            category=self.category,
            title=title,
            severity=severity,
            description=description,
            remediation=remediation,
            ok=ok,
            evidence=evidence,
            owasp=owasp,
            cwe=cwe,
        )
