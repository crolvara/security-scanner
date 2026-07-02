"""Finding serialization: the title clamp that protects the VARCHAR(256) column."""
from __future__ import annotations

from app.checks.base import Finding, _MAX_TITLE_LEN
from app.core.severity import Severity


def mk(title: str) -> Finding:
    return Finding(
        check_id="c", category="C", title=title, severity=Severity.LOW,
        description="d", remediation="r",
    )


def test_short_title_untouched():
    d = mk("short").to_dict()
    assert d["title"] == "short"


def test_long_title_clamped_with_ellipsis():
    d = mk("A" * 500).to_dict()
    assert len(d["title"]) == _MAX_TITLE_LEN
    assert d["title"].endswith("…")


def test_title_at_limit_not_clamped():
    exact = "A" * _MAX_TITLE_LEN
    assert mk(exact).to_dict()["title"] == exact


def test_to_dict_shape():
    d = mk("t").to_dict()
    assert set(d) == {
        "check_id", "category", "title", "severity", "description",
        "remediation", "ok", "evidence", "owasp", "cwe",
    }
    assert d["severity"] == "low"
    assert d["ok"] is False
