"""Scan-diff key normalization and add/resolve/persist classification."""
from __future__ import annotations

from types import SimpleNamespace

from app.diff import _key, compute_diff


def row(check_id: str, title: str, ok: bool = False):
    return SimpleNamespace(
        check_id=check_id, category="C", title=title, severity="high",
        description="d", remediation="r", ok=ok, evidence=None, owasp=None, cwe=None,
    )


def scan(*findings):
    return SimpleNamespace(findings=list(findings))


def test_key_collapses_digits():
    # A partial fix (3 -> 2) must map to the same key so it reads as persisted.
    assert _key("oa", "3 endpoint(s) respond") == _key("oa", "2 endpoint(s) respond")


def test_key_distinguishes_check_id_and_text():
    assert _key("a", "same") != _key("b", "same")
    assert _key("a", "one thing") != _key("a", "other thing")


def test_added_resolved_persisted():
    base = scan(row("tls", "Weak cipher"), row("cors", "Reflected origin"))
    current = scan(row("tls", "Weak cipher"), row("headers", "Missing HSTS"))

    diff = compute_diff(current, base)
    added = {f["title"] for f in diff["added"]}
    resolved = {f["title"] for f in diff["resolved"]}
    persisted = {f["title"] for f in diff["persisted"]}

    assert added == {"Missing HSTS"}
    assert resolved == {"Reflected origin"}
    assert persisted == {"Weak cipher"}
    assert diff["counts"] == {"added": 1, "resolved": 1, "persisted": 1}


def test_ok_findings_ignored_in_diff():
    base = scan(row("tls", "Cert valid", ok=True))
    current = scan(row("tls", "Cert valid", ok=True))
    diff = compute_diff(current, base)
    assert diff["counts"] == {"added": 0, "resolved": 0, "persisted": 0}


def test_duplicate_keys_deduped():
    base = scan()
    current = scan(row("h", "Missing header X"), row("h", "Missing header Y"))
    # Both collapse to "h|Missing header #"? No - no digits; different text.
    diff = compute_diff(current, base)
    assert diff["counts"]["added"] == 2

    # Now genuinely duplicate normalized keys collapse to one.
    current2 = scan(row("h", "1 issue"), row("h", "2 issue"))
    diff2 = compute_diff(current2, base)
    assert diff2["counts"]["added"] == 1
