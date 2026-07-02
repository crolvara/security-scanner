"""Diff between two scans of the same target.

Findings don't carry a stable per-issue id across scans, so we match them by a
normalized key: check_id + title with digits collapsed. This keeps
count-bearing titles (e.g. "3 endpoint(s) respond without authentication") matching
their later "2 endpoint(s)…" variant, so a partial fix reads as *persisted*
rather than a spurious resolved+added pair.
"""
from __future__ import annotations

import re

from app.db.models import Scan
from app.repository import finding_row_to_dict

_DIGITS = re.compile(r"\d+")


def _key(check_id: str, title: str) -> str:
    return f"{check_id}|{_DIGITS.sub('#', title)}"


def _dedup(findings: list) -> list:
    """Keep the first finding per normalized key so added/resolved/persisted
    counts stay consistent even if a scan repeats a key."""
    seen: set[str] = set()
    out = []
    for f in findings:
        k = _key(f.check_id, f.title)
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def compute_diff(current: Scan, base: Scan) -> dict:
    cur_issues = _dedup([f for f in current.findings if not f.ok])
    base_issues = _dedup([f for f in base.findings if not f.ok])

    cur_keys = {_key(f.check_id, f.title) for f in cur_issues}
    base_keys = {_key(f.check_id, f.title) for f in base_issues}

    added = [finding_row_to_dict(f) for f in cur_issues if _key(f.check_id, f.title) not in base_keys]
    resolved = [finding_row_to_dict(f) for f in base_issues if _key(f.check_id, f.title) not in cur_keys]
    persisted = [finding_row_to_dict(f) for f in cur_issues if _key(f.check_id, f.title) in base_keys]

    return {
        "added": added,
        "resolved": resolved,
        "persisted": persisted,
        "counts": {
            "added": len(added),
            "resolved": len(resolved),
            "persisted": len(persisted),
        },
    }
