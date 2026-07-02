"""Scoring engine + severity weight regression tests."""
from __future__ import annotations

import pytest

from app.checks.base import Finding
from app.core.scoring import _grade, score_report, severity_counts
from app.core.severity import Severity


def mk(severity: Severity, ok: bool = False, category: str = "X", title: str = "t") -> Finding:
    return Finding(
        check_id="c", category=category, title=title, severity=severity,
        description="d", remediation="r", ok=ok,
    )


def test_penalty_sum_and_grade():
    s = score_report([mk(Severity.CRITICAL), mk(Severity.HIGH), mk(Severity.INFO, ok=True)])
    assert s["score"] == 40          # 100 - 40 - 20
    assert s["grade"] == "E"
    assert s["total_issues"] == 2    # the ok=True note doesn't count


def test_score_floors_at_zero():
    s = score_report([mk(Severity.CRITICAL) for _ in range(5)])
    assert s["score"] == 0
    assert s["grade"] == "F"


def test_ok_findings_never_subtract_or_count():
    s = score_report([mk(Severity.INFO, ok=True) for _ in range(3)])
    assert s["score"] == 100
    assert s["total_issues"] == 0


@pytest.mark.parametrize("score,grade", [
    (100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (70, "C"),
    (69, "D"), (60, "D"), (59, "E"), (40, "E"), (39, "F"), (0, "F"),
])
def test_grade_thresholds(score, grade):
    assert _grade(score) == grade


def test_severity_counts_only_active():
    counts = severity_counts([mk(Severity.HIGH), mk(Severity.HIGH, ok=True), mk(Severity.LOW)])
    assert counts["high"] == 1
    assert counts["low"] == 1
    assert counts["info"] == 0


def test_categories_sorted_worst_first():
    s = score_report([
        mk(Severity.LOW, category="Good"),        # 96
        mk(Severity.CRITICAL, category="Bad"),    # 60
    ])
    cats = s["categories"]
    assert cats[0]["category"] == "Bad"
    assert cats[0]["score"] < cats[1]["score"]
