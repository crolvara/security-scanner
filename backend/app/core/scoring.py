"""Scoring engine: turns findings into an overall grade and per-category scores.

Transparent model (documented in the UI): start at 100, subtract each active
finding's severity weight, floor at 0. Passed ("ok") findings never subtract.
"""
from __future__ import annotations

from collections import defaultdict

from app.checks.base import Finding
from app.core.severity import Severity


# Single source of truth for the A–F thresholds (also served by /api/meta/checks).
GRADE_THRESHOLDS: list[tuple[str, int]] = [
    ("A", 90), ("B", 80), ("C", 70), ("D", 60), ("E", 40), ("F", 0),
]


def _grade(score: int) -> str:
    for grade, minimum in GRADE_THRESHOLDS:
        if score >= minimum:
            return grade
    return "F"


def _score_from(findings: list[Finding]) -> int:
    penalty = sum(f.severity.weight for f in findings if not f.ok)
    return max(0, 100 - penalty)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        if not f.ok:
            counts[f.severity.value] += 1
    return counts


def score_report(findings: list[Finding]) -> dict:
    overall = _score_from(findings)

    by_category: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_category[f.category].append(f)

    categories = []
    for category, items in by_category.items():
        cat_score = _score_from(items)
        categories.append({
            "category": category,
            "score": cat_score,
            "grade": _grade(cat_score),
            "issue_count": sum(1 for f in items if not f.ok),
        })
    categories.sort(key=lambda c: c["score"])  # worst first

    return {
        "score": overall,
        "grade": _grade(overall),
        "severity_counts": severity_counts(findings),
        "categories": categories,
        "total_issues": sum(1 for f in findings if not f.ok),
    }
