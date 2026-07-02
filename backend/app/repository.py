"""Persistence helpers for scans and findings."""
from __future__ import annotations

import uuid

from sqlalchemy import desc, func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models import Finding as FindingRow
from app.db.models import Scan
from app.scanner import ScanReport


async def save_report(session: AsyncSession, report: ScanReport, client_ip: str | None) -> Scan:
    scan = Scan(
        target_url=report.target_url,
        status="failed" if report.error else "completed",
        error=report.error,
        score=report.summary.get("score"),
        grade=report.summary.get("grade"),
        severity_counts=report.summary.get("severity_counts"),
        categories=report.summary.get("categories"),
        total_issues=report.summary.get("total_issues"),
        client_ip=client_ip,
        finished_at=func.now(),
    )
    for i, f in enumerate(_sorted(report.findings)):
        scan.findings.append(FindingRow(ordering=i, **f.to_dict()))
    session.add(scan)
    await session.commit()
    # Re-fetch with eager-loaded findings + server-populated columns (created_at).
    reloaded = await get_scan(session, scan.id)
    assert reloaded is not None
    return reloaded


async def get_scan(session: AsyncSession, scan_id: uuid.UUID) -> Scan | None:
    result = await session.execute(
        select(Scan).where(Scan.id == scan_id).options(selectinload(Scan.findings))
    )
    return result.scalar_one_or_none()


async def list_scans(session: AsyncSession, limit: int = 25) -> list[Scan]:
    result = await session.execute(
        select(Scan).order_by(desc(Scan.created_at)).limit(limit)
    )
    return list(result.scalars().all())


def _sorted(findings):
    return sorted(findings, key=lambda f: (f.ok, -f.severity.rank, f.category))


def scan_to_summary(scan: Scan) -> dict:
    return {
        "id": str(scan.id),
        "target_url": scan.target_url,
        "status": scan.status,
        "score": scan.score,
        "grade": scan.grade,
        "severity_counts": scan.severity_counts,
        "total_issues": scan.total_issues,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def finding_row_to_dict(f: FindingRow) -> dict:
    return {
        "check_id": f.check_id, "category": f.category, "title": f.title,
        "severity": f.severity, "description": f.description,
        "remediation": f.remediation, "ok": f.ok, "evidence": f.evidence,
        "owasp": f.owasp, "cwe": f.cwe,
    }


def scan_to_full(scan: Scan) -> dict:
    return {
        **scan_to_summary(scan),
        "error": scan.error,
        "categories": scan.categories,
        "findings": [finding_row_to_dict(f) for f in scan.findings],
    }


async def get_previous_scan(
    session: AsyncSession, target_url: str, before, exclude_id: uuid.UUID
) -> Scan | None:
    """Most recent completed scan of the same URL strictly before this one.

    Ordering/comparison is lexicographic on `(created_at, id)` so two scans that
    share an identical server timestamp still get a deterministic, non-colliding
    order — a plain `created_at <` would drop such a neighbour from the diff.
    """
    result = await session.execute(
        select(Scan)
        .where(
            Scan.target_url == target_url,
            tuple_(Scan.created_at, Scan.id) < tuple_(before, exclude_id),
            Scan.status == "completed",
        )
        .order_by(desc(Scan.created_at), desc(Scan.id))
        .limit(1)
        .options(selectinload(Scan.findings))
    )
    return result.scalar_one_or_none()
