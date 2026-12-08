"""HTTP API: run scans (sync + SSE streaming), fetch history and reports."""
from __future__ import annotations

import asyncio
import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.checks import ALL_CHECKS
from app.config import get_settings
from app.core.http_client import SafeHttpClient
from app.core.ratelimiter import rate_limiter
from app.core.severity import Severity
from app.db.base import SessionLocal, get_session
from app.core.scoring import GRADE_THRESHOLDS
from app.diff import compute_diff
from app.openapi import SpecError, derive_base_url, extract_endpoints, parse_spec
from app.repository import (
    get_previous_scan, get_scan, list_scans, save_report, scan_to_full, scan_to_summary,
)
from app.scanner import run_scan
from app.schemas import OpenApiScanRequest, ScanRequest

router = APIRouter(prefix="/api")


def client_ip(request: Request) -> str:
    """Resolve the real client IP for rate limiting.

    X-Forwarded-For is client-appendable, so the leftmost entry is spoofable and
    must never be trusted. With `trusted_proxy_count` proxies in front, the
    client IP is the entry that many hops from the right (the proxies append the
    peer they observed). With no proxy we use the socket peer only.
    """
    n = get_settings().trusted_proxy_count
    if n > 0:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            parts = [p.strip() for p in fwd.split(",") if p.strip()]
            if len(parts) >= n:
                return parts[-n]
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(request: Request) -> None:
    allowed, retry_after = rate_limiter.check(client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many requests. Please try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )


@router.post("/scan")
async def scan_now(
    payload: ScanRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Run a scan synchronously and return the full stored report."""
    _enforce_rate_limit(request)
    report = await run_scan(payload.url, payload.jwt_token)
    scan = await save_report(session, report, client_ip(request))
    return scan_to_full(scan)


@router.post("/scan/openapi")
async def scan_openapi(
    payload: OpenApiScanRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Import an OpenAPI/Swagger spec, enumerate endpoints, and scan."""
    _enforce_rate_limit(request)
    spec_url = payload.resolved_spec_url()

    # Obtain the raw spec: fetch (SSRF-validated) or use pasted text.
    if payload.spec_text and payload.spec_text.strip():
        raw = payload.spec_text
    elif spec_url:
        try:
            async with SafeHttpClient() as client:
                resp = await client.request("GET", spec_url)
            raw = resp.text
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=422, detail=f"The specification could not be loaded: {exc}")
    else:
        raise HTTPException(status_code=422, detail="Provide a specification URL or paste it as text.")

    try:
        spec = parse_spec(raw)
        base_url = derive_base_url(spec, spec_url)
        endpoints, total = extract_endpoints(spec, base_url)
    except SpecError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    report = await run_scan(
        base_url, payload.jwt_token,
        openapi_endpoints=endpoints, openapi_total=total,
    )
    scan = await save_report(session, report, client_ip(request))
    return scan_to_full(scan)


@router.get("/scan/stream")
async def scan_stream(request: Request, url: str, consent: bool = False, jwt: str | None = None):
    """Server-Sent Events stream: live per-check progress, then the saved report."""
    _enforce_rate_limit(request)
    try:
        payload = ScanRequest(url=url, jwt_token=jwt, consent=consent)
    except Exception as exc:  # noqa: BLE001 - surface validation as a stream error
        raise HTTPException(status_code=422, detail=str(exc))

    ip = client_ip(request)

    async def event_generator():
        queue: asyncio.Queue = asyncio.Queue()

        async def on_event(event: dict) -> None:
            await queue.put(event)

        async def worker() -> None:
            try:
                report = await run_scan(payload.url, payload.jwt_token, on_event)
                async with SessionLocal() as session:
                    scan = await save_report(session, report, ip)
                    await queue.put({"type": "saved", "scan": scan_to_full(scan)})
            except Exception as exc:  # noqa: BLE001
                await queue.put({"type": "error", "message": str(exc)})
            finally:
                await queue.put({"type": "__end__"})

        task = asyncio.create_task(worker())
        try:
            while True:
                if await request.is_disconnected():
                    break
                event = await queue.get()
                if event.get("type") == "__end__":
                    break
                yield {"event": event["type"], "data": json.dumps(event, ensure_ascii=False)}
        finally:
            task.cancel()

    return EventSourceResponse(event_generator())


@router.get("/scan/{scan_id}/diff")
async def scan_diff(
    scan_id: uuid.UUID,
    against: uuid.UUID | None = None,
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Compare a scan against a chosen scan (`against`) or the previous scan of
    the same URL. Returns which issues were resolved, added, or persisted."""
    current = await get_scan(session, scan_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    if against is not None:
        base = await get_scan(session, against)
        if base is None:
            raise HTTPException(status_code=404, detail="The scan to compare against was not found.")
    else:
        base = await get_previous_scan(session, current.target_url, current.created_at, current.id)

    if base is None:
        return {"available": False}

    return {
        "available": True,
        "current": scan_to_summary(current),
        "previous": scan_to_summary(base),
        "score_delta": (current.score or 0) - (base.score or 0),
        **compute_diff(current, base),
    }


@router.get("/scans")
async def scans_history(session: AsyncSession = Depends(get_session)) -> dict:
    scans = await list_scans(session)
    return {"scans": [scan_to_summary(s) for s in scans]}


@router.get("/scan/{scan_id}")
async def scan_detail(scan_id: uuid.UUID, session: AsyncSession = Depends(get_session)) -> dict:
    scan = await get_scan(session, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan_to_full(scan)


@router.get("/meta/checks")
async def meta_checks() -> dict:
    """Describe checks and the scoring model (powers the 'how we score' UI)."""
    return {
        "checks": [{"id": c.id, "category": c.category, "name": c.name} for c in ALL_CHECKS],
        "severity_weights": {s.value: s.weight for s in Severity},
        "grades": [{"grade": g, "min": m} for g, m in GRADE_THRESHOLDS],
    }
