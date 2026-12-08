"""Safe async HTTP client used by every check.

Wraps httpx with: manual redirect handling (each hop re-validated for SSRF),
DNS-rebinding-proof connection pinning, a hard per-request timeout, a redirect
cap, and a streamed response-body size cap so a malicious target cannot exhaust
our memory. All checks share one client so we open a single connection pool per
scan.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpcore
import httpx

from app.config import get_settings
from app.core.ssrf import SsrfError, resolve_and_validate, validate_target


@dataclass
class Hop:
    url: str
    status_code: int
    location: str | None


@dataclass
class SafeResponse:
    url: str                     # final URL after redirects
    requested_url: str           # original URL requested
    method: str
    status_code: int
    headers: httpx.Headers
    text: str
    set_cookie: list[str] = field(default_factory=list)
    redirects: list[Hop] = field(default_factory=list)
    truncated: bool = False


class _PinningBackend(httpcore.AnyIOBackend):
    """Network backend that resolves + SSRF-validates the host and connects to
    the *validated* IP.

    Resolution and connection happen atomically here, so there is no TOCTOU
    window for time-based DNS rebinding: the address we vet is the address we
    connect to. TLS SNI / the Host header are unaffected - httpx derives those
    from the request URL's hostname, not from the connect target.
    """

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):
        safe_ip = resolve_and_validate(host)  # raises SsrfError if unsafe
        return await super().connect_tcp(
            safe_ip, port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class _SafeTransport(httpx.AsyncHTTPTransport):
    """httpx transport wired to use the pinning backend for all connections."""

    def __init__(self, *, verify: bool) -> None:
        super().__init__(verify=verify, retries=0)
        # Rebuild the underlying httpcore pool with our SSRF-pinning backend.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=self._pool._ssl_context,
            network_backend=_PinningBackend(),
        )


class SafeHttpClient:
    def __init__(self) -> None:
        settings = get_settings()
        self._settings = settings
        self._client = httpx.AsyncClient(
            transport=_SafeTransport(verify=True),
            follow_redirects=False,
            timeout=httpx.Timeout(settings.scan_per_request_timeout_seconds),
            max_redirects=0,
            headers={
                "User-Agent": "API-Security-Scanner/1.0 (+passive audit)",
                "Accept": "*/*",
            },
        )

    async def __aenter__(self) -> "SafeHttpClient":
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow: bool = True,
    ) -> SafeResponse:
        """Perform a request, manually following redirects with SSRF checks.

        The body is streamed and capped so an oversized response is never fully
        buffered in memory.
        """
        settings = self._settings
        current = url
        redirects: list[Hop] = []
        requested = url

        for _hop in range(settings.scan_max_redirects + 1):
            validate_target(current)  # cheap pre-check; connect() pins the IP
            async with self._client.stream(method, current, headers=headers) as resp:
                location = resp.headers.get("location")
                is_redirect = 300 <= resp.status_code < 400 and location is not None

                if follow and is_redirect:
                    # Don't read the redirect body - just move to the next hop.
                    next_url = urljoin(current, location)
                    redirects.append(Hop(current, resp.status_code, next_url))
                    current = next_url
                    continue

                body, truncated = await self._read_capped(resp)
                return SafeResponse(
                    url=str(resp.url),
                    requested_url=requested,
                    method=method.upper(),
                    status_code=resp.status_code,
                    headers=resp.headers,
                    text=body,
                    set_cookie=resp.headers.get_list("set-cookie"),
                    redirects=redirects,
                    truncated=truncated,
                )

        raise SsrfError("Maximum number of redirects exceeded.")

    async def _read_capped(self, resp: httpx.Response) -> tuple[str, bool]:
        """Stream the body, stopping once the configured byte cap is exceeded."""
        cap = self._settings.scan_max_response_bytes
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            chunks.append(chunk)
            total += len(chunk)
            if total > cap:
                data = b"".join(chunks)[:cap]
                return data.decode("utf-8", errors="replace"), True
        return b"".join(chunks).decode("utf-8", errors="replace"), False


__all__ = ["SafeHttpClient", "SafeResponse", "Hop", "SsrfError"]
