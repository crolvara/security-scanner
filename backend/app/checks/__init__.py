"""Security check registry.

Each check module defines a subclass of `BaseCheck` and appends an instance to
`ALL_CHECKS`. The orchestrator iterates this list, so adding a new check is a
one-file change with no wiring elsewhere.
"""
from __future__ import annotations

from app.checks.base import BaseCheck, CheckContext, Finding

# Import order defines display order of categories in the report.
from app.checks import (  # noqa: E402  (import after base on purpose)
    tls,
    headers,
    cors,
    http_methods,
    cookies,
    auth,
    rate_limit,
    jwt_check,
    openapi_inventory,
)

ALL_CHECKS: list[BaseCheck] = [
    tls.TlsCheck(),
    headers.SecurityHeadersCheck(),
    cors.CorsCheck(),
    http_methods.HttpMethodsCheck(),
    cookies.CookiesCheck(),
    auth.AuthCheck(),
    rate_limit.RateLimitCheck(),
    jwt_check.JwtCheck(),
    openapi_inventory.OpenApiInventoryCheck(),
]

__all__ = ["ALL_CHECKS", "BaseCheck", "CheckContext", "Finding"]
