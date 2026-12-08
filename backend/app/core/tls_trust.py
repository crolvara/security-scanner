"""Trust the operating-system certificate store for outbound TLS.

On Windows, corporate proxies and TLS-inspecting antivirus (AVG, ESET,
Kaspersky, Bitdefender…) intercept HTTPS and present a certificate chained to a
locally installed root that lives in the Windows certificate store but not in
certifi. Python's ssl module ignores the OS store by default and relies on
certifi, so such connections fail with CERTIFICATE_VERIFY_FAILED even though a
browser on the same machine works.

`truststore` bridges Python's ssl module to the OS trust store. Verification is
never disabled - it still happens, just against the same roots the OS already
trusts. On a clean Linux server the OS store holds the standard public CAs, so
this is safe in production too; it is the approach pip itself uses.
"""
from __future__ import annotations

_injected = False


def enable_system_trust() -> None:
    """Route TLS verification through the OS trust store, once and idempotently.

    Falls back silently to certifi if truststore is unavailable - verification
    stays enabled either way; we never weaken it.
    """
    global _injected
    if _injected:
        return
    try:
        import truststore

        truststore.inject_into_ssl()
        _injected = True
    except Exception:  # noqa: BLE001 - certifi remains a valid fallback
        pass


__all__ = ["enable_system_trust"]
