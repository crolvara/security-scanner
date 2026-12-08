"""SSRF gate regression tests - the scanner's most safety-critical code."""
from __future__ import annotations

import pytest

from app.core.ssrf import SsrfError, resolve_and_validate, validate_target

BLOCKED_URLS = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://169.254.169.254/",          # cloud metadata
    "http://metadata/",                 # blocked hostname
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://[::1]/",                    # IPv6 loopback
    "http://[::ffff:127.0.0.1]/",       # IPv4-mapped IPv6 loopback
    "http://0.0.0.0/",                  # unspecified
]


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_validate_target_blocks_internal(url):
    with pytest.raises(SsrfError):
        validate_target(url)


@pytest.mark.parametrize("url", ["ftp://example.com/", "file:///etc/passwd", "gopher://x/"])
def test_validate_target_rejects_non_http_schemes(url):
    with pytest.raises(SsrfError):
        validate_target(url)


def test_validate_target_rejects_missing_host():
    with pytest.raises(SsrfError):
        validate_target("http:///nohost")


def test_validate_target_allows_public_literal_ip():
    # A public literal IP must pass the cheap pre-check without DNS.
    assert validate_target("http://8.8.8.8/") == "http://8.8.8.8/"


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "10.1.2.3", "::1", "metadata"])
def test_resolve_and_validate_blocks_internal_hosts(host):
    with pytest.raises(SsrfError):
        resolve_and_validate(host)


def test_resolve_and_validate_returns_public_literal_ip():
    assert resolve_and_validate("8.8.8.8") == "8.8.8.8"


def test_dev_override_bypasses_gate(monkeypatch):
    """ALLOW_PRIVATE_TARGETS=true must skip pinning so local mocks work."""
    from app.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")
    try:
        assert resolve_and_validate("127.0.0.1") == "127.0.0.1"
        assert validate_target("http://127.0.0.1/") == "http://127.0.0.1/"
    finally:
        get_settings.cache_clear()  # don't leak the override into other tests
