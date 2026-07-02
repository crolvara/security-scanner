"""OpenAPI/Swagger spec parsing, base-URL derivation, endpoint extraction."""
from __future__ import annotations

import json

import pytest

from app.openapi import (
    SpecError, derive_base_url, extract_endpoints, is_probe_safe, parse_spec,
)


def test_parse_json_and_yaml_equivalent():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}
    assert parse_spec(json.dumps(doc)) == doc
    yaml_text = "openapi: '3.0.0'\npaths:\n  /a:\n    get: {}\n"
    assert parse_spec(yaml_text)["paths"] == {"/a": {"get": {}}}


def test_parse_empty_and_garbage():
    with pytest.raises(SpecError):
        parse_spec("   ")
    with pytest.raises(SpecError):
        parse_spec("42")  # valid YAML scalar, not a mapping


def test_derive_base_url_openapi3_absolute():
    spec = {"servers": [{"url": "https://api.example.com/v1/"}]}
    assert derive_base_url(spec, None) == "https://api.example.com/v1"


def test_derive_base_url_openapi3_relative_resolves_against_spec_url():
    spec = {"servers": [{"url": "/v2"}]}
    assert derive_base_url(spec, "https://host.tld/openapi.json") == "https://host.tld/v2"


def test_derive_base_url_swagger2():
    spec = {"host": "api.example.com", "basePath": "/v1", "schemes": ["https"]}
    assert derive_base_url(spec, None) == "https://api.example.com/v1"


def test_derive_base_url_fallback_to_spec_origin():
    spec = {"paths": {}}
    assert derive_base_url(spec, "https://h.tld/docs/openapi.yaml") == "https://h.tld"


def test_derive_base_url_unresolvable():
    with pytest.raises(SpecError):
        derive_base_url({"paths": {}}, None)


def test_extract_endpoints_substitutes_params_and_counts():
    spec = {"paths": {
        "/users/{id}": {"get": {}, "delete": {}},
        "/health": {"get": {}},
    }}
    endpoints, total = extract_endpoints(spec, "https://api.example.com")
    assert total == 3
    urls = {(e.method, e.url) for e in endpoints}
    assert ("GET", "https://api.example.com/users/1") in urls
    assert ("DELETE", "https://api.example.com/users/1") in urls
    assert ("GET", "https://api.example.com/health") in urls


def test_extract_endpoints_respects_limit():
    paths = {f"/p{i}": {"get": {}} for i in range(50)}
    endpoints, total = extract_endpoints({"paths": paths}, "https://x.tld", limit=40)
    assert total == 50
    assert len(endpoints) == 40


def test_extract_endpoints_no_paths():
    with pytest.raises(SpecError):
        extract_endpoints({"paths": {}}, "https://x.tld")


@pytest.mark.parametrize("method,safe", [
    ("get", True), ("GET", True), ("head", True),
    ("post", False), ("put", False), ("delete", False), ("patch", False),
])
def test_is_probe_safe(method, safe):
    assert is_probe_safe(method) is safe
