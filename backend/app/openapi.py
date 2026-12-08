"""OpenAPI / Swagger spec parsing.

Extracts the base URL and the list of (method, url) endpoints from an OpenAPI 3
or Swagger 2 document (JSON or YAML). No network scanning happens here - this is
pure parsing; the actual probing lives in the inventory check.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import yaml

_SAFE_METHODS = {"get", "head"}
_ALL_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_PATH_PARAM = re.compile(r"\{[^{}]+\}")


class SpecError(ValueError):
    """Raised when a spec cannot be parsed or has no usable endpoints."""


@dataclass
class Endpoint:
    method: str          # upper-case HTTP method
    url: str             # absolute URL with path params substituted
    path: str            # original template path, e.g. /users/{id}


def parse_spec(text: str) -> dict:
    text = text.strip()
    if not text:
        raise SpecError("The specification is empty.")
    # Try JSON first (fast path), then YAML (a superset of JSON).
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SpecError(f"The specification is not valid JSON/YAML: {exc}") from exc
    # A bare scalar (e.g. `42` or `"x"`) is valid JSON/YAML but not a spec;
    # reject it here so callers get a clean SpecError, not an AttributeError.
    if not isinstance(data, dict):
        raise SpecError("The specification is not a valid OpenAPI/Swagger document.")
    return data


def derive_base_url(spec: dict, spec_url: str | None) -> str:
    """Determine the base URL to resolve endpoint paths against."""
    # OpenAPI 3: servers[].url (may be relative → resolve against spec_url)
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict) and first.get("url"):
            url = str(first["url"])
            if urlparse(url).scheme:
                return url.rstrip("/")
            if spec_url:
                return urljoin(spec_url, url).rstrip("/")

    # Swagger 2: schemes + host + basePath
    host = spec.get("host")
    if host:
        scheme = (spec.get("schemes") or ["https"])[0]
        base_path = spec.get("basePath", "") or ""
        return f"{scheme}://{host}{base_path}".rstrip("/")

    # Fallback: origin of the spec URL itself.
    if spec_url:
        p = urlparse(spec_url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}"

    raise SpecError("Could not determine a base URL from the specification. Add `servers` or provide the specification URL.")


def _substitute(path: str) -> str:
    """Replace {param} path placeholders with a benign sample value.

    Only balanced `{...}` placeholders are substituted; a stray unbalanced brace
    is left as-is rather than swallowing the rest of the path.
    """
    return _PATH_PARAM.sub("1", path)


def extract_endpoints(spec: dict, base_url: str, limit: int = 40) -> tuple[list[Endpoint], int]:
    """Return (endpoints, total_found). `endpoints` is capped at `limit`."""
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SpecError("The specification contains no `paths` with endpoints.")

    all_eps: list[Endpoint] = []
    for template, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        concrete = _substitute(str(template))
        url = base_url.rstrip("/") + "/" + concrete.lstrip("/")
        for method in ops:
            m = str(method).lower()
            if m in _ALL_METHODS:
                all_eps.append(Endpoint(method=m.upper(), url=url, path=str(template)))

    if not all_eps:
        raise SpecError("No valid endpoints were found in the specification.")
    return all_eps[:limit], len(all_eps)


def is_probe_safe(method: str) -> bool:
    """Only GET/HEAD are safe to actually send to a third-party endpoint."""
    return method.lower() in _SAFE_METHODS
