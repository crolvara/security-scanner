# API Security Scanner

![Python 3.13](https://img.shields.io/badge/Python-3.13-10d977?labelColor=030806)
![FastAPI](https://img.shields.io/badge/FastAPI-async-10d977?labelColor=030806)
![React 19](https://img.shields.io/badge/React-19-10d977?labelColor=030806)
![TypeScript strict](https://img.shields.io/badge/TypeScript-strict-10d977?labelColor=030806)
![License: MIT](https://img.shields.io/badge/License-MIT-10d977?labelColor=030806)

Passive security scanner for API endpoints. You enter a URL and the scanner
runs a series of **non-invasive** checks (TLS, HTTP headers, CORS, HTTP
methods, cookies, authentication, rate limiting, JWT, OpenAPI inventory) and
produces a clean security report with an A–F grade, severity classification,
and remediation guidance mapped to the **OWASP API Security Top 10**.

![Scan report — security score, severity summary and per-category breakdown](docs/screenshot.png)

> **Responsible use** — the scanner is non-invasive and only issues safe,
> idempotent requests (`GET`/`HEAD`/`OPTIONS`/`TRACE`), but you must still
> **scan only systems you own or are explicitly authorized to test**. Every
> scan requires an explicit consent flag.

## Features

- **Single-URL scan** with live progress (SSE) — grade hero, per-category
  breakdown, findings cards with evidence and remediation.
- **OpenAPI / Swagger import** — pass a URL or paste a JSON/YAML spec; the
  scanner derives the base URL, enumerates endpoints, and probes **only** the
  safe ones (`GET`/`HEAD`) without credentials to find unauthenticated data
  exposure. Write endpoints are inventoried, never called.
- **JWT inspection** — paste a token and it is decoded (never verified against
  the target, never attacked): `alg:none`, weak algorithms, missing claims,
  excessive lifetime, sensitive data in the payload.
- **Scan diff** — compare against the previous scan of the same URL: which
  issues were fixed, which are new, and the score delta.
- **Shareable links** — every report has a unique `?scan=<id>` address.
- **History** of scans (PostgreSQL), **JSON export**, **real PDF download**
  (rendered client-side, lazy-loaded).
- **CLI mode** for CI/CD — `python scan_cli.py <url> --fail-under 70` returns
  a meaningful exit code (0 pass / 1 fail / 2 error).

## Architecture

```
frontend (React 19 + Vite + TS strict)  ──/api──▶  backend (FastAPI, async)
        report UI, SSE progress                       scan engine + checks
                                                              │
                                                              ▼
                                                 PostgreSQL — scan history
```

- **Backend** — Python 3.13 + FastAPI. Modular checks with a shared interface
  (`app/checks/`), an async orchestrator with a global deadline, layered SSRF
  protection, a transparent scoring engine, and SSE live progress.
- **Frontend** — React 19 + Vite + TypeScript (strict). No CSS framework — a
  small custom design system (black + emerald "terminal console" aesthetic),
  accessible and responsive.
- **DB** — PostgreSQL via SQLAlchemy async + asyncpg (works with Neon /
  PgBouncer transaction pooling out of the box).

## Checks

| Category | What it inspects | OWASP |
|----------|------------------|-------|
| Transport (TLS/SSL) | HTTPS, protocol version, cipher, certificate validity/expiry/self-signed, HSTS | API8 |
| HTTP headers | CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, version leaks | API8/API9 |
| CORS | reflected origin, wildcard + credentials, `null` origin | API8 |
| HTTP methods | OPTIONS enumeration, dangerous methods (PUT/DELETE/TRACE) | API8 |
| Cookies | Secure, HttpOnly, SameSite | API8 |
| Authentication | protection in place, Basic Auth over HTTP | API2 |
| Rate limiting | RateLimit headers + a bounded burst probe | API4 |
| JWT | `alg:none`, weak algorithm, missing claims, long lifetime, sensitive data | API2 |
| API inventory (OpenAPI) | spec import, endpoint enumeration, detecting unauthenticated GET endpoints | API1/API2/API9 |

Adding a check is one file: subclass `BaseCheck` in `backend/app/checks/` and
register the instance in `ALL_CHECKS` — nothing else to wire up.

## Quick start

Requirements: **Python 3.13**, **Node 20+**, a PostgreSQL database.

### Backend

```bash
cd backend
py -3.13 -m venv .venv                 # python3.13 -m venv .venv on Linux/macOS
./.venv/Scripts/python -m pip install -r requirements.txt
cp .env.example .env                    # fill in DATABASE_URL
./.venv/Scripts/python -m uvicorn app.main:app --reload
# → http://127.0.0.1:8000  (docs: /docs)
```

### Frontend

```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173  (proxies /api to the backend on :8000)
```

Or run both at once from the repository root: `npm install && npm run dev`.

## Deploy (Docker)

```bash
# fill backend/.env with a production DATABASE_URL; ALLOW_PRIVATE_TARGETS=false
docker compose up --build
# → http://localhost:8080
```

The bundled compose file serves the frontend through nginx (which also proxies
`/api`, with SSE buffering disabled) and sets `TRUSTED_PROXY_COUNT=1` for the
backend, since exactly one proxy sits in front of it.

## CLI (CI/CD integration)

```bash
cd backend
./.venv/Scripts/python scan_cli.py https://example.com/api --fail-under 70
#   exit 0 → score >= threshold | exit 1 → below threshold | exit 2 → scan error
./.venv/Scripts/python scan_cli.py https://example.com/api --json   # machine-readable output
```

## API

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/scan` | Synchronous scan → full report |
| `POST` | `/api/scan/openapi` | Import an OpenAPI/Swagger spec (spec_url or spec_text) → scan endpoints |
| `GET` | `/api/scan/stream?url=&consent=true&jwt=` | SSE live progress + save |
| `GET` | `/api/scans` | History (last 25) |
| `GET` | `/api/scan/{id}` | Stored report |
| `GET` | `/api/scan/{id}/diff[?against=<id>]` | Compare against a previous scan (resolved/added/persisted) |
| `GET` | `/api/meta/checks` | Check list + scoring model |
| `GET` | `/health` | Health check |

## Scoring model

Transparent: start at 100, each active finding subtracts a weight by severity
(critical −40, high −20, medium −10, low −4, info 0), floored at 0.
Letter grade: A ≥90, B ≥80, C ≥70, D ≥60, E ≥40, F <40. The thresholds live in
one place (`core/scoring.py`) and are exposed via `GET /api/meta/checks`.

## Security model

Because the scanner fetches arbitrary URLs server-side, it is hardened against
being turned into a weapon:

- **SSRF protection** — every outgoing connection (including raw TLS sockets
  and every redirect hop) goes through a validation gate that rejects private,
  loopback, link-local, and cloud-metadata addresses. DNS resolution and
  connect are atomic (the validated IP is pinned), so there is no
  DNS-rebinding window. `ALLOW_PRIVATE_TARGETS=true` exists for local testing
  only — **always `false` in production**.
- **Passivity** — only safe methods are ever sent to the target; dangerous
  methods are reported from the `Allow` header, never executed. JWTs are
  decoded locally, never attacked.
- **Resource limits** — global scan deadline, per-request timeout, redirect
  cap, and a streaming response-size cap (a malicious target cannot OOM the
  process).
- **Abuse controls** — explicit consent flag on every scan, per-IP API rate
  limiting, and spoof-safe client-IP extraction (`TRUSTED_PROXY_COUNT`,
  fail-safe default `0`).

## Tests

```bash
cd backend
./.venv/Scripts/python -m pip install -r requirements-dev.txt
./.venv/Scripts/python -m pytest
```

The suite covers the pure logic (SSRF gate, scoring/grades, diff
normalization, OpenAPI parsing) without touching the network or a database.
Frontend type-safety is enforced by `npm run build` (strict tsc). Both run in
CI on every push.

## Project structure

```
backend/
  app/
    checks/        # one file per check + registry (ALL_CHECKS)
    core/          # ssrf, http_client, scoring, severity, ratelimiter
    db/            # SQLAlchemy async models + engine
    api/routes.py  # thin controllers
    scanner.py     # async orchestrator + SSE
    openapi.py     # spec parsing / endpoint extraction
    diff.py        # scan comparison
  scan_cli.py      # CI/CD CLI
  tests/           # pytest suite
frontend/
  src/
    components/    # report UI
    pdf/           # @react-pdf/renderer report (lazy chunk)
    api.ts         # SSE + REST client
    styles.css     # design tokens + design system
```

## License

[MIT](LICENSE)
