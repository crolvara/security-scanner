"""Test configuration.

Sets safe defaults in the environment BEFORE any app module is imported, so the
settings singleton (and the DB engine built at import time) never depends on a
real `.env`. These tests exercise pure logic only - no network, no database.
"""
from __future__ import annotations

import os

# Must be set before `app.config` / `app.db.base` are imported.
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://user:pass@localhost/testdb")
os.environ["ALLOW_PRIVATE_TARGETS"] = "false"
