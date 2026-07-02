"""Create tables on startup. For a small project this replaces Alembic;
swap to migrations once the schema stabilises."""
from __future__ import annotations

from app.db.base import Base, engine
from app.db import models  # noqa: F401 — register mappers


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
