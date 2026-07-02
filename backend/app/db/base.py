"""Async SQLAlchemy engine/session configured for Neon's PgBouncer pooler.

Neon's `-pooler` endpoint runs PgBouncer in transaction pooling mode. asyncpg
prepares statements server-side by default, which breaks under transaction
pooling (DuplicatePreparedStatementError). The fix, per SQLAlchemy's asyncpg
docs, is to disable statement caching and generate unique prepared-statement
names. We also use NullPool so we don't hold server connections idle.
"""
from __future__ import annotations

from uuid import uuid4

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import NullPool

from app.config import get_settings


class Base(DeclarativeBase):
    pass


_settings = get_settings()

engine = create_async_engine(
    _settings.database_url,
    poolclass=NullPool,  # don't hold Neon/PgBouncer server connections idle
    connect_args={
        # Passed through to asyncpg.connect:
        "statement_cache_size": 0,
        # Consumed by SQLAlchemy's asyncpg dialect (PgBouncer compatibility):
        "prepared_statement_cache_size": 0,
        "prepared_statement_name_func": lambda: f"__scanner_{uuid4().hex}__",
        "ssl": True,
    },
)

SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_session() -> AsyncSession:
    async with SessionLocal() as session:
        yield session
