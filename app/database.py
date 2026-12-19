"""SQLAlchemy database engine and session management (async)."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import settings

engine = create_async_engine(
    settings.database_url,
    echo=False,
    connect_args={"check_same_thread": False},
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


class SchemaOutdatedError(RuntimeError):
    """The database was created by an older version and cannot be used as is."""


def check_schema(sync_conn) -> None:  # noqa: ANN001
    """Refuse a database whose tables lack columns of the current models.

    ``create_all`` creates missing tables but never adds columns to existing
    ones, and this project does not ship migrations: an old database would
    fail later, at the first insert. Fail at start-up with a clear message.
    """
    from sqlalchemy import inspect

    inspector = inspect(sync_conn)
    existing = set(inspector.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in existing:
            continue
        present = {col["name"] for col in inspector.get_columns(table.name)}
        missing = sorted(col.name for col in table.columns if col.name not in present)
        if missing:
            raise SchemaOutdatedError(
                f"The database at {settings.database_url} was created by an older version: "
                f"table '{table.name}' lacks column(s) {missing}. Existing databases are not "
                "migrated. Back it up if needed, delete it (or point DATABASE_URL to a new "
                "file) and restart; the tables are then created with the current schema."
            )


async def init_db() -> None:
    """Check the schema of an existing database, then create missing tables."""
    async with engine.begin() as conn:
        from app import models  # noqa: F401 – ensures models are registered

        await conn.run_sync(check_schema)
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncSession:  # type: ignore[return]
    """FastAPI dependency that yields a database session."""
    async with AsyncSessionLocal() as session:
        yield session
