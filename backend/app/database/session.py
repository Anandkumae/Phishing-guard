"""PostgreSQL-ready SQLAlchemy 2.0 database session management.

Supports both PostgreSQL (production/docker-compose) and SQLite (tests/local dev).
"""

from collections.abc import Generator
from typing import Optional

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Base declarative class for all ORM models."""


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker[Session]] = None
_engine_url: Optional[str] = None


def get_engine(database_url: Optional[str] = None) -> Engine:
    """Lazily initialize (or recreate when URL changes) the SQLAlchemy engine."""
    global _engine, _session_factory, _engine_url
    target_url = database_url or get_settings().database_url
    if _engine is None or _engine_url != target_url:
        if _engine is not None:
            _engine.dispose()
        connect_args = {}
        if target_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        _engine = create_engine(
            target_url,
            pool_pre_ping=not target_url.startswith("sqlite"),
            future=True,
            connect_args=connect_args,
        )
        _session_factory = sessionmaker(
            bind=_engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        _engine_url = target_url
    return _engine


def create_session(database_url: Optional[str] = None) -> Session:
    """Create a standalone SQLAlchemy session bound to the configured engine."""
    get_engine(database_url)
    assert _session_factory is not None
    return _session_factory()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    db = _session_factory()
    try:
        yield db
    finally:
        db.close()


def init_db(database_url: Optional[str] = None) -> None:
    """Create database tables if they do not exist (use Alembic in production)."""
    import app.models  # noqa: F401  # populate Base.metadata

    Base.metadata.create_all(bind=get_engine(database_url))


def reset_engine() -> None:
    """Dispose cached engine/factory (used in tests)."""
    global _engine, _session_factory, _engine_url
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _engine_url = None
