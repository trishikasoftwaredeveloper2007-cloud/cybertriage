"""
Database configuration and connection management
"""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.pool import StaticPool
from typing import Generator

from app.config import settings

# SQLite configuration
connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args = {"check_same_thread": False}
    engine_kwargs = {"connect_args": connect_args}
    # Use StaticPool for SQLite to avoid connection issues
    engine_kwargs["poolclass"] = StaticPool
else:
    engine_kwargs = {}

# Create database engine
engine = create_engine(
    settings.DATABASE_URL,
    **engine_kwargs,
    echo=settings.DEBUG
)

# Enable foreign keys for SQLite
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_conn, connection_record):
    if "sqlite" in settings.DATABASE_URL:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

# Session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Declarative base for models
Base = declarative_base()

# Dependency for FastAPI
def get_db() -> Generator:
    """
    Get database session for FastAPI dependency injection

    Usage:
        @app.get("/items/")
        def read_items(db: Session = Depends(get_db)):
            ...
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
