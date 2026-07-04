"""
app/database/session.py
========================
Engine + session factory. Split out of the old backend/database.py so the
SQLAlchemy model (app/models/job.py) can import `Base` without also owning
connection/session concerns — same DB, same behaviour, just separated.
"""

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://droidscan:droidscan@localhost/droidscan"
)

engine       = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base         = declarative_base()


def init_db():
    """Create all tables if they don't exist. Imports models lazily so
    every model is registered on Base.metadata before create_all runs."""
    from app.models import job  # noqa: F401  (registers AnalysisJob on Base)
    Base.metadata.create_all(bind=engine)
