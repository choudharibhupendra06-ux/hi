"""
app/models/job.py
==================
The AnalysisJob ORM model. Moved from the old backend/database.py — fields
are byte-for-byte identical to what Step 1 of the refactor added, just
relocated into its own module.
"""

from sqlalchemy import Column, String, Integer, Text, DateTime
from datetime import datetime

from app.database.session import Base


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"

    id            = Column(String,   primary_key=True)
    filename      = Column(String,   nullable=False)
    status        = Column(String,   default="QUEUED")   # QUEUED|RUNNING|DONE|FAILED  (overall)
    progress      = Column(Integer,  default=0)           # 0–100 (overall, kept for API back-compat)
    submitted_at  = Column(DateTime, default=datetime.utcnow)
    completed_at  = Column(DateTime, nullable=True)
    results_json  = Column(Text,     nullable=True)       # final combined report (unchanged shape)
    error_message = Column(Text,     nullable=True)

    # Independent static/dynamic tracking (added in the parallel-analysis refactor).
    static_status       = Column(String,  default="PENDING")  # PENDING|RUNNING|COMPLETED|FAILED
    static_progress     = Column(Integer, default=0)
    static_result_json  = Column(Text,    nullable=True)
    static_error        = Column(Text,    nullable=True)

    dynamic_status      = Column(String,  default="PENDING")
    dynamic_progress    = Column(Integer, default=0)
    dynamic_result_json = Column(Text,    nullable=True)
    dynamic_error       = Column(Text,    nullable=True)
