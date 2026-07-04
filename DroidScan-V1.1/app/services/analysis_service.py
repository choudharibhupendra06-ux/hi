"""
app/services/analysis_service.py
==================================
Business logic for creating and querying analysis jobs — extracted out of
main.py's route handlers so the API layer (app/api/routes.py) only deals
with HTTP concerns (validation, status codes, response shape) and delegates
everything else here. Same behaviour as the original inline code in
backend/main.py; nothing about the request/response shapes changed.
"""

import json
import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from app.database import SessionLocal
from app.models import AnalysisJob
from app.utils.pdf_report import generate_pdf_report
from app.workers.tasks import queue_analysis


class AnalysisService:
    def __init__(self, upload_dir: Path, reports_dir: Path):
        self.upload_dir  = upload_dir
        self.reports_dir = reports_dir
        self.upload_dir.mkdir(exist_ok=True)
        self.reports_dir.mkdir(exist_ok=True)

    def create_job(self, filename: str, file_obj) -> dict:
        """Saves the uploaded APK, creates the DB job record, and queues
        static + dynamic analysis in parallel. Returns the /analyze payload."""
        job_id   = str(uuid.uuid4())
        apk_path = self.upload_dir / f"{job_id}.apk"

        with apk_path.open("wb") as f:
            shutil.copyfileobj(file_obj, f)

        db = SessionLocal()
        try:
            job = AnalysisJob(
                id           = job_id,
                filename     = filename,
                status       = "QUEUED",
                submitted_at = datetime.utcnow(),
            )
            db.add(job)
            db.commit()
        finally:
            db.close()

        queue_analysis(job_id, str(apk_path))

        return {
            "job_id":   job_id,
            "filename": filename,
            "status":   "QUEUED",
            "poll_url": f"/status/{job_id}",
        }

    def get_status(self, job_id: str) -> Optional[dict]:
        db = SessionLocal()
        try:
            job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if not job:
                return None
            payload = {
                "job_id":       job.id,
                "filename":     job.filename,
                "status":       job.status,
                "submitted_at": job.submitted_at,
                "completed_at": job.completed_at,
                "progress":     job.progress,
                "static":  {"status": job.static_status,  "progress": job.static_progress},
                "dynamic": {"status": job.dynamic_status, "progress": job.dynamic_progress},
            }
            if job.status == "FAILED" and job.error_message:
                payload["error_message"] = job.error_message
            return payload
        finally:
            db.close()

    def get_report(self, job_id: str) -> tuple[Optional[dict], Optional[str]]:
        """Returns (report_dict_or_None, status_or_None). status is returned
        so the route can decide between 404 (no job) and 409 (not done yet)."""
        db = SessionLocal()
        try:
            job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if not job:
                return None, None
            if job.status != "DONE":
                return None, job.status
            return json.loads(job.results_json), "DONE"
        finally:
            db.close()

    def get_or_generate_pdf(self, job_id: str) -> tuple[Optional[Path], Optional[str]]:
        db = SessionLocal()
        try:
            job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
            if not job:
                return None, None
            if job.status != "DONE":
                return None, job.status

            pdf_path = self.reports_dir / f"{job_id}.pdf"
            if not pdf_path.exists():
                results = json.loads(job.results_json)
                generate_pdf_report(results, str(pdf_path))
            return pdf_path, "DONE"
        finally:
            db.close()

    def list_jobs(self, limit: int = 20) -> list:
        db = SessionLocal()
        try:
            jobs = (
                db.query(AnalysisJob)
                .order_by(AnalysisJob.submitted_at.desc())
                .limit(limit)
                .all()
            )
            return [
                {
                    "job_id":       j.id,
                    "filename":     j.filename,
                    "status":       j.status,
                    "submitted_at": j.submitted_at,
                }
                for j in jobs
            ]
        finally:
            db.close()
