"""
app/workers/tasks.py
=====================
Celery tasks — moved from backend/tasks.py into the app/ package. Logic is
unchanged from the parallel-analysis refactor (Steps 1-2); only import paths
and task names moved to match the new package layout.

Run with:
    celery -A app.workers.tasks worker --loglevel=info -Q static  --concurrency=2
    celery -A app.workers.tasks worker --loglevel=info -Q dynamic --concurrency=1
    celery -A app.workers.tasks worker --loglevel=info -Q report  --concurrency=2
"""

import json
import os
from celery import Celery, chord
from datetime import datetime

from app.database import SessionLocal
from app.models import AnalysisJob
from app.scanners.static.static_analyzer      import StaticAnalyzer
from app.scanners.static.obfuscation_detector import ObfuscationDetector
from app.scanners.dynamic.dynamic_sandbox      import DynamicSandbox
from app.scanners.c2.c2_detector               import C2Detector, score_to_label
from app.scanners.c2.correlation_engine        import CorrelationEngine

# ── Celery app ────────────────────────────────────────────────────────────────
app = Celery(
    "droidscan",
    broker  = os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    backend = os.getenv("REDIS_URL", "redis://localhost:6379/0"),
)
app.conf.task_serializer   = "json"
app.conf.result_serializer = "json"
app.conf.accept_content    = ["json"]

app.conf.task_routes = {
    "app.workers.tasks.run_static_task":  {"queue": "static"},
    "app.workers.tasks.run_dynamic_task": {"queue": "dynamic"},
    "app.workers.tasks.run_report_task":  {"queue": "report"},
}


def _set_overall_status(job) -> None:
    """Derive overall job.status/progress from the two track statuses."""
    statuses = {job.static_status, job.dynamic_status}
    if job.static_status == "COMPLETED" and job.dynamic_status == "COMPLETED":
        job.status = "RUNNING"  # report task still needs to run
    elif "RUNNING" in statuses or "COMPLETED" in statuses:
        job.status = "RUNNING"
    job.progress = int((job.static_progress + job.dynamic_progress) / 2)


# ── Static task ────────────────────────────────────────────────────────────────

@app.task(bind=True, max_retries=0, name="app.workers.tasks.run_static_task")
def run_static_task(self, job_id: str, apk_path: str):
    db  = SessionLocal()
    job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
    if not job:
        db.close()
        raise ValueError(f"Job {job_id} not found in database")

    try:
        job.static_status   = "RUNNING"
        job.static_progress = 10
        _set_overall_status(job)
        db.commit()

        static = StaticAnalyzer(apk_path).run()

        job.static_progress = 60
        db.commit()

        try:
            obfuscation = ObfuscationDetector(apk_path).run()
        except Exception as e:
            obfuscation = {
                "obfuscation_score": 0,
                "obfuscation_level": "UNKNOWN",
                "error": str(e),
            }
        static["obfuscation"] = obfuscation

        job.static_status      = "COMPLETED"
        job.static_progress    = 100
        job.static_result_json = json.dumps(static)
        _set_overall_status(job)
        db.commit()
        return static

    except Exception as e:
        job.static_status = "FAILED"
        job.static_error   = str(e)
        _set_overall_status(job)
        db.commit()
        raise
    finally:
        db.close()


# ── Dynamic task ───────────────────────────────────────────────────────────────

@app.task(bind=True, max_retries=0, name="app.workers.tasks.run_dynamic_task")
def run_dynamic_task(self, job_id: str, apk_path: str):
    db  = SessionLocal()
    job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
    if not job:
        db.close()
        raise ValueError(f"Job {job_id} not found in database")

    try:
        job.dynamic_status   = "RUNNING"
        job.dynamic_progress = 10
        _set_overall_status(job)
        db.commit()

        skip_sandbox = os.getenv("SKIP_DYNAMIC_SANDBOX", "").lower() in ("1", "true", "yes")
        if skip_sandbox:
            dynamic = {
                "frida_events":    [],
                "network_traffic": [],
                "file_mutations":  [],
                "sandbox_errors":  ["Dynamic sandbox skipped (SKIP_DYNAMIC_SANDBOX=true)"],
                "duration_secs":   0,
                "timestamp":       datetime.utcnow().isoformat() + "Z",
            }
        else:
            timeout = int(os.getenv("SANDBOX_TIMEOUT", "60"))
            # DynamicSandbox reads ANDROID_SERIAL / ANDROID_ADB_HOST /
            # ANDROID_ADB_PORT / FRIDA_HOST from the environment itself if
            # not passed explicitly — see app/scanners/dynamic/dynamic_sandbox.py
            dynamic = DynamicSandbox(apk_path).run(timeout=timeout)

        job.dynamic_status      = "COMPLETED"
        job.dynamic_progress    = 100
        job.dynamic_result_json = json.dumps(dynamic)
        _set_overall_status(job)
        db.commit()
        return dynamic

    except Exception as e:
        job.dynamic_status = "FAILED"
        job.dynamic_error   = str(e)
        _set_overall_status(job)
        db.commit()
        raise
    finally:
        db.close()


# ── Report task (chord callback) ────────────────────────────────────────────────

@app.task(bind=True, max_retries=0, name="app.workers.tasks.run_report_task")
def run_report_task(self, track_results: list, job_id: str):
    db  = SessionLocal()
    job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
    if not job:
        db.close()
        raise ValueError(f"Job {job_id} not found in database")

    try:
        if job.static_status == "FAILED" or job.dynamic_status == "FAILED":
            job.status        = "FAILED"
            job.error_message = job.static_error or job.dynamic_error or "Analysis failed"
            db.commit()
            return

        static  = json.loads(job.static_result_json)
        dynamic = json.loads(job.dynamic_result_json)
        obfuscation = static.get("obfuscation", {})

        c2 = C2Detector().run(static, dynamic)

        try:
            correlation = CorrelationEngine().run(static, dynamic, c2)
        except Exception as e:
            correlation = {
                "confirmed":       [],
                "partial":         [],
                "total_confirmed": 0,
                "error":           str(e),
            }

        final_score = c2["final_score"]

        critical_count = sum(
            1 for p in correlation.get("confirmed", [])
            if p.get("severity") == "CRITICAL"
        )
        final_score = min(final_score + critical_count * 3, 100)

        obf_score = obfuscation.get("obfuscation_score", 0)
        if obf_score >= 70:
            final_score = min(final_score + 5, 100)

        verdict = score_to_label(final_score)
        c2["verdict"] = verdict

        results = {
            "job_id":      job_id,
            "filename":    job.filename,
            "static":      static,
            "dynamic":     dynamic,
            "c2":          c2,
            "correlation": correlation,
            "verdict":     verdict,
            "final_score": final_score,
        }

        job.results_json  = json.dumps(results)
        job.status        = "DONE"
        job.progress      = 100
        job.completed_at  = datetime.utcnow()
        db.commit()

    except Exception as e:
        job.status        = "FAILED"
        job.error_message = str(e)
        db.commit()
        raise
    finally:
        db.close()


# ── Entry point used by the service layer ───────────────────────────────────────

def queue_analysis(job_id: str, apk_path: str):
    """Kicks off static + dynamic analysis in parallel; report task fires
    automatically once both finish (Celery chord)."""
    workflow = chord(
        [
            run_static_task.s(job_id, apk_path),
            run_dynamic_task.s(job_id, apk_path),
        ],
        run_report_task.s(job_id=job_id),
    )
    return workflow.apply_async()
