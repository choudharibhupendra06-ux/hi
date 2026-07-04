"""
app/api/routes.py
==================
HTTP layer only. Every route here does validation + status-code mapping and
delegates to AnalysisService (app/services/analysis_service.py) for anything
resembling business logic. Route paths, request/response shapes, and status
codes are unchanged from the original backend/main.py — only where the logic
lives has moved.
"""

from pathlib import Path

from fastapi import APIRouter, UploadFile, File, HTTPException, Depends
from fastapi.responses import FileResponse, JSONResponse

from app.services.analysis_service import AnalysisService

router = APIRouter()

UPLOAD_DIR  = Path("uploads")
REPORTS_DIR = Path("reports")

_service = AnalysisService(UPLOAD_DIR, REPORTS_DIR)


def get_analysis_service() -> AnalysisService:
    """FastAPI dependency — lets routes depend on the AnalysisService
    abstraction rather than reaching for a module-level global directly,
    and makes it trivial to swap in a test double in unit tests."""
    return _service


@router.post("/analyze", summary="Upload APK for analysis")
async def analyze(
    file: UploadFile = File(...),
    service: AnalysisService = Depends(get_analysis_service),
):
    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "Only .apk files are accepted")
    return service.create_job(file.filename, file.file)


@router.get("/status/{job_id}", summary="Poll analysis job status")
async def get_status(
    job_id: str,
    service: AnalysisService = Depends(get_analysis_service),
):
    payload = service.get_status(job_id)
    if payload is None:
        raise HTTPException(404, "Job not found")
    return payload


@router.get("/report/{job_id}", summary="Get full analysis results as JSON")
async def get_report(
    job_id: str,
    service: AnalysisService = Depends(get_analysis_service),
):
    results, status = service.get_report(job_id)
    if status is None:
        raise HTTPException(404, "Job not found")
    if results is None:
        raise HTTPException(409, f"Job not complete yet — status: {status}")
    return JSONResponse(content=results)


@router.get("/report/{job_id}/pdf", summary="Download PDF forensic report")
async def get_pdf(
    job_id: str,
    service: AnalysisService = Depends(get_analysis_service),
):
    pdf_path, status = service.get_or_generate_pdf(job_id)
    if status is None:
        raise HTTPException(404, "Job not found")
    if pdf_path is None:
        raise HTTPException(409, "Analysis not complete yet")

    return FileResponse(
        path       = str(pdf_path),
        filename   = f"DroidScan_Report_{job_id[:8]}.pdf",
        media_type = "application/pdf",
    )


@router.get("/jobs", summary="List recent analysis jobs")
async def list_jobs(
    limit: int = 20,
    service: AnalysisService = Depends(get_analysis_service),
):
    return service.list_jobs(limit)


@router.get("/health")
async def health():
    return {"status": "ok", "service": "DroidScan API"}
