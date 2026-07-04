"""
app/main.py
============
FastAPI application entrypoint. Route handlers live in app/api/routes.py;
business logic lives in app/services/; this file only wires them together.

Start API:    uvicorn app.main:app --reload --port 8000
Start workers: celery -A app.workers.tasks worker --loglevel=info -Q static
               celery -A app.workers.tasks worker --loglevel=info -Q dynamic
               celery -A app.workers.tasks worker --loglevel=info -Q report
"""

import os
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.database import init_db

app = FastAPI(
    title="DroidScan API",
    description="APK Threat Analysis Platform with C2 Detection",
    version="1.0.0",
)

_cors_origins = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000",
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _cors_origins if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


@app.on_event("startup")
async def startup():
    init_db()
    print("[+] DroidScan API started")


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
