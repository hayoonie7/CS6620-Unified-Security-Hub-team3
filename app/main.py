"""Control plane API for the Unified Security Hub.

Run from the control-plane folder:
    uvicorn app.main:app --port 8080 --reload
Then open http://localhost:8080/docs to try every endpoint in the browser.
"""
import logging
import re
from typing import List, Literal, Optional
from urllib.parse import urlparse

from botocore.exceptions import ClientError
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel

from app import messaging
from db import jobs
from db.config import REPORT_BUCKET

app = FastAPI(title="Unified Security Hub - Control Plane")
log = logging.getLogger("uvicorn.error")


# ---------- Request and response shapes ----------

class ScanRequest(BaseModel):
    user_id: str                      # later: taken from the login session instead
    project_id: str
    scan_type: Literal["SAST", "PENTEST"]
    target: Optional[str] = None      # required for PENTEST
    input_key: Optional[str] = None   # required for SAST: inputs/{user_id}/{upload_id}.zip


class TargetRequest(BaseModel):
    host: str
    approved_by: str


class Job(BaseModel):
    job_id: str
    user_id: str
    project_id: str
    scan_type: str
    status: str
    created_at: str
    updated_at: str
    target: Optional[str] = None
    input_key: Optional[str] = None
    report_key: Optional[str] = None
    error_message: Optional[str] = None


# ---------- Helpers ----------

def _validate_pentest_target(target: Optional[str]) -> None:
    if not target:
        raise HTTPException(400, "PENTEST scans require a target URL")
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(400, "Target must be a full URL, e.g. https://host/path")
    if not jobs.is_approved_target(parsed.hostname.lower()):
        raise HTTPException(403, f"Target host '{parsed.hostname}' is not approved")
    # TODO: also resolve the hostname and check its IP is in an approved range.


def _validate_sast_input(user_id: str, input_key: Optional[str]) -> None:
    # Stopgap until the API issues pre-signed upload URLs itself:
    # only accept keys inside this user's own inputs/ folder.
    if not input_key:
        raise HTTPException(400, "SAST scans require input_key (uploaded code location)")
    pattern = rf"^inputs/{re.escape(user_id)}/[a-f0-9]{{32}}\.zip$"
    if not re.match(pattern, input_key):
        raise HTTPException(400, "input_key must look like inputs/<your user_id>/<32-hex id>.zip")


# ---------- Endpoints ----------

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/docs")


@app.get("/health")
def health():
    """Called by the ALB health check."""
    return {"status": "ok"}


@app.post("/scans", response_model=Job, status_code=201)
def create_scan(req: ScanRequest):
    job_id = jobs.new_job_id()

    if req.scan_type == "PENTEST":
        if req.input_key:
            raise HTTPException(400, "PENTEST scans take a target, not input_key")
        _validate_pentest_target(req.target)
        try:
            input_key = messaging.write_pentest_input(job_id, req.target)
        except ClientError as e:
            log.error("S3 write failed for job %s: %s", job_id, e)
            raise HTTPException(503, "Could not store scan input; try again")
    else:
        if req.target:
            raise HTTPException(400, "SAST scans take input_key, not a target")
        _validate_sast_input(req.user_id, req.input_key)
        input_key = req.input_key

    job = jobs.create_job(
        job_id=job_id,
        user_id=req.user_id,
        project_id=req.project_id,
        scan_type=req.scan_type,
        target=req.target,
        input_key=input_key,
    )

    try:
        messaging.send_job_message(job_id, req.scan_type, input_key)
    except ClientError as e:
        log.error("SQS send failed for job %s: %s", job_id, e)
        # The job exists but no scanner will ever see it, so close it out.
        jobs.update_status(job_id, "FAILED", error_message="Could not queue scan")
        raise HTTPException(503, "Could not queue scan; try again")

    return job


@app.get("/scans/{job_id}", response_model=Job)
def get_scan(job_id: str):
    job = jobs.get_job(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.get("/scans", response_model=List[Job])
def list_scans(user_id: str = Query(..., description="Whose scans to list"),
               limit: int = Query(20, ge=1, le=100)):
    return jobs.list_jobs_for_user(user_id, limit)


@app.get("/projects/{project_id}/scans", response_model=List[Job])
def project_history(project_id: str, limit: int = Query(20, ge=1, le=100)):
    return jobs.list_jobs_for_project(project_id, limit)


@app.get("/scans/{job_id}/report")
def get_report(job_id: str):
    job = jobs.get_job(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    if job["status"] != "SUCCEEDED" or not job.get("report_key"):
        raise HTTPException(409, f"No report yet; job status is {job['status']}")
    # TODO: return a short-lived pre-signed S3 URL for report_key.
    return {"bucket": REPORT_BUCKET, "report_key": job["report_key"]}


@app.post("/targets", status_code=201)
def approve_target(req: TargetRequest):
    """Admin-only in the real system; open for now so you can test pentest jobs."""
    jobs.add_approved_target(req.host.lower(), req.approved_by)
    return {"host": req.host.lower(), "approved": True}


@app.exception_handler(ClientError)
def aws_error(request, exc: ClientError):
    return JSONResponse(status_code=500,
                        content={"detail": exc.response["Error"]["Message"]})
