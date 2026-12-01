"""Sends work to the scanners:

    {"job_id": "...", "scan_type": "SAST" | "PENTEST", "input_key": "inputs/..."}

If INPUT_BUCKET or the queue URLs aren't set (local development), these
functions log and skip, so the API still works without S3 or SQS.
"""
import json
import logging

from db.config import (INPUT_BUCKET, SAST_QUEUE_URL, PENTEST_QUEUE_URL,
                       get_client)

log = logging.getLogger(__name__)

QUEUES = {"SAST": SAST_QUEUE_URL, "PENTEST": PENTEST_QUEUE_URL}


def pentest_input_key(job_id):
    return f"inputs/{job_id}/target.json"


def write_pentest_input(job_id, target):
    """Store the (already approved) target where the pentest scanner reads it."""
    key = pentest_input_key(job_id)
    if not INPUT_BUCKET:
        log.warning("INPUT_BUCKET not set; skipping S3 write for %s", key)
        return key
    get_client("s3").put_object(
        Bucket=INPUT_BUCKET,
        Key=key,
        Body=json.dumps({"target": target}).encode(),
        ContentType="application/json",
    )
    return key


def send_job_message(job_id, scan_type, input_key):
    queue_url = QUEUES[scan_type]
    body = {"job_id": job_id, "scan_type": scan_type, "input_key": input_key}
    if not queue_url:
        log.warning("%s queue URL not set; skipping send: %s", scan_type, body)
        return
    get_client("sqs").send_message(QueueUrl=queue_url, MessageBody=json.dumps(body))
