"""Read and write job records. The API and the results worker import these
functions, so no other code needs to know DynamoDB details.
"""
import uuid
from datetime import datetime, timezone

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from db.config import get_dynamodb, JOBS_TABLE, TARGETS_TABLE

_table = get_dynamodb().Table(JOBS_TABLE)
_targets = get_dynamodb().Table(TARGETS_TABLE)

VALID_STATUSES = {"QUEUED", "RUNNING", "SUCCEEDED", "FAILED"}

# Jobs only move forward. Each new status lists the statuses it may replace.
# SUCCEEDED/FAILED may follow QUEUED directly, since scanners don't send RUNNING yet.
ALLOWED_PREVIOUS = {
    "RUNNING": ["QUEUED"],
    "SUCCEEDED": ["QUEUED", "RUNNING"],
    "FAILED": ["QUEUED", "RUNNING"],
}


def _now():
    return datetime.now(timezone.utc).isoformat()


def new_job_id():
    return uuid.uuid4().hex


def create_job(user_id, project_id, scan_type, target=None, input_key=None,
               job_id=None):
    now = _now()
    job = {
        "job_id": job_id or new_job_id(),
        "user_id": user_id,
        "project_id": project_id,
        "scan_type": scan_type,          # "SAST" or "PENTEST"
        "status": "QUEUED",
        "created_at": now,
        "updated_at": now,
    }
    if target:
        job["target"] = target           # pentest URL (also kept for the dashboard)
    if input_key:
        job["input_key"] = input_key     # S3 key the scanner reads
    _table.put_item(Item=job)
    return job


def get_job(job_id):
    return _table.get_item(Key={"job_id": job_id}).get("Item")


def update_status(job_id, status, report_key=None, error_message=None):
    """Move a job forward. Returns True if updated, False if the change was
    rejected (job missing, duplicate message, or out-of-order message)."""
    if status not in ALLOWED_PREVIOUS:
        raise ValueError(f"Cannot set status to {status}")

    # "status" is a DynamoDB reserved word, so it needs a placeholder (#s).
    expr = "SET #s = :s, updated_at = :u"
    values = {":s": status, ":u": _now()}
    if report_key:
        expr += ", report_key = :r"
        values[":r"] = report_key
    if error_message:
        expr += ", error_message = :e"
        values[":e"] = error_message

    previous = ALLOWED_PREVIOUS[status]
    placeholders = []
    for i, prev in enumerate(previous):
        values[f":p{i}"] = prev
        placeholders.append(f":p{i}")

    try:
        _table.update_item(
            Key={"job_id": job_id},
            UpdateExpression=expr,
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues=values,
            # The job must exist AND currently be in an allowed earlier state.
            ConditionExpression=(
                f"attribute_exists(job_id) AND #s IN ({', '.join(placeholders)})"
            ),
        )
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def list_jobs_for_user(user_id, limit=20):
    resp = _table.query(
        IndexName="by-user",
        KeyConditionExpression=Key("user_id").eq(user_id),
        ScanIndexForward=False,          # newest first
        Limit=limit,
    )
    return resp["Items"]


def list_jobs_for_project(project_id, limit=20):
    resp = _table.query(
        IndexName="by-project",
        KeyConditionExpression=Key("project_id").eq(project_id),
        ScanIndexForward=False,
        Limit=limit,
    )
    return resp["Items"]


def add_approved_target(host, approved_by):
    _targets.put_item(Item={"host": host, "approved_by": approved_by,
                            "approved_at": _now()})


def is_approved_target(host):
    return "Item" in _targets.get_item(Key={"host": host})
