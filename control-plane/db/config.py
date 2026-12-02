"""Shared settings for the control plane.

Every value can be overridden with an environment variable, so the same
code runs locally (DynamoDB Local) and in AWS (Sid's lab account).
"""
import os
import boto3

# --- DynamoDB ---
# Locally this points at DynamoDB Local. Set DYNAMODB_ENDPOINT= (empty) for AWS.
ENDPOINT = os.getenv("DYNAMODB_ENDPOINT", "http://localhost:8000")
REGION = os.getenv("AWS_REGION", "us-east-1")

# Names follow the team's "security-hub-" prefix.
JOBS_TABLE = os.getenv("JOBS_TABLE", "security-hub-jobs")
TARGETS_TABLE = os.getenv("TARGETS_TABLE", "security-hub-approved-targets")

# --- S3 and SQS (leave unset locally; the API then skips these steps) ---
INPUT_BUCKET = os.getenv("INPUT_BUCKET", "")          # scan inputs the scanners read
# Reports go to their own bucket; if unset, the input bucket is used for both.
REPORT_BUCKET = os.getenv("REPORT_BUCKET", "") or INPUT_BUCKET
SAST_QUEUE_URL = os.getenv("SAST_QUEUE_URL", "")
PENTEST_QUEUE_URL = os.getenv("PENTEST_QUEUE_URL", "")
RESULTS_QUEUE_URL = os.getenv("RESULTS_QUEUE_URL", "")

PUBLISH_METRICS = os.getenv("PUBLISH_METRICS", "false").lower() == "true"
METRIC_NAMESPACE = os.getenv("METRIC_NAMESPACE", "SecurityHubDemo")
METRIC_NAME = os.getenv("METRIC_NAME", "ScannerFailures")


def get_dynamodb():
    if ENDPOINT:
        # DynamoDB Local accepts any credentials, so dummy values are fine.
        return boto3.resource(
            "dynamodb",
            endpoint_url=ENDPOINT,
            region_name=REGION,
            aws_access_key_id="local",
            aws_secret_access_key="local",
        )
    return boto3.resource("dynamodb", region_name=REGION)


def get_client(service):
    """S3, SQS and CloudWatch clients always talk to real AWS."""
    return boto3.client(service, region_name=REGION)