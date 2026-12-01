"""Reads scanner status messages from the results queue and updates DynamoDB.

Run from the control-plane folder:
    python -m worker.results_worker
"""
import json
import logging
import time

from db import jobs
from db.config import (RESULTS_QUEUE_URL, PUBLISH_METRICS, METRIC_NAMESPACE,
                       METRIC_NAME, get_client)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("results_worker")

SCANNER_STATUSES = {"RUNNING", "SUCCEEDED", "FAILED"}


def publish_failure_metric():
    """Feeds the security-hub-scanner-failure alarm Sid set up.
    No dimensions, so it lands on the exact metric the alarm watches."""
    if not PUBLISH_METRICS:
        log.info("PUBLISH_METRICS is off; not publishing %s", METRIC_NAME)
        return
    get_client("cloudwatch").put_metric_data(
        Namespace=METRIC_NAMESPACE,
        MetricData=[{"MetricName": METRIC_NAME, "Value": 1, "Unit": "Count"}],
    )


def handle_message(body):
    """Process one status message. Returns a short outcome string.
    Raises only for unexpected errors (e.g. DynamoDB unreachable), so the
    message is retried and eventually lands in the dead-letter queue."""
    job_id = body.get("job_id")
    status = body.get("status")

    if not job_id or status not in SCANNER_STATUSES:
        log.warning("Invalid message, discarding: %s", body)
        return "invalid"
    if status == "SUCCEEDED" and not body.get("report_key"):
        log.warning("SUCCEEDED without report_key, discarding: %s", body)
        return "invalid"

    updated = jobs.update_status(
        job_id,
        status,
        report_key=body.get("report_key"),
        error_message=body.get("error_message"),
    )
    if not updated:
        # Duplicate delivery, out-of-order message, or unknown job_id.
        log.info("Ignored %s for job %s (duplicate, out of order, or unknown job)",
                 status, job_id)
        return "ignored"

    log.info("Job %s -> %s", job_id, status)
    if status == "FAILED":
        publish_failure_metric()
    return "updated"


def run():
    if not RESULTS_QUEUE_URL:
        raise SystemExit("RESULTS_QUEUE_URL is not set")
    sqs = get_client("sqs")
    log.info("Listening on %s", RESULTS_QUEUE_URL)

    while True:
        try:
            resp = sqs.receive_message(
                QueueUrl=RESULTS_QUEUE_URL,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=20,          # long polling: fewer empty requests
            )
        except Exception:
            log.exception("Could not reach SQS; retrying in 5 seconds")
            time.sleep(5)
            continue

        for msg in resp.get("Messages", []):
            try:
                body = json.loads(msg["Body"])
                if not isinstance(body, dict):
                    raise ValueError("message body is not a JSON object")
            except ValueError:
                log.warning("Unparseable message, discarding: %r", msg["Body"])
                body = None

            try:
                if body is not None:
                    handle_message(body)
            except Exception:
                # Leave the message on the queue; SQS will redeliver it.
                log.exception("Error handling message; it will be retried")
                continue

            sqs.delete_message(QueueUrl=RESULTS_QUEUE_URL,
                               ReceiptHandle=msg["ReceiptHandle"])


if __name__ == "__main__":
    run()
