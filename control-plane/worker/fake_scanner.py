"""Stands in for Sai's scanners so you can test the whole control-plane loop
in AWS before the real containers are deployed.

It does what a scanner does, using the agreed message formats:
  1. reads a job message from the SAST or pentest queue
  2. checks the input exists in S3 (for pentest, reads target.json)
  3. writes a fake JSON report to reports/{job_id}.json
  4. sends SUCCEEDED (or FAILED with --fail) to the results queue
  5. deletes the job message only after all of that worked

Run from control-plane (with INPUT_BUCKET and all three queue URLs set):
    python -m worker.fake_scanner           # every job succeeds
    python -m worker.fake_scanner --fail    # every job fails
"""
import json
import sys
import time
from datetime import datetime, timezone

from db.config import (INPUT_BUCKET, SAST_QUEUE_URL, PENTEST_QUEUE_URL,
                       RESULTS_QUEUE_URL, get_client)

FAIL = "--fail" in sys.argv

s3 = get_client("s3")
sqs = get_client("sqs")


def process(job):
    job_id, scan_type, input_key = job["job_id"], job["scan_type"], job["input_key"]

    # Step 2: confirm the API actually stored the input where it said it did.
    obj = s3.get_object(Bucket=INPUT_BUCKET, Key=input_key)
    if scan_type == "PENTEST":
        print("   target:", json.loads(obj["Body"].read())["target"])
    else:
        print("   input size:", obj["ContentLength"], "bytes")

    time.sleep(3)  # pretend to scan

    if FAIL:
        return {"job_id": job_id, "scan_type": scan_type, "status": "FAILED",
                "report_key": None, "error_message": "Fake scanner failure"}

    report_key = f"reports/{job_id}.json"
    report = {"job_id": job_id, "scan_type": scan_type, "fake": True,
              "finished_at": datetime.now(timezone.utc).isoformat(),
              "findings": [{"severity": "high", "title": "Example finding"}]}
    s3.put_object(Bucket=INPUT_BUCKET, Key=report_key,
                  Body=json.dumps(report).encode(), ContentType="application/json")
    return {"job_id": job_id, "scan_type": scan_type, "status": "SUCCEEDED",
            "report_key": report_key, "error_message": None}


def main():
    for name, value in [("INPUT_BUCKET", INPUT_BUCKET), ("SAST_QUEUE_URL", SAST_QUEUE_URL),
                        ("PENTEST_QUEUE_URL", PENTEST_QUEUE_URL),
                        ("RESULTS_QUEUE_URL", RESULTS_QUEUE_URL)]:
        if not value:
            raise SystemExit(f"{name} is not set")

    print("Fake scanner running" + (" (failing every job)" if FAIL else "") + "; Ctrl+C to stop")
    while True:
        for queue_url in (SAST_QUEUE_URL, PENTEST_QUEUE_URL):
            resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=1,
                                       WaitTimeSeconds=5)
            for msg in resp.get("Messages", []):
                job = json.loads(msg["Body"])
                print(f"Got {job['scan_type']} job {job['job_id']}")
                result = process(job)
                sqs.send_message(QueueUrl=RESULTS_QUEUE_URL, MessageBody=json.dumps(result))
                sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
                print(f"   sent {result['status']}")


if __name__ == "__main__":
    main()
