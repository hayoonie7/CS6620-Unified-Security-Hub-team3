"""Checks the worker's logic against DynamoDB Local, with no SQS needed.
It feeds handle_message() the kinds of messages SQS can actually deliver:
normal ones, duplicates, late out-of-order ones, and bad ones.

Run (DynamoDB Local up, tables created):  python -m worker.demo_worker
"""
from db import jobs
from worker.results_worker import handle_message

job = jobs.create_job("ha.kim", "payments-api", "SAST",
                      input_key="inputs/ha.kim/" + "a" * 32 + ".zip")
jid = job["job_id"]
report = f"reports/{jid}.json"

cases = [
    ("normal success",           {"job_id": jid, "scan_type": "SAST", "status": "SUCCEEDED",
                                  "report_key": report, "error_message": None}),
    ("duplicate success",        {"job_id": jid, "scan_type": "SAST", "status": "SUCCEEDED",
                                  "report_key": report, "error_message": None}),
    ("late RUNNING",             {"job_id": jid, "scan_type": "SAST", "status": "RUNNING"}),
    ("FAILED after SUCCEEDED",   {"job_id": jid, "scan_type": "SAST", "status": "FAILED",
                                  "error_message": "late failure"}),
    ("unknown job",              {"job_id": "f" * 32, "scan_type": "SAST", "status": "FAILED",
                                  "error_message": "x"}),
    ("missing report_key",       {"job_id": jid, "scan_type": "SAST", "status": "SUCCEEDED"}),
    ("bad status",               {"job_id": jid, "status": "DONE"}),
]

expected = ["updated", "ignored", "ignored", "ignored", "ignored", "invalid", "invalid"]

for (name, msg), want in zip(cases, expected):
    got = handle_message(msg)
    mark = "OK " if got == want else "XX "
    print(f"{mark} {name:<24} -> {got} (expected {want})")

final = jobs.get_job(jid)
print("\nFinal job status:", final["status"], "| report:", final.get("report_key"))

failing = jobs.create_job("ha.kim", "payments-api", "SAST",
                          input_key="inputs/ha.kim/" + "b" * 32 + ".zip")
print("Failure path:", handle_message({"job_id": failing["job_id"], "scan_type": "SAST",
                                       "status": "FAILED", "error_message": "scanner crashed"}),
      "->", jobs.get_job(failing["job_id"])["status"])
