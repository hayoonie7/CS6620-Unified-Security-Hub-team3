FROM python:3.12-slim

WORKDIR /app

COPY scanners/sast/scanner.py /app/sast/scanner.py
COPY scanners/shared/ /app/shared/

ENV PYTHONPATH=/app

RUN pip install --no-cache-dir boto3

CMD ["python", "/app/shared/consumer.py"]
