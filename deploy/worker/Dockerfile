# gai-worker: GAI Temporal worker executing allowlisted scripts (WP-10 T6).
ARG BASE_IMAGE=python:3.12.16-slim-bookworm
FROM ${BASE_IMAGE}

RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 1000 gai \
 && useradd --system --uid 1000 --gid gai --no-create-home gai

COPY deploy/worker/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

WORKDIR /app
COPY gai /app/gai
COPY scripts /app/scripts
COPY fwexpert /app/fwexpert

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER gai

# Exec form keeps Python as PID 1 (no init process), so SIGKILL triggers PR_SET_PDEATHSIG on child scripts.
CMD ["python", "-m", "gai.worker.main"]
