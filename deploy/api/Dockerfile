# gai-api: GAI FastAPI portal API server (WP-10 T3).
ARG BASE_IMAGE=python:3.12.16-slim-bookworm
FROM ${BASE_IMAGE}

RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 1000 gai \
 && useradd --system --uid 1000 --gid gai --no-create-home gai

COPY deploy/api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

WORKDIR /app
COPY gai /app/gai

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER gai
EXPOSE 8000

# The api port is reachable only on the internal `core` network (not published), behind Caddy,
# so X-Forwarded-For from that network is trusted for the audit client_ip.
CMD ["uvicorn", "gai.api.app:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
