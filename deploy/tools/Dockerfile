# gai-tools: runs database migrations, seed data and health checks.
# The repository is mounted at /gai at run time, so this image only holds dependencies.
ARG BASE_IMAGE=python:3.12.16-slim-bookworm
FROM ${BASE_IMAGE}

RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends postgresql-client curl age=1.1.1-1+b3 \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

WORKDIR /gai
