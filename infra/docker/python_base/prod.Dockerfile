# The production image every python project runs on: python and wget (health checks), nothing else.
# Only change it for something **all** python projects need.
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# PYTHONUNBUFFERED: logs reach the container runtime at once
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=INFO \
    PATH=/venv/bin:$PATH

RUN apt-get update && \
    apt-get install -y --no-install-recommends wget && \
    rm -rf /var/lib/apt/lists/* && \
    # The services run as nemesis (USER in each Dockerfile), UID/GID 1000: a host folder mounted into a service
    # (web-api's MOUNTED_CONTAINER_PATH) must be writable by it
    addgroup --gid 1000 nemesis && \
    adduser --uid 1000 --gid 1000 --disabled-password --gecos '' nemesis

WORKDIR /src
