ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
# kuna (https://github.com/noelo-Lab/kuna): a pinned release for the image's architecture, checked by sha256. amd64:
# the static (musl) build; arm64: the glibc build (it needs glibc 2.39; the Debian 13 base has 2.41)
ARG KUNA_VERSION="v1.1011"
ARG KUNA_SHA256_AMD64="5540bbee53a3884c92fd996a4b0c6b5abc54adb286974f8d8af90fd3b2953b34"
ARG KUNA_SHA256_ARM64="fe257fbf65a55e60c326a4f0a8eacddb4f73a170103a682fd8cc899049472ec2"
# Set by BuildKit to the platform being built (amd64 or arm64)
ARG TARGETARCH

########################
# kuna
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS kuna-download-amd64
ARG KUNA_VERSION
ARG KUNA_SHA256_AMD64
ADD --checksum=sha256:${KUNA_SHA256_AMD64} \
    https://github.com/noelo-Lab/kuna/releases/download/${KUNA_VERSION}/kuna-${KUNA_VERSION}-linux-x86_64-musl.tar.gz \
    /tmp/kuna.tar.gz

FROM ${PYTHON_BASE_DEV_IMAGE} AS kuna-download-arm64
ARG KUNA_VERSION
ARG KUNA_SHA256_ARM64
ADD --checksum=sha256:${KUNA_SHA256_ARM64} \
    https://github.com/noelo-Lab/kuna/releases/download/${KUNA_VERSION}/kuna-${KUNA_VERSION}-linux-arm64.tar.gz \
    /tmp/kuna.tar.gz

FROM kuna-download-${TARGETARCH} AS kuna
RUN mkdir -p /opt/kuna && \
    tar xzf /tmp/kuna.tar.gz -C /opt/kuna --strip-components=1 && \
    rm /tmp/kuna.tar.gz && \
    /opt/kuna/kuna --version

FROM ${PYTHON_BASE_DEV_IMAGE} AS base

# cabextract: compressed (.pd_) PDBs from symbol stores
RUN apt-get update && \
    apt-get install -y --no-install-recommends cabextract && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

COPY --from=kuna /opt/kuna /opt/kuna
RUN ln -s /opt/kuna/kuna /usr/local/bin/kuna

COPY ./projects/decompiler_service/uv.lock ./projects/decompiler_service/pyproject.toml /src/projects/decompiler_service/
WORKDIR /src/projects/decompiler_service

COPY ./libs /src/libs
COPY ./projects/decompiler_service /src/projects/decompiler_service/

########################
# Development
########################
FROM base AS dev

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=DEBUG \
    UVICORN_HOST="0.0.0.0" \
    UVICORN_PORT=8000

RUN uv sync --frozen

ENTRYPOINT ["/bin/sh", "-c", " \
    uv run python -m uvicorn decompiler_service.main:app \
    --host ${UVICORN_HOST} \
    --port ${UVICORN_PORT} \
    --reload \
    --reload-dir /src/projects/decompiler_service/decompiler_service \
    --reload-dir /src/libs \
    --reload-include '*.py' \
"]

########################
# Runtime - Bundle the app
########################
FROM base AS bundle

RUN uv export --frozen --no-dev --no-hashes -o requirements.txt && \
    uv venv /venv --python /usr/local/bin/python3 --seed && \
    /venv/bin/pip install --no-cache-dir -r requirements.txt && \
    /venv/bin/pip install --no-cache-dir /src/libs/common /src/projects/decompiler_service

########################
# Make the final image
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod

RUN apt-get update && \
    apt-get install -y --no-install-recommends cabextract && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

ENV LOG_LEVEL=INFO \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000 \
    UVICORN_WORKERS=1 \
    KUNA_PATH=/usr/local/bin/kuna

COPY --from=kuna /opt/kuna /opt/kuna
RUN ln -s /opt/kuna/kuna /usr/local/bin/kuna
COPY --from=bundle /venv /venv

ENTRYPOINT ["/bin/sh", "-c", "\
    /venv/bin/uvicorn \"decompiler_service.main:app\" \
    --host ${UVICORN_HOST} \
    --port ${UVICORN_PORT} \
    --workers ${UVICORN_WORKERS} \
    --proxy-headers \
    --no-access-log \
"]
