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
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends cabextract
COPY --from=kuna /opt/kuna /opt/kuna
RUN ln -s /opt/kuna/kuna /usr/local/bin/kuna
WORKDIR /src/projects/decompiler_service
COPY projects/decompiler_service/pyproject.toml projects/decompiler_service/uv.lock ./

########################
# Development: editable installs, the code is bind-mounted and reloaded
########################
FROM base AS dev
# Third-party packages first: only a pyproject.toml/uv.lock change reinstalls them
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/decompiler_service ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=DEBUG \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000

ENTRYPOINT ["uvicorn", "decompiler_service.main:app", "--reload", \
    "--reload-dir", "/src/projects/decompiler_service/decompiler_service", "--reload-dir", "/src/libs", \
    "--reload-include", "*.py"]

########################
# Bundle: the locked runtime set, installed non-editable into /venv
########################
FROM base AS bundle
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/decompiler_service ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

########################
# Production
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod
RUN apt-get update && \
    apt-get install -y --no-install-recommends cabextract && \
    rm -rf /var/lib/apt/lists/*
COPY --from=kuna /opt/kuna /opt/kuna
# The PDB cache's volume mounts here: a new volume takes this directory's owner
RUN ln -s /opt/kuna/kuna /usr/local/bin/kuna && \
    install -d -o nemesis -g nemesis /var/cache/decompiler/pdb
COPY --from=bundle /venv /venv

# uvicorn reads its settings from UVICORN_* (override any of them at run time)
ENV KUNA_PATH=/usr/local/bin/kuna \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000 \
    UVICORN_WORKERS=1 \
    UVICORN_PROXY_HEADERS=true \
    UVICORN_ACCESS_LOG=false \
    UVICORN_LOG_LEVEL=info

USER nemesis

ENTRYPOINT ["uvicorn", "decompiler_service.main:app"]
