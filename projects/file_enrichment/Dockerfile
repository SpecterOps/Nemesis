ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
# libmagic1: python-magic; libpq5: psycopg; binutils: strings
ARG RUNTIME_PACKAGES="libmagic1 libpq5 binutils"

########################
# Build tools and the locked dependency manifest (shared by dev and bundle)
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS base
ARG RUNTIME_PACKAGES
# libscca-python ships only as an sdist (libyal: C, autotools)
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends ${RUNTIME_PACKAGES} \
        gcc g++ libc6-dev make pkg-config autoconf automake autopoint libtool
WORKDIR /src/projects/file_enrichment
COPY projects/file_enrichment/pyproject.toml projects/file_enrichment/uv.lock ./

########################
# Development: editable installs, the code is bind-mounted and reloaded
########################
FROM base AS dev
# Third-party packages first: only a pyproject.toml/uv.lock change reinstalls them
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-install-local
# Presidio's spaCy model (~400 MB), at the version spaCy pins for itself
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /venv/bin/python "$(python -m spacy info en_core_web_lg --url)"
COPY libs /src/libs
COPY projects/file_enrichment ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --inexact

# compose.override.yaml mounts the dev rules here
ENV YARA_RULES_FOLDER_PATH=/yara_rules/ \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONDEVMODE=1 \
    PYTHONASYNCIODEBUG=1 \
    LOG_LEVEL=DEBUG \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8001
RUN mkdir -p /yara_rules/

ENTRYPOINT ["uvicorn", "file_enrichment.controller:app", "--reload", \
    "--reload-dir", "/src/projects/file_enrichment/file_enrichment", "--reload-dir", "/src/libs", \
    "--reload-include", "*.py"]

########################
# Bundle: the locked runtime set, installed non-editable into /venv
########################
FROM base AS bundle
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --no-install-project --no-install-local
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /venv/bin/python "$(python -m spacy info en_core_web_lg --url)"
COPY libs /src/libs
COPY projects/file_enrichment ./
# --inexact keeps the spaCy model, which isn't in the lock
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --inexact

########################
# Production
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod
ARG RUNTIME_PACKAGES
RUN apt-get update && \
    apt-get install -y --no-install-recommends ${RUNTIME_PACKAGES} && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /yara_rules/
COPY --from=bundle /venv /venv

# uvicorn reads its settings from UVICORN_* (override any of them at run time)
ENV YARA_RULES_FOLDER_PATH=/yara_rules/ \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8001 \
    UVICORN_WORKERS=1 \
    UVICORN_PROXY_HEADERS=true \
    UVICORN_ACCESS_LOG=false \
    UVICORN_LOG_LEVEL=info

USER nemesis

ENTRYPOINT ["uvicorn", "file_enrichment.controller:app"]
