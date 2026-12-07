ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod

########################
# Locked dependency manifest (shared by dev and bundle)
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS base
WORKDIR /src/projects/cli
COPY projects/cli/pyproject.toml projects/cli/uv.lock ./

########################
# Development
########################
FROM base AS dev
# Third-party packages first: only a pyproject.toml/uv.lock change reinstalls them.
# The CLI is self-contained: it needs nothing from libs/ (nemesis_cli/shared/ holds the copies it uses).
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project
COPY projects/cli ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=DEBUG

ENTRYPOINT ["python", "-m", "nemesis_cli"]

########################
# Bundle: the locked runtime set, installed non-editable into /venv
########################
FROM base AS bundle
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --no-install-project
COPY projects/cli ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

########################
# Production
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod
COPY --from=bundle /venv /venv

ENTRYPOINT ["python", "-m", "nemesis_cli"]
