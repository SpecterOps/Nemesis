ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
FROM ${PYTHON_BASE_DEV_IMAGE} AS base

# The CLI is self-contained: it needs nothing from libs/ (nemesis_cli/shared/ holds the copies it uses)
COPY ./projects/cli /src/projects/cli/

WORKDIR /src/projects/cli

########################
# Development
########################
FROM base AS dev
COPY --from=base /src /src

WORKDIR /src/projects/cli
RUN uv sync --frozen

# Immediate output (no buffering)
ENV PYTHONUNBUFFERED=1
# No .pyc/pycache files
ENV PYTHONDONTWRITEBYTECODE=1

ENV LOG_LEVEL=DEBUG

ENTRYPOINT ["uv", "run", "python", "-m", "nemesis_cli"]

########################
# Production
########################
FROM base AS bundle
COPY --from=base /src /src

WORKDIR /src/projects/cli
# Install the exact locked set with --no-deps: pip ignores uv override-dependencies
# (graphql-core is overridden past gql 3.5.x's cap), so it must not re-resolve.
RUN uv export --frozen --no-dev --no-hashes -o requirements.txt && \
    uv venv /venv --python /usr/local/bin/python3 --seed && \
    /venv/bin/pip install --no-cache-dir --no-deps -r requirements.txt && \
    /venv/bin/pip install --no-cache-dir --no-deps /src/projects/cli

FROM ${PYTHON_BASE_PROD_IMAGE} AS prod

COPY --from=bundle /venv /venv

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV LOG_LEVEL=INFO

ENTRYPOINT ["/venv/bin/python", "-m", "nemesis_cli"]
