ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
# The .NET runtime pythonnet's coreclr loads (dotnet_analyzer: ICSharpCode.Decompiler); ASP.NET Core isn't needed
ARG DOTNET_RUNTIME_IMAGE=mcr.microsoft.com/dotnet/runtime:11.0@sha256:a1e026747b5ad17a2fad8b22437a25aa52ad804a0343a151a17570b0c0eb659e

FROM ${DOTNET_RUNTIME_IMAGE} AS dotnet

########################
# Runtime tools and the locked dependency manifest (shared by dev and bundle)
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS base
WORKDIR /src/projects/agents
COPY projects/agents/pyproject.toml projects/agents/uv.lock ./

########################
# Development: editable installs, the code is bind-mounted and reloaded
########################
FROM base AS dev
# libicu: the .NET runtime's globalization; libpq5: psycopg
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends libpq5 libicu76
COPY --from=dotnet /usr/share/dotnet /usr/local/dotnet
# Third-party packages first: only a pyproject.toml/uv.lock change reinstalls them
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/agents ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen

ENV DOTNET_ROOT=/usr/local/dotnet \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=DEBUG \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000

ENTRYPOINT ["uvicorn", "agents.main:app", "--reload", \
    "--reload-dir", "/src/projects/agents/agents", "--reload-dir", "/src/libs", "--reload-include", "*.py"]

########################
# Bundle: the locked runtime set, installed non-editable into /venv
########################
FROM base AS bundle
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/agents ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

########################
# Production
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpq5 libicu76 && \
    rm -rf /var/lib/apt/lists/*
COPY --from=dotnet /usr/share/dotnet /usr/local/dotnet
COPY --from=bundle /venv /venv

# uvicorn reads its settings from UVICORN_* (override any of them at run time)
ENV DOTNET_ROOT=/usr/local/dotnet \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000 \
    UVICORN_WORKERS=1 \
    UVICORN_PROXY_HEADERS=true \
    UVICORN_ACCESS_LOG=false \
    UVICORN_LOG_LEVEL=info

USER nemesis

ENTRYPOINT ["uvicorn", "agents.main:app"]
