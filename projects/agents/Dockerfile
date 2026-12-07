ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
# The .NET runtime pythonnet's coreclr loads (dotnet_analyzer: ICSharpCode.Decompiler); ASP.NET Core isn't needed
ARG DOTNET_RUNTIME_IMAGE=mcr.microsoft.com/dotnet/runtime:11.0@sha256:a1e026747b5ad17a2fad8b22437a25aa52ad804a0343a151a17570b0c0eb659e

########################
# genai-toolbox, the chatbot's MCP server (github.com/googleapis/mcp-toolbox), built from the release's source: the
# project publishes no linux/arm64 binary, and its linux/amd64 one is ~340 MB. The tarball is checked against the
# pinned sha256 (that of the v1.18.0 tag, commit 24762d91), the Go modules against go.sum. Stripped (-s -w), without
# build paths (-trimpath); cgo stays on (the Oracle driver needs it), so the binary links Debian 13's glibc, which the
# python images share. Keep the binary name the chatbot runs.
########################
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS toolbox
ARG MCP_TOOLBOX_VERSION=1.18.0
ARG MCP_TOOLBOX_SHA256=538a77ecba470fad44835b60672642831fff1fc116fcf450649c619ed82d9e8c
ADD --checksum=sha256:${MCP_TOOLBOX_SHA256} \
    https://github.com/googleapis/mcp-toolbox/archive/refs/tags/v${MCP_TOOLBOX_VERSION}.tar.gz /tmp/mcp-toolbox.tar.gz
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir /tmp/mcp-toolbox && tar xzf /tmp/mcp-toolbox.tar.gz -C /tmp/mcp-toolbox --strip-components=1 && \
    cd /tmp/mcp-toolbox && \
    go build -trimpath -ldflags="-s -w" -o /out/genai-toolbox .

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
COPY --from=toolbox /out/genai-toolbox /usr/local/bin/genai-toolbox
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
COPY --from=toolbox /out/genai-toolbox /usr/local/bin/genai-toolbox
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
