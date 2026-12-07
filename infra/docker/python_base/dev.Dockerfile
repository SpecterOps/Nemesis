# The development and build image for the python projects: python, uv and a few debugging tools.
# Each service's dev and bundle stages start from it.
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    apt-get update && \
    apt-get install --no-install-suggests --no-install-recommends --yes \
    wget curl procps net-tools htop jq iputils-ping git

COPY --from=ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb /uv /uvx /bin/

# The venv lives at /venv, outside the source tree that dev containers bind-mount, so a rebuilt image's venv is never
# hidden by a volume left from the previous container. The prod image copies it as is.
ENV UV_PROJECT_ENVIRONMENT=/venv \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    # A cross-architecture build (QEMU) compiles pymupdf's 20 MB mupdf.py for minutes; uv's default cut-off is 60 s
    UV_COMPILE_BYTECODE_TIMEOUT=900 \
    PATH=/venv/bin:$PATH

WORKDIR /src
