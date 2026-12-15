ARG PYTHON_BASE_DEV_IMAGE=nemesis-python-base-dev
ARG PYTHON_BASE_PROD_IMAGE=nemesis-python-base-prod
# Minimum openjdk-21-jre-headless version allowed in the image. Builds fail below this.
# 21.0.13.1+2-1~deb13u1 fixes Java4Shell (CVE-2026-114938) on Debian 13.
ARG MIN_OPENJDK_VERSION="21.0.13.1+2-1~deb13u1"
# What the service runs with, in dev and prod: the JRE for Tika Pipes workers, Tesseract (with English;
# the other OCR languages come from infra/docker/ocr_languages) and ImageMagick for OCR
# (infra/tika/tika-config-tesseract.json), binutils for strings, libpq5 for psycopg
ARG RUNTIME_PACKAGES="openjdk-21-jre-headless tesseract-ocr tesseract-ocr-eng imagemagick binutils libpq5"

########################
# Tika 4 ships tika-app as a zip (thin launcher jar + lib/). Pin the SHA-512 published with the release.
# Try the CDN first and fall back to the archive when the release leaves the CDN.
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS tika
ARG TIKA_VERSION="4.3.0"
ARG TIKA_SHA512="f5a54606a384f9658c33227630e7daa40589cfc74d852749c726a8bfbbcf6bb6566f4cb77880c1697b7e0eed3f1d5fa510bb1ffc9249793282b8239513036a61"
RUN (wget -q https://dlcdn.apache.org/tika/${TIKA_VERSION}/tika-app-${TIKA_VERSION}.zip -O /tmp/tika.zip || \
     wget -q https://archive.apache.org/dist/tika/${TIKA_VERSION}/tika-app-${TIKA_VERSION}.zip -O /tmp/tika.zip) && \
    echo "${TIKA_SHA512}  /tmp/tika.zip" | sha512sum -c - && \
    python3 -m zipfile -e /tmp/tika.zip /opt/tika && \
    rm /tmp/tika.zip

########################
# Locked dependency manifest (shared by dev and bundle)
########################
FROM ${PYTHON_BASE_DEV_IMAGE} AS base
WORKDIR /src/projects/document_conversion
COPY projects/document_conversion/pyproject.toml projects/document_conversion/uv.lock ./

########################
# Development: editable installs, the code is bind-mounted and reloaded
########################
FROM base AS dev
ARG RUNTIME_PACKAGES
ARG MIN_OPENJDK_VERSION
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends ${RUNTIME_PACKAGES} && \
    JDK_VERSION="$(dpkg-query -W -f='${Version}' openjdk-21-jre-headless)" && \
    { dpkg --compare-versions "${JDK_VERSION}" ge "${MIN_OPENJDK_VERSION}" || \
        { echo "ERROR: openjdk-21-jre-headless ${JDK_VERSION} < ${MIN_OPENJDK_VERSION} (CVE-2026-114938)"; exit 1; }; } && \
    # One JAVA_HOME for every architecture (the JRE's directory is named after it)
    ln -s "java-21-openjdk-$(dpkg --print-architecture)" /usr/lib/jvm/java-21
COPY --from=tika /opt/tika/lib /opt/tika/lib
# Third-party packages first: only a pyproject.toml/uv.lock change reinstalls them
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/document_conversion ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen

ENV JAVA_HOME=/usr/lib/jvm/java-21 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LOG_LEVEL=DEBUG \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000

ENTRYPOINT ["uvicorn", "document_conversion.main:app", "--reload", \
    "--reload-dir", "/src/projects/document_conversion/document_conversion", "--reload-dir", "/src/libs", \
    "--reload-include", "*.py"]

########################
# Bundle: the locked runtime set, installed non-editable into /venv
########################
FROM base AS bundle
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --no-install-project --no-install-local
COPY libs /src/libs
COPY projects/document_conversion ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

########################
# Production
########################
FROM ${PYTHON_BASE_PROD_IMAGE} AS prod
ARG RUNTIME_PACKAGES
ARG MIN_OPENJDK_VERSION
RUN apt-get update && \
    apt-get install -y --no-install-recommends ${RUNTIME_PACKAGES} && \
    JDK_VERSION="$(dpkg-query -W -f='${Version}' openjdk-21-jre-headless)" && \
    { dpkg --compare-versions "${JDK_VERSION}" ge "${MIN_OPENJDK_VERSION}" || \
        { echo "ERROR: openjdk-21-jre-headless ${JDK_VERSION} < ${MIN_OPENJDK_VERSION} (CVE-2026-114938)"; exit 1; }; } && \
    ln -s "java-21-openjdk-$(dpkg --print-architecture)" /usr/lib/jvm/java-21 && \
    rm -rf /var/lib/apt/lists/*
COPY --from=tika /opt/tika/lib /opt/tika/lib
COPY --from=bundle /venv /venv

# uvicorn reads its settings from UVICORN_* (override any of them at run time)
ENV JAVA_HOME=/usr/lib/jvm/java-21 \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000 \
    UVICORN_WORKERS=1 \
    UVICORN_PROXY_HEADERS=true \
    UVICORN_ACCESS_LOG=false \
    UVICORN_LOG_LEVEL=info

USER nemesis

ENTRYPOINT ["uvicorn", "document_conversion.main:app"]
