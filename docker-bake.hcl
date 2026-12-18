# The published images, for `docker buildx bake` (CI: .github/workflows/docker-build.yml).
# The python services get the python base images as build contexts, built from the same commit: no separately
# published base image to drift from. Local builds use the compose files instead (compose.prod.build.yaml), which
# wire the same contexts.
#   docker buildx bake -f docker-bake.hcl web-api --set web-api.tags=nemesis-web-api --load
#   docker buildx bake -f docker-bake.hcl --print     # the whole definition
# Name the file: without -f, bake also reads compose.yaml. CI's tags and labels come from docker/metadata-action.

# tools/generate-version.sh output for the frontend (empty: a placeholder version.json)
variable "VERSION_JSON" {
  default = ""
}

group "default" {
  targets = ["agents", "alerting", "archive-worker", "cli", "decompiler-service", "document-conversion",
  "dotnet-service", "file-enrichment", "folder-watcher", "frontend", "housekeeping", "ocr-languages", "pii-model",
  "titus-scanner", "web-api"]
}

# CI's docker/metadata-action fills this in with the tags and labels (its bake file); empty locally
target "docker-metadata-action" {}

target "python-base-dev" {
  context    = "infra/docker/python_base"
  dockerfile = "dev.Dockerfile"
}

target "python-base-prod" {
  context    = "infra/docker/python_base"
  dockerfile = "prod.Dockerfile"
}

target "_prod" {
  inherits = ["docker-metadata-action"]
  context  = "."
  target   = "prod"
}

target "_python" {
  inherits = ["_prod"]
  contexts = {
    nemesis-python-base-dev  = "target:python-base-dev"
    nemesis-python-base-prod = "target:python-base-prod"
  }
}

target "agents" {
  inherits   = ["_python"]
  dockerfile = "projects/agents/Dockerfile"
}

target "alerting" {
  inherits   = ["_python"]
  dockerfile = "projects/alerting/Dockerfile"
}

target "archive-worker" {
  inherits   = ["_python"]
  dockerfile = "projects/archive_worker/Dockerfile"
}

target "folder-watcher" {
  inherits   = ["_python"]
  dockerfile = "projects/folder_watcher/Dockerfile"
}

target "cli" {
  inherits   = ["_python"]
  dockerfile = "projects/cli/Dockerfile"
}

target "decompiler-service" {
  inherits   = ["_python"]
  dockerfile = "projects/decompiler_service/Dockerfile"
}

target "document-conversion" {
  inherits   = ["_python"]
  dockerfile = "projects/document_conversion/Dockerfile"
}

target "file-enrichment" {
  inherits   = ["_python"]
  dockerfile = "projects/file_enrichment/Dockerfile"
}

target "housekeeping" {
  inherits   = ["_python"]
  dockerfile = "projects/housekeeping/Dockerfile"
}

target "web-api" {
  inherits   = ["_python"]
  dockerfile = "projects/web_api/Dockerfile"
}

target "dotnet-service" {
  inherits   = ["_prod"]
  dockerfile = "projects/dotnet_service/Dockerfile"
}

target "titus-scanner" {
  inherits   = ["_prod"]
  dockerfile = "projects/titus_scanner/Dockerfile"
}

target "frontend" {
  inherits   = ["_prod"]
  context    = "projects/frontend"
  dockerfile = "Dockerfile"
  args       = { VERSION_JSON = VERSION_JSON }
}

# PII detection's spaCy model, copied into file-enrichment's volume when PII detection is on
target "pii-model" {
  inherits = ["_prod"]
  context  = "infra/docker/pii_model"
}

# Tesseract's data for the OCR languages other than English, copied into document-conversion's volume when needed
target "ocr-languages" {
  inherits = ["_prod"]
  context  = "infra/docker/ocr_languages"
}
