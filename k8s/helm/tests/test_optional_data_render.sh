#!/usr/bin/env bash
# Render-time checks for the optional data images (infra/docker/pii_model, infra/docker/ocr_languages): each pod gets
# its initContainer and volume only when the feature needs it. Requires helm and python3 with PyYAML.
# Run: ./k8s/helm/tests/test_optional_data_render.sh
set -euo pipefail

CHART="$(cd "$(dirname "${BASH_SOURCE[0]}")/../nemesis" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

render() { # render OUTFILE [helm args...]
  local out=$1
  shift
  helm template nemesis "$CHART" "$@" > "$out"
}
render "$TMP/default.yaml"
render "$TMP/pii.yaml" --set fileEnrichment.env.enablePiiDetection=true
render "$TMP/ocr-eng.yaml" --set documentConversion.env.tikaUseOcr=true
render "$TMP/ocr-deu.yaml" --set documentConversion.env.tikaUseOcr=true --set documentConversion.env.tikaOcrLanguages='eng+deu'
render "$TMP/deu-no-ocr.yaml" --set documentConversion.env.tikaOcrLanguages='eng deu'

python3 - "$TMP" <<'EOF'
import sys
from pathlib import Path

import yaml

tmp = Path(sys.argv[1])
failures = 0


def check(desc, cond):
    global failures
    print(("ok   - " if cond else "FAIL - ") + desc)
    failures += 0 if cond else 1


def pod(name, deployment):
    for d in yaml.safe_load_all((tmp / name).read_text()):
        if d and d["kind"] == "Deployment" and d["metadata"]["name"] == deployment:
            return d["spec"]["template"]["spec"]
    raise KeyError(deployment)


def wiring(spec, volume, app):
    """(initContainer image, the app's mount, the volume) for VOLUME, None where absent."""
    init = next((c for c in spec.get("initContainers", []) if c["name"] == volume), None)
    main = next(c for c in spec["containers"] if c["name"] == app)
    mount = next((m for m in main.get("volumeMounts", []) if m["name"] == volume), None)
    vol = next((v for v in spec.get("volumes", []) if v["name"] == volume), None)
    return init, mount, vol


init, mount, vol = wiring(pod("default.yaml", "file-enrichment"), "pii-model", "file-enrichment")
check("PII off: no pii-model initContainer, mount or volume", (init, mount, vol) == (None, None, None))
init, mount, vol = wiring(pod("pii.yaml", "file-enrichment"), "pii-model", "file-enrichment")
check("PII on: pii-model copies the model into an emptyDir file-enrichment reads at /models",
      init is not None and init["image"].endswith("/pii-model:latest")
      and init["volumeMounts"] == [{"name": "pii-model", "mountPath": "/models"}]
      and mount == {"name": "pii-model", "mountPath": "/models", "readOnly": True} and "emptyDir" in vol)

for name, desc in (("default.yaml", "OCR off"), ("ocr-eng.yaml", "OCR in English only"),
                   ("deu-no-ocr.yaml", "languages named but OCR off")):
    check(f"{desc}: no ocr-languages initContainer, mount or volume",
          wiring(pod(name, "document-conversion"), "ocr-languages", "document-conversion") == (None, None, None))
init, mount, vol = wiring(pod("ocr-deu.yaml", "document-conversion"), "ocr-languages", "document-conversion")
check("OCR in German: ocr-languages copies TIKA_OCR_LANGUAGES into an emptyDir read at /ocr-languages",
      init is not None and init["image"].endswith("/ocr-languages:latest")
      and {"name": "TIKA_OCR_LANGUAGES", "value": "eng+deu"} in init["env"]
      and mount == {"name": "ocr-languages", "mountPath": "/ocr-languages", "readOnly": True} and "emptyDir" in vol)

if failures:
    print(f"{failures} check(s) failed")
    sys.exit(1)
print("All checks passed")
EOF
