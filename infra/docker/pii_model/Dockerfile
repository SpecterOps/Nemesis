# PII detection's spaCy model (en_core_web_lg, ~430 MB), kept out of the file-enrichment image: deployments with
# ENABLE_PII_DETECTION=false never pull it. Started only then (compose's pii profile, Helm's initContainer), it copies the
# model into the volume file-enrichment reads it from (/models), unless that version is there already.
# The model's version must suit the spacy version in libs/file_enrichment_modules' lock
# (`python -m spacy info en_core_web_lg --url` names the matching release).

FROM busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS model
ARG MODEL_VERSION=3.8.0
# The release wheel's sha256 (github.com/explosion/spacy-models, en_core_web_lg-3.8.0)
ARG MODEL_SHA256=293e9547a655b25499198ab15a525b05b9407a75f10255e405e8c3854329ab63
ADD --checksum=sha256:${MODEL_SHA256} \
    https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-${MODEL_VERSION}/en_core_web_lg-${MODEL_VERSION}-py3-none-any.whl \
    /tmp/model.whl
# The wheel holds the model directory spacy.load() takes, at en_core_web_lg/en_core_web_lg-<version>
RUN mkdir /tmp/wheel && unzip -q /tmp/model.whl -d /tmp/wheel && \
    mv /tmp/wheel/en_core_web_lg/en_core_web_lg-${MODEL_VERSION} /en_core_web_lg && \
    chmod -R a+rX /en_core_web_lg

FROM busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS prod
ARG MODEL_VERSION=3.8.0
ENV MODEL_VERSION=${MODEL_VERSION}
COPY --from=model /en_core_web_lg /opt/pii-model/en_core_web_lg
CMD ["sh", "-ec", "\
    if [ \"$(cat /models/.version 2>/dev/null)\" = \"en_core_web_lg-$MODEL_VERSION\" ]; then \
        echo \"PII model en_core_web_lg-$MODEL_VERSION is in place\"; exit 0; fi; \
    rm -rf /models/en_core_web_lg /models/.version; \
    cp -R /opt/pii-model/en_core_web_lg /models/; \
    echo \"en_core_web_lg-$MODEL_VERSION\" > /models/.version; \
    echo \"PII model en_core_web_lg-$MODEL_VERSION copied\""]
