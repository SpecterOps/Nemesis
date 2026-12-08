# Tesseract's language data for OCR in every language but English (which document-conversion has built in), kept out
# of the document-conversion image: deployments without OCR, or with English only, never pull it. Started only then
# (compose's ocr profile, Helm's initContainer), it copies the languages TIKA_OCR_LANGUAGES names, with English and
# Tesseract's configs, into the volume document-conversion reads them from (/ocr-languages, its TESSDATA_PREFIX).
# Debian's tesseract-ocr-all: the same (tessdata_fast 4.1.0) data as document-conversion's tesseract-ocr-eng.

FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tessdata
RUN apt-get update && \
    apt-get install -y --no-install-recommends tesseract-ocr-all && \
    cp -R /usr/share/tesseract-ocr/5/tessdata /tessdata && \
    chmod -R a+rX /tessdata

FROM busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS prod
COPY --from=tessdata /tessdata /opt/tessdata
COPY copy-languages.sh /usr/local/bin/copy-languages.sh
CMD ["/usr/local/bin/copy-languages.sh"]
