FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends libvectorscan-dev pkg-config patch && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY projects/titus_scanner/go.mod projects/titus_scanner/go.sum* ./
RUN go mod download
COPY projects/titus_scanner/ .
# Patch the Titus module (patches/README.md) and build against the patched copy via go.work
RUN ./patches/apply.sh && CGO_ENABLED=1 go build -tags vectorscan -o /titus-scanner ./cmd/titus-scanner/

FROM builder AS dev
ENV LOG_LEVEL=debug
CMD ["/titus-scanner"]

FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS prod
# git: the scanner checks git repositories (in a temp dir, as the titus user)
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates git libvectorscan5 && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --create-home --uid 1000 titus
COPY --from=builder /titus-scanner /usr/local/bin/titus-scanner
USER titus

ENV LOG_LEVEL=info
CMD ["titus-scanner"]
