# syntax=docker/dockerfile:1
#
# Minimal multi-stage build for pc-server (the default) and, with --target cli,
# for the command-line pc. The server is configured ENTIRELY from a TOML file (no
# tunable flags); mount it read-only at /etc/pc/pc.toml. See docker-compose.yml
# for the volume/port wiring and the alignment notes with pc.toml.

# ---- pdfium stage ----
# Native PDF library (musl build) for the PDF reader: pinned release, checksum-verified.
# The download stages run on the build machine and fetch files for the target architecture.
FROM --platform=$BUILDPLATFORM alpine:3.24 AS pdfium
ARG TARGETARCH
# The PDFium version of go-pdfium in go.mod; keep in step with PDFIUM_VERSION in both CI files.
ARG PDFIUM_VERSION=7961
ARG PDFIUM_SHA256_AMD64=83b69500ba60f96ca4ad5458eb88ef9c8235b1ba1d57be6d69c9fc5e48cc3b4d
ARG PDFIUM_SHA256_ARM64=4ea5bdbdc8ad3734cc01e03f10f2f4f2281c1bf4722ff84377c92dda377df9a6
RUN case "${TARGETARCH}" in \
      amd64) arch=x64; sum="${PDFIUM_SHA256_AMD64}" ;; \
      arm64) arch=arm64; sum="${PDFIUM_SHA256_ARM64}" ;; \
      *) echo "no pdfium for ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    wget -qO /tmp/pdfium.tgz "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium%2F${PDFIUM_VERSION}/pdfium-linux-musl-${arch}.tgz" && \
    echo "${sum}  /tmp/pdfium.tgz" | sha256sum -c - && \
    mkdir -p /opt/pdfium && tar -xzof /tmp/pdfium.tgz -C /opt/pdfium && \
    printf 'Name: PDFium\nDescription: PDFium\nVersion: %s\nLibs: -L/usr/local/lib -lpdfium\nCflags: -I/usr/local/include\n' \
      "${PDFIUM_VERSION}" > /opt/pdfium/pdfium.pc

# ---- build stage ----
# Same Alpine version as all other stages: the programs link the C library (musl) of this system.
FROM golang:1.26.11-alpine3.24 AS build
WORKDIR /src

# C compiler and pkg-config for cgo; pdfium headers and library where pkg-config finds them.
RUN apk add --no-cache build-base pkgconf
COPY --from=pdfium /opt/pdfium/include /usr/local/include
COPY --from=pdfium /opt/pdfium/lib/libpdfium.so /usr/local/lib/libpdfium.so
COPY --from=pdfium /opt/pdfium/pdfium.pc /usr/local/lib/pkgconfig/pdfium.pc

# Module download layer (cached unless go.mod/go.sum change).
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# ---- server build stage ----
# Build a stripped binary that reads PDFs with native pdfium (build tag pdfium_native, cgo on).
FROM build AS server-build
ARG PC_VERSION=dev
RUN CGO_ENABLED=1 GOOS=linux go build -tags pdfium_native -trimpath \
    -ldflags="-s -w -X github.com/eawag-rdm/pc/config.version=${PC_VERSION}" \
    -o /out/pc-server ./cmd/pc-server

# ---- command-line build stage (only for --target cli) ----
FROM build AS cli-build
ARG PC_VERSION=dev
RUN CGO_ENABLED=1 GOOS=linux go build -tags pdfium_native -trimpath \
    -ldflags="-s -w -X github.com/eawag-rdm/pc/config.version=${PC_VERSION}" \
    -o /out/pc .

# ---- licence stage ----
# Licence texts of the Go modules compiled into each program; fails on a licence not on the allow list.
FROM build AS licenses
RUN --mount=type=cache,target=/root/.cache/go-build export CGO_ENABLED=1 GOFLAGS=-tags=pdfium_native && \
    scripts/go-licenses.sh /out/licenses/pc-server ./cmd/pc-server && \
    scripts/go-licenses.sh /out/licenses/pc .

# ---- native PDF test stage ----
# Not part of the image: CI builds it with --target native-pdf-test to test the
# native PDF reader on the image's own Alpine and pdfium before it publishes the
# image. PDF_TESTS narrows the tests (go test -run), e.g. for an emulated platform.
FROM build AS native-pdf-test
ARG PDF_TESTS=.
RUN adduser -D tester && chown -R tester /src
USER tester
# go test passes when the filter matches no test, so at least one passed test is required.
RUN set -o pipefail && \
    CGO_ENABLED=1 go vet -tags pdfium_native ./parsers/pdf/... && \
    CGO_ENABLED=1 go test -tags pdfium_native -count=1 -v -run "${PDF_TESTS}" ./parsers/pdf/... | tee /tmp/pdf-tests.txt && \
    grep -q -- '--- PASS' /tmp/pdf-tests.txt

# ---- betterleaks stage ----
# Secret-scanner binary for the IsFreeOfSecrets check: pinned release, checksum-verified.
FROM --platform=$BUILDPLATFORM alpine:3.24 AS betterleaks
ARG TARGETARCH
ARG BETTERLEAKS_VERSION=1.10.1
ARG BETTERLEAKS_SHA256_AMD64=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e
ARG BETTERLEAKS_SHA256_ARM64=62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf
RUN case "${TARGETARCH}" in \
      amd64) arch=x64; sum="${BETTERLEAKS_SHA256_AMD64}" ;; \
      arm64) arch=arm64; sum="${BETTERLEAKS_SHA256_ARM64}" ;; \
      *) echo "no betterleaks for ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    apk add --no-cache ca-certificates && \
    wget -qO /tmp/betterleaks.tar.gz "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_linux_${arch}.tar.gz" && \
    echo "${sum}  /tmp/betterleaks.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/betterleaks.tar.gz -C /usr/local/bin betterleaks && \
    mkdir -p /licenses/betterleaks && tar -xzof /tmp/betterleaks.tar.gz -C /licenses/betterleaks LICENSE

# ---- runtime base: what the server and the command-line image share ----
FROM alpine:3.24 AS runtime-base
# ca-certificates: pc and pc-server call the CKAN API over HTTPS.
RUN apk add --no-cache ca-certificates
# Native PDF library the programs are linked against, with its licences.
COPY --from=pdfium /opt/pdfium/lib/libpdfium.so /usr/local/lib/libpdfium.so
COPY --from=pdfium /opt/pdfium/LICENSE /opt/pdfium/licenses /usr/share/licenses/pdfium/
# Secret scanner used by the IsFreeOfSecrets check (its [[rule]] in pc.toml), with its licence.
COPY --from=betterleaks /usr/local/bin/betterleaks /usr/local/bin/betterleaks
COPY --from=betterleaks /licenses/betterleaks /usr/share/licenses/betterleaks/

# ---- command-line image (docker build --target cli) ----
# Runs as any user; the current folder is mounted at /data, so ./pc.toml is found.
FROM runtime-base AS cli
COPY --from=cli-build /out/pc /usr/local/bin/pc
COPY --from=licenses /out/licenses/pc /usr/share/licenses/pc/
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/pc"]

# ---- server runtime stage (the default target) ----
FROM runtime-base

# The non-root user is created with a configurable uid:gid (build args) so it can
# match the OWNER of the CKAN storage share - set these in docker-compose so the
# read-only mount is readable. They must not collide with an existing id in the
# base image (share-owner ids are typically > 1000, which is fine).
ARG PC_UID=503
ARG PC_GID=502

# busybox wget, already in alpine, is used by the compose healthcheck.
# /var/lib/pc: writable state dir for the optional result cache
# ([server] resultCacheDir). Mounted as a named volume in docker-compose to give
# it the right ownership; the result cache is cleared at every server start.
# Owned by the pc user because the container runs unprivileged.
RUN addgroup -g "${PC_GID}" pc && \
    adduser -D -u "${PC_UID}" -G pc pc && \
    mkdir -p /var/lib/pc && \
    chown pc:pc /var/lib/pc

COPY --from=server-build /out/pc-server /usr/local/bin/pc-server
COPY --from=licenses /out/licenses/pc-server /usr/share/licenses/pc-server/

# Runs unprivileged as the pc user built above. The listen address comes from
# [server] listenAddress in the TOML and must bind 0.0.0.0 (not 127.0.0.1) to be
# reachable from outside the container.
USER pc
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/pc-server", "-config", "/etc/pc/pc.toml"]
