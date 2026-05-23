# syntax=docker/dockerfile:1.7
#
# Builds both the expose-server and expose binaries from this Go module and
# packages them into a small Alpine runtime. Default entrypoint is the
# server; running the client is `docker run --entrypoint expose <image> ...`.
#
# Build (from this directory):
#   docker build -t expose-server .
#   docker build -t expose-server --build-arg VERSION=v1.2.3 .
#
# Run:
#   docker run --rm -p 8080:8080 -v expose-data:/data expose-server \
#       -hostname=tunnel.example.com -validate-tokens

ARG GO_VERSION=1.25

FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src

# Resolve modules first so subsequent rebuilds only re-run on source changes.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64

# CGO is disabled so the binary is fully static — modernc.org/sqlite is
# pure Go, so no libsqlite/libc linking is required. Trimpath strips local
# build paths from panic traces; -s -w drops the symbol/debug tables for a
# smaller image.
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" \
        -o /out/expose-server ./cmd/expose-server && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" \
        -o /out/expose ./cmd/expose

# ---- runtime ----

FROM alpine:3.20

# ca-certificates so OIDC discovery against an HTTPS issuer works out of
# the box; tini provides PID 1 signal handling for SIGTERM-driven shutdowns.
RUN apk add --no-cache ca-certificates tini && \
    addgroup -S expose && \
    adduser -S -G expose expose && \
    mkdir -p /data && \
    chown -R expose:expose /data

COPY --from=build /out/expose-server /usr/local/bin/expose-server
COPY --from=build /out/expose         /usr/local/bin/expose

USER expose
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/expose-server"]
CMD ["-addr=:8080", "-hostname=localhost", "-db=/data/expose-server.db"]
