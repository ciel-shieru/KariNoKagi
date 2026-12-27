# syntax=docker/dockerfile:1

# Multi-stage rootless container build for KariNoKagi.
# Base images are pinned to verified multi-arch OCI image index digests (linux/amd64, linux/arm64).
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS builder

ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd/ ./cmd/
COPY api/ ./api/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/karinokagi ./cmd/karinokagi

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="KariNoKagi" \
      org.opencontainers.image.description="Just-In-Time Kubernetes NetworkPolicy controller and MCP server for airgapped AI agents" \
      org.opencontainers.image.source="https://github.com/ciel-shieru/KariNoKagi" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder --chown=65532:65532 /out/karinokagi /karinokagi

USER 65532:65532

EXPOSE 8080 8081 8082 8443 8444

ENTRYPOINT ["/karinokagi"]
