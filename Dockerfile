# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.1-alpine AS builder
# go.mod pins the toolchain. The golang base image sets GOTOOLCHAIN=local,
# which turns a `go` directive newer than the image into a hard build
# failure instead of a download.
ENV GOTOOLCHAIN=auto

ARG VERSION="dev"
ARG GIT_COMMIT

ARG TARGETOS
ARG TARGETARCH

ENV GOOS=$TARGETOS \
    GOARCH=$TARGETARCH \
    GO111MODULE=on \
    CGO_ENABLED=0

ENV GOPROXY=https://proxy.golang.org,direct
RUN apk add --no-cache ca-certificates git && update-ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=gh_token \
    --mount=type=cache,target=/go/pkg/mod \
    if [ -s /run/secrets/gh_token ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/gh_token)@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    go mod download

COPY . /src

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /out/data /out/pubsub-conf && \
    go build -trimpath \
    -ldflags "-w -X server.serverVersion=${VERSION} -X server.gitCommit=${GIT_COMMIT}" \
    -o /out/pubsub .

FROM oci.hanzo.ai/hanzoai/os:static@sha256:0d8f6776f97603a6679597fab8bfd9325283011a80f27304b2129d1b26b9b555

LABEL org.opencontainers.image.title="Hanzo PubSub"
LABEL org.opencontainers.image.description="NATS-compatible pub/sub messaging — Hanzo PubSub"
LABEL org.opencontainers.image.vendor="Hanzo AI"
LABEL org.opencontainers.image.source="https://github.com/hanzoai/pubsub"

COPY --from=builder --chown=65532:65532 /out/data        /data
COPY --from=builder --chown=65532:65532 /out/pubsub-conf /pubsub/conf
COPY docker/nats-server.conf                             /pubsub/conf/server.conf
COPY --from=builder /out/pubsub                          /bin/pubsub

USER 65532:65532
EXPOSE 4222 8222 8223 9222 9223 9280

ENTRYPOINT ["/bin/pubsub"]
CMD ["-c", "/pubsub/conf/server.conf"]
