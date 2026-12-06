# syntax=docker/dockerfile:1
FROM golang:1.25-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=1.0.0
ARG COMMIT=docker

RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/monis-server \
    ./cmd/monis-server && \
    install -d -m 0700 -o 65532 -g 65532 /out/state

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="monis-server" \
      org.opencontainers.image.description="Open-source self-hosted P2P signaling and STUN server for Monis" \
      org.opencontainers.image.source="https://github.com/monislabs/coordinator" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/monis-server /usr/local/bin/monis-server
COPY --from=builder /out/monis-server /usr/local/bin/monis-coordinator
COPY --from=builder --chown=65532:65532 /out/state /var/lib/monis-coordinator

USER 65532:65532
EXPOSE 8443/tcp 3478/udp
VOLUME ["/var/lib/monis-coordinator"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/monis-server", "healthcheck", "--url", "https://127.0.0.1:8443/healthz", "--insecure-tls"]

ENTRYPOINT ["/usr/local/bin/monis-server"]
CMD ["serve", "--state-dir", "/var/lib/monis-coordinator"]
