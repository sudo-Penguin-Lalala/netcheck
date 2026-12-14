# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder

WORKDIR /build

RUN apk add --no-cache ca-certificates

RUN echo "netcheck:x:10001:10001:netcheck:/:/sbin/nologin" > /passwd.netcheck

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS TARGETARCH

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -mod=readonly -buildvcs=false \
    -ldflags="-s -w -buildid=" -o netcheck .

# Runtime stage
FROM scratch

LABEL org.opencontainers.image.title="NetCheck" \
      org.opencontainers.image.description="Self-hosted network diagnostic toolkit" \
      org.opencontainers.image.url="https://github.com/sudo-Penguin-Lalala/netcheck" \
      org.opencontainers.image.source="https://github.com/sudo-Penguin-Lalala/netcheck" \
      org.opencontainers.image.licenses="AGPL-3.0"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /passwd.netcheck /etc/passwd
COPY --from=builder /build/netcheck /netcheck

USER 10001

EXPOSE 7070

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/netcheck", "-healthcheck"]

ENTRYPOINT ["/netcheck"]
