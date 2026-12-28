FROM mirror.gcr.io/library/golang:bookworm AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o chaos-agent .

FROM mirror.gcr.io/library/debian:bookworm-slim
WORKDIR /app
# Install root CA certs for wss:// plus Linux network fault & BGP CLI tools
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iputils-ping iptables iproute2 docker.io && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/chaos-agent /app/config.yaml ./

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["test", "-f", "/app/chaos-agent"]

CMD ["./chaos-agent"]
