# syntax=docker/dockerfile:1.7

FROM golang:1.25-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY api/ api/
COPY cmd/sandbox-node/ cmd/sandbox-node/
COPY internal/ internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/sandbox-node ./cmd/sandbox-node

# sandbox-node communicates with Docker Engine over /var/run/docker.sock using
# pure Go stdlib HTTP (zero CLI/CGO dependencies). When deploying as a DaemonSet,
# grant docker socket access via pod securityContext supplementalGroups (docker GID).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/sandbox-node /usr/local/bin/sandbox-node

EXPOSE 8091 9091
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sandbox-node"]
