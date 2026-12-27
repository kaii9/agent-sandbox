# syntax=docker/dockerfile:1.7

FROM golang:1.25-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY api/ api/
COPY cmd/control-plane/ cmd/control-plane/
COPY internal/ internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/control-plane ./cmd/control-plane

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/control-plane /usr/local/bin/control-plane

EXPOSE 8080 8090 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/control-plane"]
