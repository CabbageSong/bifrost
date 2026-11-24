# Build stage: compile static Go binary targeting linux/amd64 (microarchitecture v2)
FROM golang:1.22-alpine AS builder

WORKDIR /src

# Copy module definition and Go source code
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build statically compiled binary with x86_64 (v2 optimization)
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 go build -ldflags="-s -w" -o /out/starbase ./cmd/starbase

# Final stage: minimal scratch runtime
FROM scratch

# Copy CA root certificates from builder
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy statically linked binary
COPY --from=builder /out/starbase /starbase

EXPOSE 10001
ENTRYPOINT ["/starbase"]
CMD ["--help"]
