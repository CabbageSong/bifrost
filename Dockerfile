# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /src

# Copy module definition
COPY go.mod ./

# Copy source code
COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build statically compiled binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/starbase ./cmd/starbase

# Final stage
FROM alpine:3.20

RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY --from=builder /out/starbase /app/starbase
RUN ln -s /app/starbase /app/dsh-signal-server

EXPOSE 10001
ENTRYPOINT ["/app/starbase"]
CMD ["-addr", ":10001"]
