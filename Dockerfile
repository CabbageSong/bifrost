FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/dsh-signal-server ./cmd/dsh-signal-server

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/dsh-signal-server /app/dsh-signal-server
EXPOSE 8080
ENTRYPOINT ["/app/dsh-signal-server"]
CMD ["-addr", ":8080"]
