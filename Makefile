BINARY_NAME=dsh-signal-server

.PHONY: build run clean docker

build:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/$(BINARY_NAME) ./cmd/dsh-signal-server

run:
	go run ./cmd/dsh-signal-server -addr :8080

clean:
	rm -rf bin/
