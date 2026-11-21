BINARY_NAME=starbase

.PHONY: build run clean

build:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/$(BINARY_NAME) ./cmd/starbase

run:
	go run ./cmd/starbase -addr :8080

clean:
	rm -rf bin/
