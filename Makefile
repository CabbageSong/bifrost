BINARY_NAME=bifrost

.PHONY: build test run clean

build:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/$(BINARY_NAME) ./cmd/bifrost

test:
	go test -v ./...

run:
	go run ./cmd/bifrost -addr :10000

clean:
	rm -rf bin/
