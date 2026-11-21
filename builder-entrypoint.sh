#!/bin/bash
set -euo pipefail

# If arguments were provided to docker/podman run, execute them directly
if [ "$#" -gt 0 ]; then
    exec "$@"
fi

echo "============================================================"
echo " Starting AMD64 Cross-Compilation for dsh-webrtc-server     "
echo " Target: Linux x86_64 (AMD64)                               "
echo " Host Arch: $(uname -m)                                     "
echo "============================================================"

# Locate source directory
SRC_DIR="/workspace"
if [ ! -f "$SRC_DIR/go.mod" ]; then
    if [ -f "$SRC_DIR/dsh-webrtc-server/go.mod" ]; then
        SRC_DIR="$SRC_DIR/dsh-webrtc-server"
    else
        # Try to find go.mod in /workspace subdirectories
        FOUND_MOD=$(find /workspace -maxdepth 2 -name "go.mod" | head -n 1)
        if [ -n "$FOUND_MOD" ]; then
            SRC_DIR=$(dirname "$FOUND_MOD")
        else
            echo "Error: Cannot find go.mod in /workspace or its subdirectories."
            echo "Please mount the dsh-webrtc-server source code directory to /workspace, e.g.:"
            echo "  podman run --rm -v /path/to/dsh-webrtc-server:/workspace:z dsh-webrtc-server-builder"
            exit 1
        fi
    fi
fi

cd "$SRC_DIR"
echo "Working directory: $(pwd)"
echo "Module name: $(go list -m 2>/dev/null || cat go.mod | grep module)"

# Configure cross-compilation environment
export GOOS=linux
export GOARCH=amd64
export CC=x86_64-linux-gnu-gcc
export CXX=x86_64-linux-gnu-g++
export CGO_ENABLED=${CGO_ENABLED:-0}

echo "Cross-compiling with GOOS=${GOOS} GOARCH=${GOARCH} CGO_ENABLED=${CGO_ENABLED} CC=${CC}"

# Prepare output directories
mkdir -p bin/release bin/debug

# 1. Build Release Version
echo "------------------------------------------------------------"
echo ">>> Building Release binary (optimized, stripped)..."
go build -trimpath -ldflags="-s -w" -o bin/release/starbase ./cmd/starbase
cp -f bin/release/starbase bin/starbase
cp -f bin/release/starbase bin/starbase-linux-amd64
# Backward compatibility aliases
cp -f bin/release/starbase bin/release/dsh-signal-server
cp -f bin/release/starbase bin/dsh-signal-server
cp -f bin/release/starbase bin/dsh-signal-server-linux-amd64

# 2. Build Debug Version
echo "------------------------------------------------------------"
echo ">>> Building Debug binary (symbols & DWARF preserved, -N -l)..."
go build -gcflags="all=-N -l" -o bin/debug/starbase ./cmd/starbase
cp -f bin/debug/starbase bin/starbase-debug
cp -f bin/debug/starbase bin/starbase-linux-amd64-debug
# Backward compatibility aliases
cp -f bin/debug/starbase bin/debug/dsh-signal-server
cp -f bin/debug/starbase bin/dsh-signal-server-debug
cp -f bin/debug/starbase bin/dsh-signal-server-linux-amd64-debug

echo "============================================================"
echo " Compilation Complete! Generated AMD64 Binaries:"
echo "============================================================"
ls -lh bin/release/starbase bin/debug/starbase bin/starbase bin/starbase-debug

echo "------------------------------------------------------------"
echo " File Architecture Inspection:"
file bin/release/dsh-signal-server
file bin/debug/dsh-signal-server

echo "============================================================"
echo " Output files are ready in: ${SRC_DIR}/bin"
echo "   - Release: bin/release/dsh-signal-server (and bin/dsh-signal-server)"
echo "   - Debug:   bin/debug/dsh-signal-server   (and bin/dsh-signal-server-debug)"
echo "============================================================"
