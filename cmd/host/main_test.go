package main

import (
	"context"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/server"
)

func TestHostLoopAutoReconnectsOnDisconnect(t *testing.T) {
	privKey, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&privKey.PublicKey)

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<h1>Hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	zipBytes, bundleSHA, err := bundle.PackDir(webDir)
	if err != nil {
		t.Fatal(err)
	}

	rooms, err := room.NewManager(map[string]string{"demo": hostID})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bundle.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Config{
		BaseDomain: "example.com",
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)

	ts := httptest.NewServer(srv)
	defer ts.Close()

	wsBase, httpBase, err := deriveURLs(ts.URL)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var regCount atomic.Int32
	regCh := make(chan int32, 4)

	loopDone := make(chan error, 1)
	go func() {
		loopDone <- runHostLoop(ctx, hostLoopConfig{
			privKey:        privKey,
			hostID:         hostID,
			wsBase:         wsBase,
			httpBase:       httpBase,
			zipBytes:       zipBytes,
			bundleSHA:      bundleSHA,
			initialBackoff: 15 * time.Millisecond,
			maxBackoff:     50 * time.Millisecond,
			logger:         log.New(io.Discard, "", 0),
			onRegistered: func(_ string) {
				n := regCount.Add(1)
				regCh <- n
			},
		})
	}()

	select {
	case <-regCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial host registration")
	}

	// Simulate abrupt disconnect by displacing the active host session on server.
	rooms.ActivateRoom("demo", hostID, bundleSHA, nil)

	select {
	case n := <-regCh:
		if n < 2 {
			t.Fatalf("expected second registration, got %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for automatic host reconnection")
	}

	cancel()
	select {
	case err := <-loopDone:
		if err != nil {
			t.Fatalf("expected clean exit on context cancel, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runHostLoop did not exit after cancel")
	}
}
