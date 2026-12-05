package main

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/p2p-web/p2p-web/internal/filesvc"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/rpc"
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

func TestResolveUploadURLPreventsSSRF(t *testing.T) {
	_, httpBase, err := deriveURLs("https://signal.example.com/")
	if err != nil {
		t.Fatalf("deriveURLs failed: %v", err)
	}

	got, err := resolveUploadURL(httpBase, "/_p2p/host/bundle")
	if err != nil || got != "https://signal.example.com/_p2p/host/bundle" {
		t.Fatalf("resolveUploadURL valid path got (%q, %v)", got, err)
	}

	for _, bad := range []string{
		"@127.0.0.1:8080/pwn",
		"//127.0.0.1:8080/pwn",
		"http://127.0.0.1:8080/pwn",
		".evil.com/pwn",
		"",
	} {
		if u, err := resolveUploadURL(httpBase, bad); err == nil {
			t.Fatalf("expected error for unsafe upload_url %q, got %q", bad, u)
		}
	}

	for _, badServer := range []string{
		"http://",
		"https://user:pass@signal.example.com",
		"https://signal.example.com?foo=1",
	} {
		if _, _, err := deriveURLs(badServer); err == nil {
			t.Fatalf("expected deriveURLs error for %q", badServer)
		}
	}
}

func TestBuildHostRPCRouterWithFileServiceAndAuth(t *testing.T) {
	shareDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(shareDir, "hello.txt"), []byte("world"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc, err := filesvc.New(shareDir)
	if err != nil {
		t.Fatal(err)
	}

	router := buildHostRPCRouter("host_abc", "admin", "s3cr3t", svc)
	sess := rpc.NewSession(rpc.SessionConfig{PeerID: "c_1", Router: router}, func(_ []byte) error { return nil })
	defer sess.Close()

	// 1. auth.status is public and reports auth_required=true, file_service=true.
	statusResp, err := router.Dispatch(context.Background(), sess, &rpc.Request{Method: "auth.status"})
	if err != nil {
		t.Fatalf("auth.status failed: %v", err)
	}
	statusBytes, _ := json.Marshal(statusResp.Data)
	var statusObj struct {
		AuthRequired bool `json:"auth_required"`
		FileService  bool `json:"file_service"`
	}
	_ = json.Unmarshal(statusBytes, &statusObj)
	if !statusObj.AuthRequired || !statusObj.FileService {
		t.Fatalf("unexpected auth.status: %+v", statusObj)
	}

	// 2. fs.list blocked before login.
	_, err = router.Dispatch(context.Background(), sess, &rpc.Request{
		Method: "fs.list",
		Params: json.RawMessage(`{"path":"/"}`),
	})
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != rpc.ErrCodeUnauthorized {
		t.Fatalf("expected UNAUTHORIZED before login, got %v", err)
	}

	// 3. auth.login succeeds and binds session token; fs.list then succeeds.
	loginResp, err := router.Dispatch(context.Background(), sess, &rpc.Request{
		Method: "auth.login",
		Params: json.RawMessage(`{"user":"admin","pass":"s3cr3t"}`),
	})
	if err != nil {
		t.Fatalf("auth.login failed: %v", err)
	}
	if sess.AuthToken() == "" || loginResp.Data == nil {
		t.Fatal("expected token issued and bound to session")
	}

	listResp, err := router.Dispatch(context.Background(), sess, &rpc.Request{
		Method: "fs.list",
		Params: json.RawMessage(`{"path":"/"}`),
	})
	if err != nil {
		t.Fatalf("authenticated fs.list failed: %v", err)
	}
	if listResp.Data == nil {
		t.Fatal("expected non-nil fs.list data")
	}

	// 4. Repeated failed logins trigger brute-force rate limit (TOO_MANY_REQUESTS).
	sess2 := rpc.NewSession(rpc.SessionConfig{PeerID: "c_2", Router: router}, func(_ []byte) error { return nil })
	defer sess2.Close()
	for i := 0; i < 5; i++ {
		_, failErr := router.Dispatch(context.Background(), sess2, &rpc.Request{
			Method: "auth.login",
			Params: json.RawMessage(`{"user":"admin","pass":"wrong"}`),
		})
		if !errors.As(failErr, &rpcErr) || rpcErr.Code != rpc.ErrCodeUnauthorized {
			t.Fatalf("attempt %d expected UNAUTHORIZED, got %v", i, failErr)
		}
	}
	_, lockedErr := router.Dispatch(context.Background(), sess2, &rpc.Request{
		Method: "auth.login",
		Params: json.RawMessage(`{"user":"admin","pass":"s3cr3t"}`),
	})
	if !errors.As(lockedErr, &rpcErr) || rpcErr.Code != rpc.ErrCodeTooManyRequests {
		t.Fatalf("expected TOO_MANY_REQUESTS lockout after 5 failures, got %v", lockedErr)
	}

	// 5. No-password router allows unauthenticated fs.list and reports auth_required=false.
	openRouter := buildHostRPCRouter("host_open", "admin", "", svc)
	openSess := rpc.NewSession(rpc.SessionConfig{PeerID: "c_open", Router: openRouter}, func(_ []byte) error { return nil })
	defer openSess.Close()
	openStatus, err := openRouter.Dispatch(context.Background(), openSess, &rpc.Request{Method: "auth.status"})
	if err != nil {
		t.Fatalf("open auth.status failed: %v", err)
	}
	openBytes, _ := json.Marshal(openStatus.Data)
	var openStatusObj struct {
		AuthRequired bool `json:"auth_required"`
	}
	_ = json.Unmarshal(openBytes, &openStatusObj)
	if openStatusObj.AuthRequired {
		t.Fatal("expected auth_required=false when password is empty")
	}
	if _, err := openRouter.Dispatch(context.Background(), openSess, &rpc.Request{
		Method: "fs.list",
		Params: json.RawMessage(`{"path":"/"}`),
	}); err != nil {
		t.Fatalf("expected unauthenticated fs.list to succeed when password is empty: %v", err)
	}

	// 6. Verify examples/file-browser packs cleanly as a self-contained static bundle.
	if _, _, err := bundle.PackDir(filepath.Join("..", "..", "examples", "file-browser")); err != nil {
		t.Fatalf("PackDir examples/file-browser failed: %v", err)
	}
}
