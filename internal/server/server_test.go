package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/ws"
)

func TestPhase1EndToEnd(t *testing.T) {
	// 1. Prepare Host key and static web directory.
	hostKey, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	indexHTML := "<!doctype html><html><body>P2P Demo</body></html>"
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte(indexHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "app.js"), []byte("window.ok=true;"), 0o644); err != nil {
		t.Fatal(err)
	}

	zipBytes, bundleSHA, err := bundle.PackDir(webDir)
	if err != nil {
		t.Fatalf("PackDir failed: %v", err)
	}

	// 2. Start Server.
	rooms, err := room.NewManager(map[string]string{"demo": hostID})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bundle.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{
		BaseDomain: "example.com",
		ICEServers: []protocol.ICEServer{{URLs: []string{"stun:stun.l.google.com:19302"}}},
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 3. Before host registers, room should return 503.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.Host = "demo.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when room offline, got %d", resp.StatusCode)
	}

	// 4. Host connects and registers (first time -> cache miss -> UPLOAD_REQUIRED).
	hostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatalf("host dial failed: %v", err)
	}
	defer hostConn.Close()

	now := time.Now().Unix()
	sig, err := auth.SignRegistration(hostKey, bundleSHA, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := hostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	}); err != nil {
		t.Fatal(err)
	}

	var reply protocol.Message
	if err := hostConn.ReadJSON(&reply); err != nil {
		t.Fatalf("read upload_required failed: %v", err)
	}
	if reply.Type != protocol.TypeUploadRequired || reply.UploadToken == "" {
		t.Fatalf("expected upload_required, got %+v", reply)
	}

	// 5. Host uploads zip bundle using one-time upload token.
	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+reply.UploadURL, bytes.NewReader(zipBytes))
	upReq.Header.Set("X-Upload-Token", reply.UploadToken)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatalf("bundle upload request failed: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on upload, got %d", upResp.StatusCode)
	}

	var regMsg protocol.Message
	if err := hostConn.ReadJSON(&regMsg); err != nil {
		t.Fatalf("read registered failed: %v", err)
	}
	if regMsg.Type != protocol.TypeRegistered || regMsg.RoomID != "demo" {
		t.Fatalf("expected registered for demo, got %+v", regMsg)
	}

	// 6. Verify static serving, SPA fallback, and 404 for missing static asset.
	noRedirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	assertGET := func(path string, wantStatus int, wantBody string) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		r.Host = "demo.example.com"
		res, err := noRedirectClient.Do(r)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != wantStatus {
			t.Fatalf("GET %s status=%d, want %d (body=%q)", path, res.StatusCode, wantStatus, string(body))
		}
		if wantBody != "" && string(body) != wantBody {
			t.Fatalf("GET %s body=%q, want %q", path, string(body), wantBody)
		}
	}

	assertGET("/", http.StatusOK, indexHTML)
	assertGET("/index.html", http.StatusOK, indexHTML)
	assertGET("/app.js", http.StatusOK, "window.ok=true;")
	assertGET("/settings/profile", http.StatusOK, indexHTML) // SPA fallback
	assertGET("/missing.js", http.StatusNotFound, "")        // Static asset 404

	// 7. Verify Client <-> Server <-> Host signaling relay.
	clientHeaders := http.Header{"Host": []string{"demo.example.com"}}
	clientConn, err := ws.Dial(context.Background(), wsBase+PathClientSignal, clientHeaders)
	if err != nil {
		t.Fatalf("client signal dial failed: %v", err)
	}
	defer clientConn.Close()

	var readyMsg protocol.Message
	if err := clientConn.ReadJSON(&readyMsg); err != nil {
		t.Fatalf("read ready failed: %v", err)
	}
	if readyMsg.Type != protocol.TypeReady || readyMsg.ClientID == "" {
		t.Fatalf("unexpected ready message: %+v", readyMsg)
	}

	// Client sends OFFER -> Host receives OFFER with client_id.
	if err := clientConn.WriteJSON(protocol.Message{
		Type: protocol.TypeOffer,
		SDP:  "v=0-offer",
	}); err != nil {
		t.Fatal(err)
	}

	var hostGot protocol.Message
	if err := hostConn.ReadJSON(&hostGot); err != nil {
		t.Fatalf("host read offer failed: %v", err)
	}
	if hostGot.Type != protocol.TypeOffer || hostGot.ClientID != readyMsg.ClientID || hostGot.SDP != "v=0-offer" {
		t.Fatalf("host got unexpected offer: %+v", hostGot)
	}

	// Host replies ANSWER + ICE candidate -> Client receives them.
	if err := hostConn.WriteJSON(protocol.Message{
		Type:     protocol.TypeAnswer,
		ClientID: hostGot.ClientID,
		SDP:      "v=0-answer",
	}); err != nil {
		t.Fatal(err)
	}
	if err := hostConn.WriteJSON(protocol.Message{
		Type:      protocol.TypeICECandidate,
		ClientID:  hostGot.ClientID,
		Candidate: json.RawMessage(`{"candidate":"candidate:1"}`),
	}); err != nil {
		t.Fatal(err)
	}

	var clientGotAnswer protocol.Message
	if err := clientConn.ReadJSON(&clientGotAnswer); err != nil {
		t.Fatal(err)
	}
	if clientGotAnswer.Type != protocol.TypeAnswer || clientGotAnswer.SDP != "v=0-answer" {
		t.Fatalf("client got unexpected answer: %+v", clientGotAnswer)
	}

	var clientGotICE protocol.Message
	if err := clientConn.ReadJSON(&clientGotICE); err != nil {
		t.Fatal(err)
	}
	if clientGotICE.Type != protocol.TypeICECandidate {
		t.Fatalf("client got unexpected ice: %+v", clientGotICE)
	}

	// 8. Re-register with same SHA-256 -> must hit cache directly without UPLOAD_REQUIRED.
	hostConn2, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn2.Close()

	now2 := time.Now().Unix()
	sig2, err := auth.SignRegistration(hostKey, bundleSHA, now2)
	if err != nil {
		t.Fatal(err)
	}
	if err := hostConn2.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now2,
		Signature:    sig2,
	}); err != nil {
		t.Fatal(err)
	}

	var hitMsg protocol.Message
	if err := hostConn2.ReadJSON(&hitMsg); err != nil {
		t.Fatal(err)
	}
	if hitMsg.Type != protocol.TypeRegistered || hitMsg.RoomID != "demo" {
		t.Fatalf("expected immediate registered on cache hit, got %+v", hitMsg)
	}
}

func TestKeepaliveKeepsHealthyHostAndEvictsDeadHost(t *testing.T) {
	hostKey, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("ok"), 0o644); err != nil {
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
	if err := store.Put(bundleSHA, bytes.NewReader(zipBytes)); err != nil {
		t.Fatal(err)
	}

	srv := New(Config{
		BaseDomain:   "example.com",
		PingInterval: 20 * time.Millisecond,
		PongTimeout:  70 * time.Millisecond,
		WriteTimeout: 50 * time.Millisecond,
		Logger:       log.New(io.Discard, "", 0),
	}, rooms, store)

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	hostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn.Close()

	now := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, bundleSHA, now)
	_ = hostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	})

	var reg protocol.Message
	if err := hostConn.ReadJSON(&reg); err != nil || reg.Type != protocol.TypeRegistered {
		t.Fatalf("expected registered, got %+v (err=%v)", reg, err)
	}

	// Start a reader loop on hostConn so it automatically responds to Server Pings with Pongs.
	stopRead := make(chan struct{})
	go func() {
		for {
			var m protocol.Message
			if err := hostConn.ReadJSON(&m); err != nil {
				close(stopRead)
				return
			}
		}
	}()

	// Wait > 2x PongTimeout: room must stay online because host replies to Pings.
	time.Sleep(160 * time.Millisecond)
	if _, err := rooms.GetBundleSHA("demo"); err != nil {
		t.Fatalf("healthy host was unexpectedly evicted: %v", err)
	}

	// Now connect a second host that stops reading (never replies Pong) -> must be evicted.
	deadHost, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deadHost.Close()

	now2 := time.Now().Unix()
	sig2, _ := auth.SignRegistration(hostKey, bundleSHA, now2)
	_ = deadHost.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now2,
		Signature:    sig2,
	})
	var reg2 protocol.Message
	if err := deadHost.ReadJSON(&reg2); err != nil || reg2.Type != protocol.TypeRegistered {
		t.Fatalf("expected registered for deadHost, got %+v (err=%v)", reg2, err)
	}
	<-stopRead // Previous host was displaced.

	// Do NOT read from deadHost; wait for PongTimeout to expire.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := rooms.GetBundleSHA("demo"); err != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("silent dead host was not evicted after PongTimeout")
}

func TestDisconnectedHostBeforeUploadDoesNotLeaveZombieRoom(t *testing.T) {
	hostKey, _ := auth.GenerateKey()
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("zombie-check"), 0o644)
	zipBytes, bundleSHA, _ := bundle.PackDir(webDir)

	rooms, _ := room.NewManager(map[string]string{"demo": hostID})
	store, _ := bundle.NewStore(t.TempDir())
	srv := New(Config{
		BaseDomain: "example.com",
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)

	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	hostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, bundleSHA, now)
	_ = hostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	})

	var reply protocol.Message
	if err := hostConn.ReadJSON(&reply); err != nil || reply.Type != protocol.TypeUploadRequired {
		t.Fatalf("expected upload_required, got %+v (err=%v)", reply, err)
	}

	// Close host WS before uploading bundle.
	_ = hostConn.Close()
	time.Sleep(30 * time.Millisecond)

	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+reply.UploadURL, bytes.NewReader(zipBytes))
	upReq.Header.Set("X-Upload-Token", reply.UploadToken)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode == http.StatusOK {
		t.Fatalf("expected upload to be rejected after host disconnect, got 200")
	}

	if _, err := rooms.GetBundleSHA("demo"); !strings.Contains(err.Error(), "offline") {
		t.Fatalf("expected room to stay offline, got %v", err)
	}
}

func TestClientSignalOriginValidationAndQuota(t *testing.T) {
	hostKey, _ := auth.GenerateKey()
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("quota"), 0o644)
	zipBytes, bundleSHA, _ := bundle.PackDir(webDir)

	rooms, _ := room.NewManager(map[string]string{"demo": hostID})
	rooms.SetMaxClientsPerRoom(2)
	store, _ := bundle.NewStore(t.TempDir())
	_ = store.Put(bundleSHA, bytes.NewReader(zipBytes))

	srv := New(Config{
		BaseDomain: "example.com",
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	hostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn.Close()
	now := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, bundleSHA, now)
	_ = hostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	})
	var reg protocol.Message
	_ = hostConn.ReadJSON(&reg)

	// 1. Cross-origin WebSocket upgrade must be rejected with 403.
	evilHeaders := http.Header{
		"Host":   []string{"demo.example.com"},
		"Origin": []string{"https://evil.attacker.example"},
	}
	if _, err := ws.Dial(context.Background(), wsBase+PathClientSignal, evilHeaders); err == nil {
		t.Fatal("expected cross-origin client signal connection to be rejected")
	}

	// 2. Same-subdomain Origin must succeed up to room quota (2).
	goodHeaders := http.Header{
		"Host":   []string{"demo.example.com"},
		"Origin": []string{"https://demo.example.com"},
	}
	c1, err := ws.Dial(context.Background(), wsBase+PathClientSignal, goodHeaders)
	if err != nil {
		t.Fatalf("c1 dial failed: %v", err)
	}
	defer c1.Close()
	var m1 protocol.Message
	if err := c1.ReadJSON(&m1); err != nil || m1.Type != protocol.TypeReady {
		t.Fatalf("c1 expected ready, got %+v (err=%v)", m1, err)
	}

	c2, err := ws.Dial(context.Background(), wsBase+PathClientSignal, goodHeaders)
	if err != nil {
		t.Fatalf("c2 dial failed: %v", err)
	}
	defer c2.Close()
	var m2 protocol.Message
	if err := c2.ReadJSON(&m2); err != nil || m2.Type != protocol.TypeReady {
		t.Fatalf("c2 expected ready, got %+v (err=%v)", m2, err)
	}

	// 3. Third concurrent client exceeds quota -> must receive ROOM_FULL error.
	c3, err := ws.Dial(context.Background(), wsBase+PathClientSignal, goodHeaders)
	if err != nil {
		t.Fatalf("c3 dial failed: %v", err)
	}
	defer c3.Close()
	var m3 protocol.Message
	if err := c3.ReadJSON(&m3); err != nil || m3.Type != protocol.TypeError || m3.Code != protocol.ErrCodeRoomFull {
		t.Fatalf("c3 expected ROOM_FULL error, got %+v (err=%v)", m3, err)
	}
}

func TestServerRejectsReplayedRegistrationPacket(t *testing.T) {
	hostKey, _ := auth.GenerateKey()
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("replay"), 0o644)
	zipBytes, bundleSHA, _ := bundle.PackDir(webDir)

	rooms, _ := room.NewManager(map[string]string{"demo": hostID})
	store, _ := bundle.NewStore(t.TempDir())
	_ = store.Put(bundleSHA, bytes.NewReader(zipBytes))

	srv := New(Config{
		BaseDomain: "example.com",
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	now := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, bundleSHA, now)
	regPacket := protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	}

	c1, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.WriteJSON(regPacket)
	var r1 protocol.Message
	if err := c1.ReadJSON(&r1); err != nil || r1.Type != protocol.TypeRegistered {
		t.Fatalf("expected c1 registered, got %+v (err=%v)", r1, err)
	}

	// Replaying the exact captured registration message must be rejected without displacing c1.
	attacker, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	_ = attacker.WriteJSON(regPacket)
	var r2 protocol.Message
	if err := attacker.ReadJSON(&r2); err != nil || r2.Type != protocol.TypeError || r2.Code != protocol.ErrCodeReplayDetected {
		t.Fatalf("expected REPLAY_DETECTED, got %+v (err=%v)", r2, err)
	}
}

func TestReservedPathCanonicalizationAndRollbackETag(t *testing.T) {
	hostKey, _ := auth.GenerateKey()
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	dirV1 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirV1, "index.html"), []byte("version-1"), 0o644)
	zipV1, shaV1, _ := bundle.PackDir(dirV1)

	dirV2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirV2, "index.html"), []byte("version-2"), 0o644)
	zipV2, shaV2, _ := bundle.PackDir(dirV2)

	rooms, _ := room.NewManager(map[string]string{"demo": hostID})
	store, _ := bundle.NewStore(t.TempDir())
	_ = store.Put(shaV1, bytes.NewReader(zipV1))
	_ = store.Put(shaV2, bytes.NewReader(zipV2))

	srv := New(Config{
		BaseDomain:  "example.com",
		AuthTimeout: 80 * time.Millisecond,
		Logger:      log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	rooms.ActivateRoom("demo", hostID, shaV2, nil)

	// 1. Unclean /_p2p paths must NOT fall back to SPA index.html (must 404).
	for _, p := range []string{"/_p2p", "/_p2p/unknown", "//_p2p/unknown", "/a/../_p2p/unknown"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		req.Host = "demo.example.com"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s expected 404, got %d", p, resp.StatusCode)
		}
	}

	// 2. Fetch V2 -> get ETag -> rollback room to older cached V1 -> conditional GET must return 200 (not stale 304).
	reqV2, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqV2.Host = "demo.example.com"
	respV2, err := http.DefaultClient.Do(reqV2)
	if err != nil {
		t.Fatal(err)
	}
	etagV2 := respV2.Header.Get("ETag")
	_ = respV2.Body.Close()
	if etagV2 == "" {
		t.Fatal("expected non-empty ETag header")
	}

	// Same version with If-None-Match must return 304.
	reqSame, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqSame.Host = "demo.example.com"
	reqSame.Header.Set("If-None-Match", etagV2)
	respSame, _ := http.DefaultClient.Do(reqSame)
	_ = respSame.Body.Close()
	if respSame.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 on matching ETag, got %d", respSame.StatusCode)
	}

	// Rollback to V1 and send If-Modified-Since in the future + old ETag -> must return 200 "version-1".
	rooms.ActivateRoom("demo", hostID, shaV1, nil)
	reqRollback, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqRollback.Host = "demo.example.com"
	reqRollback.Header.Set("If-None-Match", etagV2)
	reqRollback.Header.Set("If-Modified-Since", time.Now().Add(24*time.Hour).UTC().Format(http.TimeFormat))
	respRollback, err := http.DefaultClient.Do(reqRollback)
	if err != nil {
		t.Fatal(err)
	}
	bodyRollback, _ := io.ReadAll(respRollback.Body)
	_ = respRollback.Body.Close()
	if respRollback.StatusCode != http.StatusOK || string(bodyRollback) != "version-1" {
		t.Fatalf("expected 200 version-1 after rollback, got %d %q", respRollback.StatusCode, string(bodyRollback))
	}

	// 3. Unauthenticated host connection sending Pings without registering must be closed by AuthTimeout.
	idleConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer idleConn.Close()
	_ = idleConn.WritePing([]byte("keepalive-attempt"))
	var msg protocol.Message
	if err := idleConn.ReadJSON(&msg); err == nil {
		t.Fatalf("expected unauthenticated host connection to be closed on AuthTimeout, got %+v", msg)
	}
}

func TestRateLimitAndCacheGC(t *testing.T) {
	// 1. Test IPRateLimiter + proxy IP extraction anti-spoofing.
	limiter := NewIPRateLimiter(1, 2)
	now := time.Now()
	if !limiter.Allow("203.0.113.10", now) || !limiter.Allow("203.0.113.10", now) {
		t.Fatal("expected initial burst of 2 to pass")
	}
	if limiter.Allow("203.0.113.10", now) {
		t.Fatal("expected 3rd request in same instant to be rate limited")
	}
	if !limiter.Allow("203.0.113.10", now.Add(time.Second)) {
		t.Fatal("expected token refill after 1s")
	}

	trusted := defaultTrustedProxies()
	reqSpoof, _ := http.NewRequest(http.MethodGet, "http://example.com/_p2p/signal", nil)
	reqSpoof.RemoteAddr = "10.0.0.2:12345"
	reqSpoof.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.77")
	if got := extractClientIP(reqSpoof, true, trusted); got != "198.51.100.77" {
		t.Fatalf("expected rightmost XFF IP 198.51.100.77, got %q", got)
	}
	reqSpoof.Header.Set("X-Real-IP", "192.0.2.55")
	if got := extractClientIP(reqSpoof, true, trusted); got != "192.0.2.55" {
		t.Fatalf("expected X-Real-IP 192.0.2.55 to take precedence, got %q", got)
	}
	if got := extractClientIP(reqSpoof, false, trusted); got != "10.0.0.2" {
		t.Fatalf("expected RemoteAddr when trustProxy=false, got %q", got)
	}
	// Untrusted public RemoteAddr must NOT be allowed to spoof X-Real-IP / X-Forwarded-For even with trustProxy=true.
	reqPublicSpoof, _ := http.NewRequest(http.MethodGet, "http://example.com/_p2p/signal", nil)
	reqPublicSpoof.RemoteAddr = "203.0.113.99:4444"
	reqPublicSpoof.Header.Set("X-Real-IP", "127.0.0.1")
	reqPublicSpoof.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := extractClientIP(reqPublicSpoof, true, trusted); got != "203.0.113.99" {
		t.Fatalf("expected untrusted RemoteAddr 203.0.113.99, got %q", got)
	}

	// Verify O(1) LRU eviction inside IPRateLimiter when maxIPs capacity is saturated.
	smallLimiter := NewIPRateLimiter(1, 1)
	smallLimiter.maxIPs = 2
	smallLimiter.Allow("1.1.1.1", now)
	smallLimiter.Allow("2.2.2.2", now.Add(time.Millisecond))
	smallLimiter.Allow("1.1.1.1", now.Add(2*time.Millisecond)) // refreshes 1.1.1.1 to MRU; 2.2.2.2 becomes LRU
	smallLimiter.Allow("3.3.3.3", now.Add(3*time.Millisecond)) // must evict 2.2.2.2
	if len(smallLimiter.buckets) != 2 || smallLimiter.buckets["2.2.2.2"] != nil {
		t.Fatalf("expected LRU bucket 2.2.2.2 evicted, got %+v", smallLimiter.buckets)
	}

	// 2. Test HTTP 429 rate limiting, automatic bundle LRU GC, and removal of /_p2p/metrics.
	hostKey, _ := auth.GenerateKey()
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	dirOld := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirOld, "index.html"), []byte("old-bundle"), 0o644)
	_ = os.WriteFile(filepath.Join(dirOld, "pad.bin"), bytes.Repeat([]byte("O"), 4000), 0o644)
	zipOld, shaOld, _ := bundle.PackDir(dirOld)

	dirNew := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirNew, "index.html"), []byte("new-bundle"), 0o644)
	_ = os.WriteFile(filepath.Join(dirNew, "pad.bin"), bytes.Repeat([]byte("N"), 4000), 0o644)
	zipNew, shaNew, _ := bundle.PackDir(dirNew)

	rooms, _ := room.NewManager(map[string]string{"demo": hostID})
	store, _ := bundle.NewStore(t.TempDir())
	_ = store.Put(shaOld, bytes.NewReader(zipOld))

	srv := New(Config{
		BaseDomain:       "example.com",
		SignalRatePerSec: 10,
		SignalBurst:      3,
		CacheMaxBytes:    5000, // Only enough for 1 bundle (~4KB); uploading shaNew must GC shaOld.
		Logger:           log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// Register and upload shaNew -> triggers maybePruneBundleCache which should evict shaOld.
	hostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hostConn.Close()
	tsNow := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, shaNew, tsNow)
	_ = hostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: shaNew,
		Timestamp:    tsNow,
		Signature:    sig,
	})
	var upReqMsg protocol.Message
	if err := hostConn.ReadJSON(&upReqMsg); err != nil || upReqMsg.Type != protocol.TypeUploadRequired {
		t.Fatalf("expected upload_required, got %+v (err=%v)", upReqMsg, err)
	}
	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+upReqMsg.UploadURL, bytes.NewReader(zipNew))
	upReq.Header.Set("X-Upload-Token", upReqMsg.UploadToken)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 upload, got %d", upResp.StatusCode)
	}

	var regMsg protocol.Message
	_ = hostConn.ReadJSON(&regMsg)

	// Wait briefly for async LRU GC goroutine to finish.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !store.Has(shaOld) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if store.Has(shaOld) {
		t.Fatalf("expected old unused bundle %s to be evicted by LRU GC", shaOld)
	}
	if !store.Has(shaNew) {
		t.Fatalf("expected active bundle %s to be preserved by LRU GC", shaNew)
	}

	// Hit static route once.
	sReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	sReq.Host = "demo.example.com"
	sRes, _ := http.DefaultClient.Do(sReq)
	_ = sRes.Body.Close()

	// Trigger rate limit on /_p2p/signal (burst=3, already consumed 2 requests for register+upload).
	var got429 bool
	for i := 0; i < 6; i++ {
		rlReq, _ := http.NewRequest(http.MethodGet, ts.URL+PathClientSignal, nil)
		rlReq.Host = "demo.example.com"
		rlRes, _ := http.DefaultClient.Do(rlReq)
		_ = rlRes.Body.Close()
		if rlRes.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests when exceeding signaling burst")
	}

	// Removed /_p2p/metrics must return 404 (both root and subdomain).
	for _, hostHdr := range []string{"example.com", "demo.example.com"} {
		mReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/_p2p/metrics", nil)
		mReq.Host = hostHdr
		mRes, err := http.DefaultClient.Do(mReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = mRes.Body.Close()
		if mRes.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 on removed /_p2p/metrics (Host=%s), got %d", hostHdr, mRes.StatusCode)
		}
	}

	// HEAD and GET /_p2p/health must work with CORS headers.
	recHead := httptest.NewRecorder()
	reqHeadHealth, _ := http.NewRequest(http.MethodHead, PathHealth, nil)
	srv.ServeHTTP(recHead, reqHeadHealth)
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /_p2p/health got code=%d bodyLen=%d", recHead.Code, recHead.Body.Len())
	}
	if recHead.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS header on /_p2p/health, got %q", recHead.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestDynamicAdminBindUnbindStaticPersistenceAndSecurity(t *testing.T) {
	adminKey, _ := auth.GenerateKey()
	adminPubHex := auth.EncodeHostID(&adminKey.PublicKey)

	nonAdminKey, _ := auth.GenerateKey()

	localKey, _ := auth.GenerateKey()
	localHostID := auth.EncodeHostID(&localKey.PublicKey)

	p2pKey, _ := auth.GenerateKey()
	p2pHostID := auth.EncodeHostID(&p2pKey.PublicKey)

	// Prepare bundle for static room "local".
	localSrcDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(localSrcDir, "index.html"), []byte("<!doctype html><h1>Local Static</h1>"), 0o644)
	_ = os.WriteFile(filepath.Join(localSrcDir, "pad.bin"), bytes.Repeat([]byte("S"), 4000), 0o644)
	localZip, localSHA, err := bundle.PackDir(localSrcDir)
	if err != nil {
		t.Fatal(err)
	}

	cacheDir := t.TempDir()
	bindingsFile := filepath.Join(cacheDir, "rooms_bindings.json")
	stateFile := filepath.Join(cacheDir, "static_rooms.json")

	rooms, err := room.NewManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	rooms.SetBindingsFile(bindingsFile)
	rooms.SetStateFile(stateFile)
	store, err := bundle.NewStore(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	srv := New(Config{
		BaseDomain:       "example.com",
		AdminPubKey:      adminPubHex,
		CacheMaxBytes:    6000, // tighter than 2x4000B so LRU GC preserves pinned static bundle
		DisableRateLimit: true,
		Logger:           log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	postJSON := func(path string, body any) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Before admin binds, host registration is rejected with HOST_NOT_BOUND and HTTP returns 404.
	preHostConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	preSig, _ := auth.SignRegistration(localKey, localSHA, now)
	_ = preHostConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       localHostID,
		BundleSHA256: localSHA,
		Mode:         protocol.RoomModeStatic,
		Timestamp:    now,
		Signature:    preSig,
	})
	var preErr protocol.Message
	if err := preHostConn.ReadJSON(&preErr); err != nil {
		t.Fatal(err)
	}
	_ = preHostConn.Close()
	if preErr.Type != protocol.TypeError || preErr.Code != protocol.ErrCodeHostNotBound {
		t.Fatalf("expected HOST_NOT_BOUND before admin bind, got %+v", preErr)
	}

	// 2. Non-admin signature, expired signature, and GET listing attempts are rejected.
	getRoomsReq, _ := http.NewRequest(http.MethodGet, ts.URL+PathAdminRooms, nil)
	getRoomsResp, err := ts.Client().Do(getRoomsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = getRoomsResp.Body.Close()
	if getRoomsResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s expected 405 (no room enumeration), got %d", PathAdminRooms, getRoomsResp.StatusCode)
	}

	optReq, _ := http.NewRequest(http.MethodOptions, ts.URL+PathAdminRooms, nil)
	optResp, err := ts.Client().Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = optResp.Body.Close()
	if optResp.StatusCode != http.StatusNoContent || optResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("OPTIONS %s got status=%d cors=%q", PathAdminRooms, optResp.StatusCode, optResp.Header.Get("Access-Control-Allow-Origin"))
	}

	badSig, _ := auth.SignAdminBind(nonAdminKey, "local", localHostID, protocol.RoomModeStatic, now)
	badResp := postJSON(PathAdminRooms, protocol.AdminBindRequest{
		RoomID:    "local",
		HostID:    localHostID,
		Mode:      protocol.RoomModeStatic,
		Timestamp: now,
		Signature: badSig,
	})
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized || badResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("non-admin signature expected 401 with CORS, got %d", badResp.StatusCode)
	}

	expiredTS := now - 300
	expiredSig, _ := auth.SignAdminBind(adminKey, "local", localHostID, protocol.RoomModeStatic, expiredTS)
	expResp := postJSON(PathAdminRooms, protocol.AdminBindRequest{
		RoomID:    "local",
		HostID:    localHostID,
		Mode:      protocol.RoomModeStatic,
		Timestamp: expiredTS,
		Signature: expiredSig,
	})
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired admin signature expected 401, got %d", expResp.StatusCode)
	}

	// 3. Valid admin bind for "local" (static) and "p2p-only" (p2p), plus replay & conflict protection.
	bindLocalSig, _ := auth.SignAdminBind(adminKey, "local", localHostID, protocol.RoomModeStatic, now)
	bindLocalReq := protocol.AdminBindRequest{
		RoomID:    "local",
		HostID:    localHostID,
		Mode:      protocol.RoomModeStatic,
		Timestamp: now,
		Signature: bindLocalSig,
	}
	bindResp := postJSON(PathAdminRooms, bindLocalReq)
	_ = bindResp.Body.Close()
	if bindResp.StatusCode != http.StatusOK {
		t.Fatalf("admin bind local expected 200, got %d", bindResp.StatusCode)
	}

	// Replaying the exact same signed bind request must fail with 401 REPLAY_DETECTED.
	replayResp := postJSON(PathAdminRooms, bindLocalReq)
	replayBody, _ := io.ReadAll(replayResp.Body)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(replayBody), protocol.ErrCodeReplayDetected) {
		t.Fatalf("expected 401 REPLAY_DETECTED, got %d %s", replayResp.StatusCode, string(replayBody))
	}

	// Binding another room to localHostID must return 409 Conflict without leaking "local".
	conflictSig, _ := auth.SignAdminBind(adminKey, "other-room", localHostID, protocol.RoomModeStatic, now)
	conflictResp := postJSON(PathAdminRooms, protocol.AdminBindRequest{
		RoomID:    "other-room",
		HostID:    localHostID,
		Mode:      protocol.RoomModeStatic,
		Timestamp: now,
		Signature: conflictSig,
	})
	conflictBody, _ := io.ReadAll(conflictResp.Body)
	_ = conflictResp.Body.Close()
	if conflictResp.StatusCode != http.StatusConflict || strings.Contains(string(conflictBody), "local") {
		t.Fatalf("expected 409 conflict without leaking existing room name, got %d %s", conflictResp.StatusCode, string(conflictBody))
	}

	bindP2PSig, _ := auth.SignAdminBind(adminKey, "p2p-only", p2pHostID, protocol.RoomModeP2P, now)
	bindP2PResp := postJSON(PathAdminRooms, protocol.AdminBindRequest{
		RoomID:    "p2p-only",
		HostID:    p2pHostID,
		Mode:      protocol.RoomModeP2P,
		Timestamp: now,
		Signature: bindP2PSig,
	})
	_ = bindP2PResp.Body.Close()
	if bindP2PResp.StatusCode != http.StatusOK {
		t.Fatalf("admin bind p2p-only expected 200, got %d", bindP2PResp.StatusCode)
	}

	// 3b. Admin room listing rejects GET, non-admin sigs, and replays, and returns bound rooms for valid admin sig.
	getListReq, _ := http.NewRequest(http.MethodGet, ts.URL+PathAdminRoomsList, nil)
	getListResp, err := ts.Client().Do(getListReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = getListResp.Body.Close()
	if getListResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s expected 405, got %d", PathAdminRoomsList, getListResp.StatusCode)
	}

	badListSig, _ := auth.SignAdminList(nonAdminKey, now)
	badListResp := postJSON(PathAdminRoomsList, protocol.AdminListRequest{
		Timestamp: now,
		Signature: badListSig,
	})
	_ = badListResp.Body.Close()
	if badListResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin list signature expected 401, got %d", badListResp.StatusCode)
	}

	listSig, _ := auth.SignAdminList(adminKey, now)
	listReqBody := protocol.AdminListRequest{
		Timestamp: now,
		Signature: listSig,
	}
	listResp := postJSON(PathAdminRoomsList, listReqBody)
	listRaw, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("admin list expected 200, got %d (%s)", listResp.StatusCode, string(listRaw))
	}
	var listDecoded protocol.AdminListResponse
	if err := json.Unmarshal(listRaw, &listDecoded); err != nil {
		t.Fatalf("decode admin list failed: %v", err)
	}
	if len(listDecoded.Rooms) != 2 || listDecoded.Rooms[0].RoomID != "local" || listDecoded.Rooms[1].RoomID != "p2p-only" {
		t.Fatalf("unexpected admin list rooms: %+v", listDecoded.Rooms)
	}

	replayListResp := postJSON(PathAdminRoomsList, listReqBody)
	_ = replayListResp.Body.Close()
	if replayListResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed admin list expected 401, got %d", replayListResp.StatusCode)
	}

	// 4. Register & upload static room via /_p2p/host/register (Mode: "static").
	hConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	tsUnix := time.Now().Unix()
	sig, err := auth.SignRegistration(localKey, localSHA, tsUnix)
	if err != nil {
		t.Fatal(err)
	}
	if err := hConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       localHostID,
		BundleSHA256: localSHA,
		Mode:         protocol.RoomModeStatic,
		Timestamp:    tsUnix,
		Signature:    sig,
	}); err != nil {
		t.Fatal(err)
	}
	var upReq protocol.Message
	if err := hConn.ReadJSON(&upReq); err != nil {
		t.Fatal(err)
	}
	if upReq.Type != protocol.TypeUploadRequired {
		t.Fatalf("expected upload_required, got %+v", upReq)
	}

	upHTTP, _ := http.NewRequest(http.MethodPost, ts.URL+upReq.UploadURL, bytes.NewReader(localZip))
	upHTTP.Header.Set("X-Upload-Token", upReq.UploadToken)
	upResp, err := ts.Client().Do(upHTTP)
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || upResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("upload status=%d cors=%q", upResp.StatusCode, upResp.Header.Get("Access-Control-Allow-Origin"))
	}

	var regAck protocol.Message
	if err := hConn.ReadJSON(&regAck); err != nil {
		t.Fatal(err)
	}
	if regAck.Type != protocol.TypeRegistered || regAck.Mode != protocol.RoomModeStatic {
		t.Fatalf("expected static TypeRegistered, got %+v", regAck)
	}
	_ = hConn.Close()

	// 5. HTTP GET & SPA fallback succeed without any live Host connection.
	for _, p := range []string{"/", "/tools/hash"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		req.Host = "local.example.com"
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "Local Static") {
			t.Fatalf("GET local.example.com%s -> %d %q", p, resp.StatusCode, string(b))
		}
	}
	missingAsset, _ := http.NewRequest(http.MethodGet, ts.URL+"/missing.css", nil)
	missingAsset.Host = "local.example.com"
	missingResp, _ := ts.Client().Do(missingAsset)
	_ = missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing static asset, got %d", missingResp.StatusCode)
	}

	// 6. p2p-only room rejects static mode registration.
	p2pConn, err := ws.Dial(context.Background(), wsBase+PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	sigBad, _ := auth.SignRegistration(p2pKey, localSHA, tsUnix)
	_ = p2pConn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       p2pHostID,
		BundleSHA256: localSHA,
		Mode:         protocol.RoomModeStatic,
		Timestamp:    tsUnix,
		Signature:    sigBad,
	})
	var modeErr protocol.Message
	if err := p2pConn.ReadJSON(&modeErr); err != nil {
		t.Fatal(err)
	}
	_ = p2pConn.Close()
	if modeErr.Type != protocol.TypeError || modeErr.Code != protocol.ErrCodeModeNotAllowed {
		t.Fatalf("expected MODE_NOT_ALLOWED, got %+v", modeErr)
	}

	// 7. Client WebSocket signaling on static room returns P2P_DISABLED.
	cConn, err := ws.Dial(context.Background(), wsBase+PathClientSignal, http.Header{
		"Host":   []string{"local.example.com"},
		"Origin": []string{"http://local.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var errMsg protocol.Message
	if err := cConn.ReadJSON(&errMsg); err != nil {
		t.Fatal(err)
	}
	_ = cConn.Close()
	if errMsg.Type != protocol.TypeError || errMsg.Code != protocol.ErrCodeP2PDisabled {
		t.Fatalf("local.example.com signal got %+v, want P2P_DISABLED", errMsg)
	}

	// 8. Adding an unrelated unpinned bundle triggers LRU GC, yet pinned static room bundle stays intact.
	extraDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(extraDir, "index.html"), []byte("temp"), 0o644)
	_ = os.WriteFile(filepath.Join(extraDir, "pad.bin"), bytes.Repeat([]byte("X"), 4000), 0o644)
	extraZip, extraSHA, _ := bundle.PackDir(extraDir)
	_ = store.Put(extraSHA, bytes.NewReader(extraZip))
	if _, _, err := store.PruneWithPinCheck(5000, rooms.IsBundleActive); err != nil {
		t.Fatal(err)
	}
	if !store.Has(localSHA) {
		t.Fatal("expected static room bundle to remain protected by IsBundleActive")
	}

	// 9. Simulate server restart restoring dynamic bindings + static_rooms.json.
	roomsRestarted, err := room.NewManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	roomsRestarted.SetBindingsFile(bindingsFile)
	loadedBindings, err := roomsRestarted.LoadBindings()
	if err != nil || loadedBindings != 2 {
		t.Fatalf("LoadBindings after restart = (%d, %v), want (2, nil)", loadedBindings, err)
	}
	roomsRestarted.SetStateFile(stateFile)
	restored, err := roomsRestarted.LoadStaticState(store.Has)
	if err != nil || restored != 1 {
		t.Fatalf("LoadStaticState after restart = (%d, %v), want (1, nil)", restored, err)
	}
	srvRestarted := New(Config{
		BaseDomain:       "example.com",
		AdminPubKey:      adminPubHex,
		DisableRateLimit: true,
		Logger:           log.New(io.Discard, "", 0),
	}, roomsRestarted, store)
	recAfter := httptest.NewRecorder()
	reqAfter, _ := http.NewRequest(http.MethodGet, "/", nil)
	reqAfter.Host = "local.example.com"
	srvRestarted.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusOK || !strings.Contains(recAfter.Body.String(), "Local Static") {
		t.Fatalf("static room unavailable after server restart: code=%d", recAfter.Code)
	}

	// 10. Admin unbind removes "local" from running server and persistence.
	unbindSig, _ := auth.SignAdminUnbind(adminKey, "local", time.Now().Unix())
	unbindResp := postJSON(PathAdminRoomsUnbind, protocol.AdminUnbindRequest{
		RoomID:    "local",
		Timestamp: time.Now().Unix(),
		Signature: unbindSig,
	})
	_ = unbindResp.Body.Close()
	if unbindResp.StatusCode != http.StatusOK {
		t.Fatalf("admin unbind expected 200, got %d", unbindResp.StatusCode)
	}
	reqUnbound, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqUnbound.Host = "local.example.com"
	unboundGetResp, err := ts.Client().Do(reqUnbound)
	if err != nil {
		t.Fatal(err)
	}
	_ = unboundGetResp.Body.Close()
	if unboundGetResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after unbind, got %d", unboundGetResp.StatusCode)
	}
}
