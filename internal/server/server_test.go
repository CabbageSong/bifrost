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
