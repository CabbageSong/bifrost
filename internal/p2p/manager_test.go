package p2p

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/rpc"
	"github.com/p2p-web/p2p-web/internal/server"
	"github.com/p2p-web/p2p-web/internal/ws"
	"github.com/pion/webrtc/v4"
)

func TestValidatePureSTUNRejectsTURN(t *testing.T) {
	servers, err := ParseSTUNServers([]string{"stun:stun.l.google.com:19302", "stuns:stun.example.com:5349"})
	if err != nil || len(servers) != 1 || len(servers[0].URLs) != 2 {
		t.Fatalf("ParseSTUNServers valid got (%+v, %v)", servers, err)
	}

	for _, bad := range []string{
		"turn:turn.example.com:3478",
		"turns:turn.example.com:5349",
		"stun://stun.example.com:19302",
		"stun:stun.example.com:19302?transport=udp",
		"http://example.com",
		"stun:",
	} {
		if _, err := ParseSTUNServers([]string{bad}); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	if _, err := NewManager(Config{
		ICEServers: []webrtc.ICEServer{{URLs: []string{"turn:relay.example.com:3478"}}},
	}); !errors.Is(err, ErrTURNForbidden) {
		t.Fatalf("expected ErrTURNForbidden, got %v", err)
	}
}

type fakeDataChannel struct {
	buffered atomic.Uint64
	mu       sync.Mutex
	onLow    func()
	sent     int
}

func (f *fakeDataChannel) Send(data []byte) error {
	f.mu.Lock()
	f.sent++
	f.mu.Unlock()
	f.buffered.Add(uint64(len(data)))
	return nil
}

func (f *fakeDataChannel) BufferedAmount() uint64 {
	return f.buffered.Load()
}

func (f *fakeDataChannel) SetBufferedAmountLowThreshold(_ uint64) {}

func (f *fakeDataChannel) OnBufferedAmountLow(fn func()) {
	f.mu.Lock()
	f.onLow = fn
	f.mu.Unlock()
}

func (f *fakeDataChannel) drainTo(n uint64) {
	f.buffered.Store(n)
	f.mu.Lock()
	fn := f.onLow
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func TestBackpressureWriterPausesAboveHighWater(t *testing.T) {
	fake := &fakeDataChannel{}
	w := NewBackpressureWriterWithThresholds(fake, 64, 256)

	// Frames > 16 KiB must be rejected outright.
	if err := w.Send(context.Background(), make([]byte, MaxDataChannelFrameBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	done := make(chan error, 1)
	go func() {
		// Sending 300 bytes crosses highWater (256) and must block until drainTo(<256).
		done <- w.Send(context.Background(), make([]byte, 300))
	}()

	select {
	case err := <-done:
		t.Fatalf("Send returned prematurely without waiting for low water: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	fake.drainTo(32)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Send failed after drain: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Send did not resume after bufferedAmountLow")
	}
}

func TestEndToEndWebRTCP2PDataChannelRPC(t *testing.T) {
	// 1. Setup signaling & static hosting Server.
	hostKey, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&hostKey.PublicKey)

	webDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("e2e"), 0o644)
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
	_ = store.Put(bundleSHA, bytes.NewReader(zipBytes))

	srv := server.New(server.Config{
		BaseDomain: "example.com",
		Logger:     log.New(io.Discard, "", 0),
	}, rooms, store)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 2. Setup Host RPC Router with auth middleware + large echo handler.
	router := rpc.NewRouter()
	authMw := rpc.NewTokenAuthenticator(time.Hour, "auth.login", "sys.ping")
	router.Use(authMw.Middleware())

	router.Handle("auth.login", func(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
		var p struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := req.DecodeParams(&p); err != nil {
			return rpc.Response{}, err
		}
		if p.User != "alice" || p.Pass != "hunter2" {
			return rpc.Response{}, rpc.NewError(rpc.ErrCodeUnauthorized, "bad credentials")
		}
		return rpc.JSONResponse(map[string]string{
			"token": authMw.IssueToken(sess, p.User),
		}), nil
	})

	router.Handle("data.echo", func(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
		var p struct {
			Text string `json:"text"`
		}
		if err := req.DecodeParams(&p); err != nil {
			return rpc.Response{}, err
		}
		_ = sess.Push("echo.progress", map[string]int{"bytes": len(p.Text)})
		return rpc.JSONResponse(map[string]string{
			"user": sess.Subject(),
			"echo": p.Text,
		}), nil
	})

	// 3. Connect Host to Signaling Server and attach p2p.Manager.
	hostWS, err := ws.Dial(context.Background(), wsBase+server.PathHostRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hostWS.Close()

	now := time.Now().Unix()
	sig, _ := auth.SignRegistration(hostKey, bundleSHA, now)
	_ = hostWS.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    now,
		Signature:    sig,
	})
	var regReply protocol.Message
	if err := hostWS.ReadJSON(&regReply); err != nil || regReply.Type != protocol.TypeRegistered {
		t.Fatalf("host registration failed: %+v (%v)", regReply, err)
	}

	hostP2P, err := NewManager(Config{
		Router:     router,
		SignalSend: func(msg protocol.Message) error { return hostWS.WriteJSON(msg) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hostP2P.CloseAll()

	go func() {
		for {
			var m protocol.Message
			if err := hostWS.ReadJSON(&m); err != nil {
				return
			}
			switch m.Type {
			case protocol.TypeOffer:
				_ = hostP2P.HandleOffer(m.ClientID, m.SDP)
			case protocol.TypeICECandidate:
				_ = hostP2P.HandleICECandidate(m.ClientID, m.Candidate)
			case protocol.TypeClientDisconnected:
				hostP2P.HandleClientSignalDisconnected(m.ClientID)
			}
		}
	}()

	// 4. Simulate Browser Client connecting via /_p2p/signal, negotiating WebRTC P2P, and opening "rpc".
	clientHeaders := http.Header{
		"Host":   []string{"demo.example.com"},
		"Origin": []string{"http://demo.example.com"},
	}
	clientWS, err := ws.Dial(context.Background(), wsBase+server.PathClientSignal, clientHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer clientWS.Close()

	var ready protocol.Message
	if err := clientWS.ReadJSON(&ready); err != nil || ready.Type != protocol.TypeReady {
		t.Fatalf("client expected ready, got %+v (%v)", ready, err)
	}

	clientPC, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()

	ordered := true
	rpcDC, err := clientPC.CreateDataChannel(LabelRPC, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	dcOpenCh := make(chan struct{})
	bpClient := NewBackpressureWriter(rpcDC)
	var clientRPC *rpc.Session
	clientRPC = rpc.NewSession(rpc.SessionConfig{PeerID: ready.ClientID}, func(frame []byte) error {
		return bpClient.Send(clientRPC.Context(), frame)
	})
	defer clientRPC.Close()

	rpcDC.OnOpen(func() { close(dcOpenCh) })
	rpcDC.OnMessage(func(msg webrtc.DataChannelMessage) {
		_ = clientRPC.HandleRawFrame(msg.Data)
	})
	rpcDC.OnClose(func() {
		bpClient.NotifyClosed()
		_ = clientRPC.Close()
	})

	clientPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		raw, _ := json.Marshal(c.ToJSON())
		_ = clientWS.WriteJSON(protocol.Message{
			Type:      protocol.TypeICECandidate,
			Candidate: raw,
		})
	})

	var candMu sync.Mutex
	remoteSet := false
	var pendingCands []webrtc.ICECandidateInit

	go func() {
		for {
			var m protocol.Message
			if err := clientWS.ReadJSON(&m); err != nil {
				return
			}
			switch m.Type {
			case protocol.TypeAnswer:
				_ = clientPC.SetRemoteDescription(webrtc.SessionDescription{
					Type: webrtc.SDPTypeAnswer,
					SDP:  m.SDP,
				})
				candMu.Lock()
				remoteSet = true
				queued := pendingCands
				pendingCands = nil
				candMu.Unlock()
				for _, ic := range queued {
					_ = clientPC.AddICECandidate(ic)
				}
			case protocol.TypeICECandidate:
				var ic webrtc.ICECandidateInit
				if json.Unmarshal(m.Candidate, &ic) == nil && ic.Candidate != "" {
					candMu.Lock()
					if !remoteSet {
						pendingCands = append(pendingCands, ic)
						candMu.Unlock()
						continue
					}
					candMu.Unlock()
					_ = clientPC.AddICECandidate(ic)
				}
			}
		}
	}()

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientPC.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	if err := clientWS.WriteJSON(protocol.Message{
		Type: protocol.TypeOffer,
		SDP:  offer.SDP,
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case <-dcOpenCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for WebRTC P2P rpc DataChannel to open")
	}

	// 5. Close client signaling WebSocket as documented in architecture.md §2.2 step 6!
	// Pure P2P DataChannel must continue working without Server involvement.
	_ = clientWS.Close()
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unauthenticated call must fail over P2P DataChannel.
	err = clientRPC.Call(ctx, "data.echo", map[string]string{"text": "hi"}, nil)
	var wireErr *rpc.Error
	if !errors.As(err, &wireErr) || wireErr.Code != rpc.ErrCodeUnauthorized {
		t.Fatalf("expected UNAUTHORIZED over P2P, got %v", err)
	}

	// Authenticate over P2P DataChannel.
	var loginOut struct {
		Token string `json:"token"`
	}
	if err := clientRPC.Call(ctx, "auth.login", map[string]string{"user": "alice", "pass": "hunter2"}, &loginOut); err != nil {
		t.Fatalf("P2P auth.login failed: %v", err)
	}

	// Subscribe to server Push and send a 120 KiB payload (fragmented across 8 <=16KB SCTP frames).
	pushGot := make(chan int, 1)
	clientRPC.OnPush("echo.progress", func(raw json.RawMessage) {
		var p struct {
			Bytes int `json:"bytes"`
		}
		_ = json.Unmarshal(raw, &p)
		pushGot <- p.Bytes
	})

	largeText := strings.Repeat("pure-p2p-16kb-chunk-", 6200) // ~124 KB
	var echoOut struct {
		User string `json:"user"`
		Echo string `json:"echo"`
	}
	if err := clientRPC.Call(ctx, "data.echo", map[string]string{
		"text":  largeText,
		"token": loginOut.Token,
	}, &echoOut); err != nil {
		t.Fatalf("124KB fragmented P2P RPC failed: %v", err)
	}
	if echoOut.User != "alice" || echoOut.Echo != largeText {
		t.Fatalf("echo mismatch: user=%q len=%d want %d", echoOut.User, len(echoOut.Echo), len(largeText))
	}

	select {
	case n := <-pushGot:
		if n != len(largeText) {
			t.Fatalf("push bytes=%d, want %d", n, len(largeText))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for P2P push event")
	}

	// Duplicate offer for an already active client_id must be rejected.
	if dupErr := hostP2P.HandleOffer(ready.ClientID, offer.SDP); !errors.Is(dupErr, ErrDuplicateOffer) {
		t.Fatalf("expected ErrDuplicateOffer, got %v", dupErr)
	}
}
