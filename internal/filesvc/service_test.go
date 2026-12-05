package filesvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/p2p"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/rpc"
	"github.com/pion/webrtc/v4"
)

func TestFileServiceListPreviewAndTraversalProtection(t *testing.T) {
	shareDir := t.TempDir()
	outsideDir := t.TempDir()

	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(shareDir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "docs", "readme.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create a symlink inside shareDir pointing outside -> must be filtered in list and blocked in preview!
	_ = os.Symlink(outsideSecret, filepath.Join(shareDir, "escape.txt"))

	// Create an 800x400 PNG image to verify thumbnail downscaling.
	img := image.NewRGBA(image.Rect(0, 0, 800, 400))
	for y := 0; y < 400; y++ {
		for x := 0; x < 800; x++ {
			img.Set(x, y, color.RGBA{R: 40, G: 120, B: 200, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "photo.png"), pngBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	svc, err := New(shareDir)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	router := rpc.NewRouter()
	svc.Register(router)

	// 1. fs.list returns directories first, hides escaped symlinks, and marks photo.png previewable.
	resp, err := router.Dispatch(context.Background(), nil, &rpc.Request{
		Method: "fs.list",
		Params: json.RawMessage(`{"path":"/"}`),
	})
	if err != nil {
		t.Fatalf("fs.list failed: %v", err)
	}
	rawJSON, _ := json.Marshal(resp.Data)
	var listOut struct {
		Path    string  `json:"path"`
		Entries []Entry `json:"entries"`
	}
	_ = json.Unmarshal(rawJSON, &listOut)
	if len(listOut.Entries) != 2 {
		t.Fatalf("expected 2 safe entries (docs + photo.png), got %+v", listOut.Entries)
	}
	if !listOut.Entries[0].IsDir || listOut.Entries[0].Name != "docs" {
		t.Fatalf("expected directory 'docs' sorted first, got %+v", listOut.Entries[0])
	}
	if !listOut.Entries[1].Previewable || listOut.Entries[1].Name != "photo.png" {
		t.Fatalf("expected previewable 'photo.png', got %+v", listOut.Entries[1])
	}

	// 2. Direct symlink escape and ../ traversal must fail with FORBIDDEN.
	for _, badPath := range []string{"/escape.txt", "/../../etc/passwd"} {
		_, badErr := router.Dispatch(context.Background(), nil, &rpc.Request{
			Method: "fs.list",
			Params: json.RawMessage(`{"path":"` + badPath + `"}`),
		})
		var rpcErr *rpc.Error
		if !errors.As(badErr, &rpcErr) || (rpcErr.Code != ErrCodeForbidden && rpcErr.Code != ErrCodeNotFound) {
			t.Fatalf("path %q expected FORBIDDEN/NOT_FOUND, got %v", badPath, badErr)
		}
	}

	// 3. fs.preview downscales 800x400 PNG into a <= 240x120 JPEG binary response!
	prevResp, err := router.Dispatch(context.Background(), nil, &rpc.Request{
		Method: "fs.preview",
		Params: json.RawMessage(`{"path":"/photo.png"}`),
	})
	if err != nil || !prevResp.IsBinary {
		t.Fatalf("fs.preview expected binary response, got err=%v isBin=%v", err, prevResp.IsBinary)
	}
	thumbCfg, err := jpeg.DecodeConfig(bytes.NewReader(prevResp.Binary))
	if err != nil {
		t.Fatalf("decode JPEG thumbnail failed: %v", err)
	}
	if thumbCfg.Width != 240 || thumbCfg.Height != 120 {
		t.Fatalf("expected thumbnail 240x120, got %dx%d", thumbCfg.Width, thumbCfg.Height)
	}

	// 4. Symlink inside root named "alias.png -> photo.png" (or target without ext) must preview consistently.
	if err := os.WriteFile(filepath.Join(shareDir, "raw_img_blob"), pngBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(shareDir, "raw_img_blob"), filepath.Join(shareDir, "alias.png"))
	aliasResp, err := router.Dispatch(context.Background(), nil, &rpc.Request{
		Method: "fs.preview",
		Params: json.RawMessage(`{"path":"/alias.png"}`),
	})
	if err != nil || !aliasResp.IsBinary {
		t.Fatalf("fs.preview on valid internal symlink failed: err=%v", err)
	}

	// 5. .webp exceeding MaxRawPreviewBytes must be rejected with FILE_TOO_LARGE.
	svc.MaxRawPreviewBytes = 128
	if err := os.WriteFile(filepath.Join(shareDir, "big.webp"), bytes.Repeat([]byte("W"), 512), 0o644); err != nil {
		t.Fatal(err)
	}
	_, webpErr := router.Dispatch(context.Background(), nil, &rpc.Request{
		Method: "fs.preview",
		Params: json.RawMessage(`{"path":"/big.webp"}`),
	})
	var rpcErr *rpc.Error
	if !errors.As(webpErr, &rpcErr) || rpcErr.Code != ErrCodeTooLarge {
		t.Fatalf("expected FILE_TOO_LARGE on oversized webp, got %v", webpErr)
	}

	// 6. Image exceeding 4096x4096 dimension cap (decompression bomb) must be rejected without full decode.
	bombImg := image.NewGray(image.Rect(0, 0, 5000, 5000))
	var bombBuf bytes.Buffer
	_ = png.Encode(&bombBuf, bombImg)
	if err := os.WriteFile(filepath.Join(shareDir, "bomb.png"), bombBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_, bombErr := router.Dispatch(context.Background(), nil, &rpc.Request{
		Method: "fs.preview",
		Params: json.RawMessage(`{"path":"/bomb.png"}`),
	})
	if !errors.As(bombErr, &rpcErr) || rpcErr.Code != ErrCodeNotSupported {
		t.Fatalf("expected UNSUPPORTED_MEDIA for 5000x5000 bomb image, got %v", bombErr)
	}
}

func TestFileServiceEndToEndDownloadOverWebRTC(t *testing.T) {
	shareDir := t.TempDir()
	payload := bytes.Repeat([]byte("P2P-FILE-BROWSER-STREAM-"), 15000) // ~360 KB
	wantSum := sha256.Sum256(payload)
	if err := os.WriteFile(filepath.Join(shareDir, "video.bin"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, ".hidden"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc, err := New(shareDir)
	if err != nil {
		t.Fatal(err)
	}

	router := rpc.NewRouter()
	authMw := rpc.NewTokenAuthenticator(time.Hour, "auth.login")
	router.Use(authMw.Middleware())
	router.Handle("auth.login", func(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
		var p struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := req.DecodeParams(&p); err != nil {
			return rpc.Response{}, err
		}
		if !rpc.ConstantTimeEqual(p.User, "admin") || !rpc.ConstantTimeEqual(p.Pass, "secret") {
			return rpc.Response{}, rpc.NewError(rpc.ErrCodeUnauthorized, "bad password")
		}
		return rpc.JSONResponse(map[string]string{"token": authMw.IssueToken(sess, p.User)}), nil
	})
	svc.Register(router)

	c2hSig := make(chan protocol.Message, 32)
	h2cSig := make(chan protocol.Message, 32)

	hostMgr, err := p2p.NewManager(p2p.Config{
		Router:     router,
		SignalSend: func(msg protocol.Message) error { h2cSig <- msg; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hostMgr.CloseAll()

	clientPC, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()

	ordered := true
	rpcDC, err := clientPC.CreateDataChannel(p2p.LabelRPC, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	rpcOpen := make(chan struct{})
	bpClient := p2p.NewBackpressureWriter(rpcDC)
	var clientRPC *rpc.Session
	clientRPC = rpc.NewSession(rpc.SessionConfig{PeerID: "c_fb"}, func(f []byte) error {
		return bpClient.Send(clientRPC.Context(), f)
	})
	defer clientRPC.Close()

	rpcDC.OnOpen(func() { close(rpcOpen) })
	rpcDC.OnMessage(func(m webrtc.DataChannelMessage) { _ = clientRPC.HandleRawFrame(m.Data) })
	rpcDC.OnClose(func() { bpClient.NotifyClosed(); _ = clientRPC.Close() })

	clientPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		raw, _ := json.Marshal(c.ToJSON())
		c2hSig <- protocol.Message{Type: protocol.TypeICECandidate, ClientID: "c_fb", Candidate: raw}
	})

	sigDone := make(chan struct{})
	defer close(sigDone)
	go func() {
		for {
			select {
			case <-sigDone:
				return
			case m := <-c2hSig:
				if m.Type == protocol.TypeOffer {
					_ = hostMgr.HandleOffer(m.ClientID, m.SDP)
				} else if m.Type == protocol.TypeICECandidate {
					_ = hostMgr.HandleICECandidate(m.ClientID, m.Candidate)
				}
			}
		}
	}()
	go func() {
		var candMu sync.Mutex
		remoteReady := false
		var pending []webrtc.ICECandidateInit
		for {
			select {
			case <-sigDone:
				return
			case m := <-h2cSig:
				if m.Type == protocol.TypeAnswer {
					_ = clientPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: m.SDP})
					candMu.Lock()
					remoteReady = true
					q := pending
					pending = nil
					candMu.Unlock()
					for _, ic := range q {
						_ = clientPC.AddICECandidate(ic)
					}
				} else if m.Type == protocol.TypeICECandidate {
					var ic webrtc.ICECandidateInit
					if json.Unmarshal(m.Candidate, &ic) == nil && ic.Candidate != "" {
						candMu.Lock()
						if !remoteReady {
							pending = append(pending, ic)
							candMu.Unlock()
							continue
						}
						candMu.Unlock()
						_ = clientPC.AddICECandidate(ic)
					}
				}
			}
		}
	}()

	offer, _ := clientPC.CreateOffer(nil)
	_ = clientPC.SetLocalDescription(offer)
	c2hSig <- protocol.Message{Type: protocol.TypeOffer, ClientID: "c_fb", SDP: offer.SDP}

	select {
	case <-rpcOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("rpc DataChannel failed to open")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Unauthenticated fs.list must fail.
	if err := clientRPC.Call(ctx, "fs.list", map[string]string{"path": "/"}, nil); err == nil {
		t.Fatal("expected UNAUTHORIZED before login")
	}

	var loginRes struct {
		Token string `json:"token"`
	}
	if err := clientRPC.Call(ctx, "auth.login", map[string]string{"user": "admin", "pass": "secret"}, &loginRes); err != nil {
		t.Fatalf("auth.login failed: %v", err)
	}

	var listRes struct {
		Entries []Entry `json:"entries"`
	}
	if err := clientRPC.Call(ctx, "fs.list", map[string]string{"path": "/", "token": loginRes.Token}, &listRes); err != nil {
		t.Fatalf("fs.list failed: %v", err)
	}
	if len(listRes.Entries) != 1 || listRes.Entries[0].Name != "video.bin" {
		t.Fatalf("expected only video.bin (dotfiles hidden), got %+v", listRes.Entries)
	}

	var meta p2p.StreamMetadata
	if err := clientRPC.Call(ctx, "fs.download", map[string]string{"path": "/video.bin", "token": loginRes.Token}, &meta); err != nil {
		t.Fatalf("fs.download failed: %v", err)
	}
	streamDC, err := clientPC.CreateDataChannel(p2p.StreamLabelPrefix+meta.StreamID, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	var got bytes.Buffer
	eofCh := make(chan []byte, 1)
	streamDC.OnMessage(func(m webrtc.DataChannelMessage) {
		ft, body, parseErr := p2p.ParseStreamFrame(m.Data)
		if parseErr != nil {
			t.Errorf("ParseStreamFrame error: %v", parseErr)
			return
		}
		if ft == p2p.StreamFrameData {
			got.Write(body)
		} else if ft == p2p.StreamFrameEOF {
			eofCh <- append([]byte(nil), body...)
			_ = streamDC.Close()
		}
	})

	select {
	case eofSum := <-eofCh:
		if !bytes.Equal(got.Bytes(), payload) {
			t.Fatalf("downloaded bytes mismatch: got %d want %d", got.Len(), len(payload))
		}
		if !bytes.Equal(eofSum, wantSum[:]) {
			t.Fatal("downloaded stream SHA-256 mismatch")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for file download stream EOF")
	}
}
