package p2p

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/rpc"
	"github.com/pion/webrtc/v4"
)

func TestStreamFrameEncodeDecodeAndBounds(t *testing.T) {
	if _, err := EncodeStreamData(nil); !errors.Is(err, ErrInvalidStreamFrame) {
		t.Fatalf("expected ErrInvalidStreamFrame on empty chunk, got %v", err)
	}
	if _, err := EncodeStreamData(make([]byte, MaxStreamChunkSize+1)); !errors.Is(err, ErrInvalidStreamFrame) {
		t.Fatalf("expected ErrInvalidStreamFrame on >16383B chunk, got %v", err)
	}

	maxChunk := bytes.Repeat([]byte{0x7E}, MaxStreamChunkSize)
	dataFrame, err := EncodeStreamData(maxChunk)
	if err != nil || len(dataFrame) != MaxDataChannelFrameBytes {
		t.Fatalf("EncodeStreamData max got len=%d err=%v", len(dataFrame), err)
	}
	ft, body, err := ParseStreamFrame(dataFrame)
	if err != nil || ft != StreamFrameData || !bytes.Equal(body, maxChunk) {
		t.Fatalf("ParseStreamFrame DATA mismatch: ft=%d err=%v", ft, err)
	}

	eofPlain := EncodeStreamEOF(nil)
	ft, body, err = ParseStreamFrame(eofPlain)
	if err != nil || ft != StreamFrameEOF || len(body) != 0 {
		t.Fatalf("ParseStreamFrame empty EOF mismatch: ft=%d len=%d err=%v", ft, len(body), err)
	}

	sum := sha256.Sum256([]byte("check"))
	eofSum := EncodeStreamEOF(&sum)
	ft, body, err = ParseStreamFrame(eofSum)
	if err != nil || ft != StreamFrameEOF || !bytes.Equal(body, sum[:]) {
		t.Fatalf("ParseStreamFrame hashed EOF mismatch")
	}

	if _, _, err := ParseStreamFrame([]byte{StreamFrameEOF, 1, 2, 3}); !errors.Is(err, ErrInvalidStreamFrame) {
		t.Fatalf("expected ErrInvalidStreamFrame on bad EOF length, got %v", err)
	}

	abortFrame := EncodeStreamAbort("disk read failed")
	ft, body, err = ParseStreamFrame(abortFrame)
	if err != nil || ft != StreamFrameAbort || string(body) != "disk read failed" {
		t.Fatalf("ParseStreamFrame ABORT got (%d, %q, %v)", ft, string(body), err)
	}

	winFrame, err := EncodeStreamWindow(524288)
	if err != nil || len(winFrame) != 5 {
		t.Fatalf("EncodeStreamWindow got len=%d err=%v", len(winFrame), err)
	}
	ft, body, err = ParseStreamFrame(winFrame)
	if err != nil || ft != StreamFrameWindow || len(body) != 4 {
		t.Fatalf("ParseStreamFrame WINDOW_UPDATE got (%d, len=%d, %v)", ft, len(body), err)
	}
	if _, err := EncodeStreamWindow(0); !errors.Is(err, ErrInvalidStreamFrame) {
		t.Fatalf("expected ErrInvalidStreamFrame on 0 window delta, got %v", err)
	}
}

type trackedReadCloser struct {
	io.Reader
	closed atomic.Bool
}

func (t *trackedReadCloser) Close() error {
	t.closed.Store(true)
	return nil
}

func TestStreamManagerQuotasAndTimeoutCleanup(t *testing.T) {
	sm := NewStreamManager(2, 40*time.Millisecond)
	peer := &Peer{id: "c_peer1"}

	r1 := &trackedReadCloser{Reader: bytes.NewReader([]byte("1"))}
	r2 := &trackedReadCloser{Reader: bytes.NewReader([]byte("2"))}
	r3 := &trackedReadCloser{Reader: bytes.NewReader([]byte("3"))}

	if _, err := sm.RegisterReadStream(peer, "a.bin", "application/octet-stream", 1, r1, true); err != nil {
		t.Fatalf("r1 register failed: %v", err)
	}
	if _, err := sm.RegisterReadStream(peer, "b.bin", "application/octet-stream", 1, r2, true); err != nil {
		t.Fatalf("r2 register failed: %v", err)
	}

	// 3rd stream exceeds per-peer limit (2) and must close r3 immediately.
	if _, err := sm.RegisterReadStream(peer, "c.bin", "application/octet-stream", 1, r3, true); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("expected ErrTooManyStreams, got %v", err)
	}
	if !r3.closed.Load() {
		t.Fatal("rejected stream reader r3 was not closed")
	}

	// Wait for openTimeout (40ms): r1 and r2 must be auto-closed and quota freed!
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r1.closed.Load() && r2.closed.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !r1.closed.Load() || !r2.closed.Load() {
		t.Fatal("expired unopened stream readers were not closed")
	}

	r4 := &trackedReadCloser{Reader: bytes.NewReader([]byte("4"))}
	if _, err := sm.RegisterReadStream(peer, "d.bin", "application/octet-stream", 1, r4, false); err != nil {
		t.Fatalf("expected quota to recover after timeout, got %v", err)
	}
	sm.CleanupPeer(peer.ID())
	if !r4.closed.Load() {
		t.Fatal("CleanupPeer did not close pending reader r4")
	}
}

type deterministicPatternReader struct {
	remaining int64
	offset    int64
}

func (d *deterministicPatternReader) Read(p []byte) (int, error) {
	if d.remaining <= 0 {
		return 0, io.EOF
	}
	toRead := int64(len(p))
	if toRead > d.remaining {
		toRead = d.remaining
	}
	for i := int64(0); i < toRead; i++ {
		pos := d.offset + i
		p[i] = byte((pos*31 + (pos >> 11)) & 0xff)
	}
	d.offset += toRead
	d.remaining -= toRead
	return int(toRead), nil
}

type infiniteStreamReader struct {
	closedCh chan struct{}
	once     sync.Once
}

func (inf *infiniteStreamReader) Read(p []byte) (int, error) {
	select {
	case <-inf.closedCh:
		return 0, io.EOF
	default:
	}
	for i := range p {
		p[i] = 0x42
	}
	time.Sleep(time.Millisecond)
	return len(p), nil
}

func (inf *infiniteStreamReader) Close() error {
	inf.once.Do(func() {
		close(inf.closedCh)
	})
	return nil
}

func TestEndToEnd32MBStreamWithConcurrentRPCAndClientAbort(t *testing.T) {
	const totalStreamSize int64 = 32 << 20 // 32 MiB (>2,000 <=16KB frames)

	// Precompute expected SHA-256 of the 32 MiB deterministic stream without holding 32 MiB in RAM.
	wantHasher := sha256.New()
	_, _ = io.Copy(wantHasher, &deterministicPatternReader{remaining: totalStreamSize})
	var wantSHA [32]byte
	copy(wantSHA[:], wantHasher.Sum(nil))

	infiniteSrc := &infiniteStreamReader{closedCh: make(chan struct{})}

	router := rpc.NewRouter()
	router.Handle("sys.ping", func(_ context.Context, _ *rpc.Session, _ *rpc.Request) (rpc.Response, error) {
		return rpc.JSONResponse(map[string]bool{"pong": true}), nil
	})
	router.Handle("fs.download", func(_ context.Context, sess *rpc.Session, _ *rpc.Request) (rpc.Response, error) {
		peer, ok := PeerFromSession(sess)
		if !ok {
			return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "missing peer")
		}
		src := io.NopCloser(&deterministicPatternReader{remaining: totalStreamSize})
		meta, err := peer.RegisterReadStream("ubuntu.iso", "application/octet-stream", totalStreamSize, src, true)
		if err != nil {
			return rpc.Response{}, err
		}
		return rpc.JSONResponse(meta), nil
	})
	router.Handle("log.tail", func(_ context.Context, sess *rpc.Session, _ *rpc.Request) (rpc.Response, error) {
		peer, _ := PeerFromSession(sess)
		meta, err := peer.RegisterReadStream("app.log", "text/plain", 0, infiniteSrc, false)
		if err != nil {
			return rpc.Response{}, err
		}
		return rpc.JSONResponse(meta), nil
	})

	// Pair Host p2p.Manager and Client webrtc.PeerConnection directly via in-memory signaling channels.
	c2hSig := make(chan protocol.Message, 64)
	h2cSig := make(chan protocol.Message, 64)

	hostMgr, err := NewManager(Config{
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
	rpcDC, err := clientPC.CreateDataChannel(LabelRPC, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	rpcOpen := make(chan struct{})
	bpClient := NewBackpressureWriter(rpcDC)
	var clientRPC *rpc.Session
	clientRPC = rpc.NewSession(rpc.SessionConfig{PeerID: "c_stream"}, func(f []byte) error {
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
		c2hSig <- protocol.Message{Type: protocol.TypeICECandidate, ClientID: "c_stream", Candidate: raw}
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

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = clientPC.SetLocalDescription(offer)
	c2hSig <- protocol.Message{Type: protocol.TypeOffer, ClientID: "c_stream", SDP: offer.SDP}

	select {
	case <-rpcOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("rpc DataChannel failed to open")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Negotiate 32 MiB download stream via RPC.
	var meta StreamMetadata
	if err := clientRPC.Call(ctx, "fs.download", nil, &meta); err != nil {
		t.Fatalf("fs.download RPC failed: %v", err)
	}
	if meta.StreamID == "" || meta.Size != totalStreamSize {
		t.Fatalf("unexpected StreamMetadata: %+v", meta)
	}

	streamDC, err := clientPC.CreateDataChannel(StreamLabelPrefix+meta.StreamID, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	var gotBytes int64
	var unackedBytes int64
	gotHasher := sha256.New()
	eofResult := make(chan []byte, 1)
	streamErr := make(chan error, 1)

	streamDC.OnMessage(func(m webrtc.DataChannelMessage) {
		if len(m.Data) > MaxDataChannelFrameBytes {
			streamErr <- errors.New("received stream frame > 16 KiB")
			return
		}
		ft, body, parseErr := ParseStreamFrame(m.Data)
		if parseErr != nil {
			streamErr <- parseErr
			return
		}
		switch ft {
		case StreamFrameData:
			n := int64(len(body))
			gotBytes += n
			unackedBytes += n
			_, _ = gotHasher.Write(body)
			if unackedBytes >= StreamWindowAckStep {
				wf, _ := EncodeStreamWindow(uint32(unackedBytes))
				_ = streamDC.Send(wf)
				unackedBytes = 0
			}
		case StreamFrameEOF:
			cp := append([]byte(nil), body...)
			eofResult <- cp
			_ = streamDC.Close()
		case StreamFrameAbort:
			streamErr <- errors.New("stream aborted: " + string(body))
		}
	})

	// Concurrently fire 10 control-plane RPC pings while the 32 MiB stream is saturating SCTP!
	pingDone := make(chan error, 1)
	go func() {
		for i := 0; i < 10; i++ {
			var res map[string]bool
			if err := clientRPC.Call(ctx, "sys.ping", nil, &res); err != nil {
				pingDone <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		pingDone <- nil
	}()

	select {
	case err := <-streamErr:
		t.Fatalf("stream error: %v", err)
	case eofSHA := <-eofResult:
		if gotBytes != totalStreamSize {
			t.Fatalf("received %d bytes, want %d", gotBytes, totalStreamSize)
		}
		actualSHA := gotHasher.Sum(nil)
		if !bytes.Equal(actualSHA, wantSHA[:]) {
			t.Fatal("reassembled stream SHA-256 mismatch")
		}
		if !bytes.Equal(eofSHA, wantSHA[:]) {
			t.Fatal("EOF frame SHA-256 trailer mismatch")
		}
	case <-ctx.Done():
		t.Fatalf("timed out streaming 32 MiB (got %d / %d bytes)", gotBytes, totalStreamSize)
	}

	if err := <-pingDone; err != nil {
		t.Fatalf("concurrent control-plane RPC failed during heavy stream: %v", err)
	}

	// 2. Negotiate infinite live stream and abort from client after 64 KiB -> Host reader must close promptly.
	var tailMeta StreamMetadata
	if err := clientRPC.Call(ctx, "log.tail", nil, &tailMeta); err != nil {
		t.Fatalf("log.tail RPC failed: %v", err)
	}
	tailDC, err := clientPC.CreateDataChannel(StreamLabelPrefix+tailMeta.StreamID, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		t.Fatal(err)
	}

	var tailBytes atomic.Int64
	var abortSent atomic.Bool
	tailDC.OnMessage(func(m webrtc.DataChannelMessage) {
		ft, body, err := ParseStreamFrame(m.Data)
		if err == nil && ft == StreamFrameData {
			if tailBytes.Add(int64(len(body))) >= 64*1024 && abortSent.CompareAndSwap(false, true) {
				_ = tailDC.Send(EncodeStreamAbort("client cancelled"))
				_ = tailDC.Close()
			}
		}
	})

	select {
	case <-infiniteSrc.closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("Host infinite stream source was not closed after client ABORT")
	}
}
