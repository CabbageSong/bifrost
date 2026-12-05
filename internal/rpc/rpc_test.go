package rpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSplitAndReassemble16KBFrames(t *testing.T) {
	sizes := []int{0, 1, MaxChunkPayloadSize - 1, MaxChunkPayloadSize, MaxChunkPayloadSize + 1, 100 * 1024}

	for _, sz := range sizes {
		payload := make([]byte, sz)
		if sz > 0 {
			_, _ = rand.Read(payload)
		}

		frames, err := SplitFrames(FrameResp, true, 42, payload, DefaultMaxMessageBytes)
		if err != nil {
			t.Fatalf("SplitFrames(size=%d) failed: %v", sz, err)
		}

		r := NewReassembler(DefaultMaxMessageBytes, DefaultMaxInFlightMessages)
		var got *Message
		for i, f := range frames {
			if len(f) > MaxFrameSize {
				t.Fatalf("frame %d size %d exceeds 16KB MaxFrameSize (%d)", i, len(f), MaxFrameSize)
			}
			msg, err := r.Push(f)
			if err != nil {
				t.Fatalf("Push(size=%d, frame=%d/%d) failed: %v", sz, i, len(frames), err)
			}
			if i < len(frames)-1 && msg != nil {
				t.Fatalf("premature message completion at frame %d/%d", i, len(frames))
			}
			if i == len(frames)-1 {
				got = msg
			}
		}

		if got == nil || !got.IsBinary || got.RequestID != 42 || !bytes.Equal(got.Payload, payload) {
			t.Fatalf("reassembled message mismatch for size=%d", sz)
		}
	}
}

func TestReassemblerRejectsMalformedAndMaliciousFrames(t *testing.T) {
	r := NewReassembler(64*1024, 2)

	// 1. Oversized frame > 16KB rejected.
	if _, err := r.Push(make([]byte, MaxFrameSize+1)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on >16KB frame, got %v", err)
	}

	// 2. Wrong version rejected.
	badVer := make([]byte, HeaderSize)
	badVer[0] = 0x02
	badVer[1] = FrameReq
	if _, err := r.Push(badVer); !errors.Is(err, ErrUnsupportedVer) {
		t.Fatalf("expected ErrUnsupportedVer, got %v", err)
	}

	// 3. Declared TotalLength exceeding maxMessageBytes rejected without allocating huge buffer.
	huge := make([]byte, HeaderSize+4)
	huge[0] = ProtocolVersion
	huge[1] = FrameReq
	huge[2] = FlagMoreFragments
	binary.BigEndian.PutUint32(huge[4:8], 1)
	binary.BigEndian.PutUint32(huge[8:12], 100<<20) // 100 MiB
	if _, err := r.Push(huge); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge, got %v", err)
	}

	// 4. PUSH with non-zero RequestID rejected.
	badPush := make([]byte, HeaderSize)
	badPush[0] = ProtocolVersion
	badPush[1] = FramePush
	binary.BigEndian.PutUint32(badPush[4:8], 9)
	if _, err := r.Push(badPush); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on PUSH with RequestID!=0, got %v", err)
	}

	// 5. Too many concurrent in-flight fragmented messages rejected.
	makeFirstFrag := func(reqID uint32) []byte {
		f := make([]byte, HeaderSize+4)
		f[0] = ProtocolVersion
		f[1] = FrameReq
		f[2] = FlagMoreFragments
		binary.BigEndian.PutUint32(f[4:8], reqID)
		binary.BigEndian.PutUint32(f[8:12], 100)
		return f
	}
	if _, err := r.Push(makeFirstFrag(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Push(makeFirstFrag(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Push(makeFirstFrag(3)); !errors.Is(err, ErrTooManyInFlight) {
		t.Fatalf("expected ErrTooManyInFlight, got %v", err)
	}
}

func TestSessionMultiplexingAuthMiddlewareBinaryAndPush(t *testing.T) {
	router := NewRouter()
	auth := NewTokenAuthenticator(time.Hour, "auth.login", "sys.ping")
	router.Use(auth.Middleware())

	router.Handle("auth.login", func(_ context.Context, sess *Session, req *Request) (Response, error) {
		var p struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := req.DecodeParams(&p); err != nil {
			return Response{}, err
		}
		if !ConstantTimeEqual(p.User, "admin") || !ConstantTimeEqual(p.Pass, "secret") {
			return Response{}, NewError(ErrCodeUnauthorized, "invalid credentials")
		}
		tok := auth.IssueToken(sess, p.User)
		return JSONResponse(map[string]string{"token": tok}), nil
	})

	router.Handle("blob.echo", func(_ context.Context, _ *Session, req *Request) (Response, error) {
		var p struct {
			Size int `json:"size"`
		}
		if err := req.DecodeParams(&p); err != nil {
			return Response{}, err
		}
		buf := bytes.Repeat([]byte{0xAB}, p.Size)
		return BinaryResponse(buf), nil
	})

	router.Handle("who.am.i", func(_ context.Context, _ *Session, req *Request) (Response, error) {
		return JSONResponse(map[string]string{"subject": req.Subject}), nil
	})

	router.Handle("boom.panic", func(_ context.Context, _ *Session, _ *Request) (Response, error) {
		panic("unexpected handler crash")
	})

	router.Handle("blob.oversized", func(_ context.Context, _ *Session, _ *Request) (Response, error) {
		return BinaryResponse(make([]byte, DefaultMaxMessageBytes+64)), nil
	})

	// Wire two in-memory sessions directly across simulated ordered frame queues.
	var hostSess, clientSess *Session
	c2h := make(chan []byte, 256)
	h2c := make(chan []byte, 256)

	hostSess = NewSession(SessionConfig{PeerID: "c_test", Router: router}, func(f []byte) error {
		cp := append([]byte(nil), f...)
		h2c <- cp
		return nil
	})
	clientSess = NewSession(SessionConfig{PeerID: "client"}, func(f []byte) error {
		cp := append([]byte(nil), f...)
		c2h <- cp
		return nil
	})
	defer hostSess.Close()
	defer clientSess.Close()

	go func() {
		for f := range c2h {
			_ = hostSess.HandleRawFrame(f)
		}
	}()
	go func() {
		for f := range h2c {
			_ = clientSess.HandleRawFrame(f)
		}
	}()
	defer func() {
		close(c2h)
		close(h2c)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. Ping/Pong works.
	pong, err := clientSess.Ping(ctx, []byte("hello"))
	if err != nil || string(pong) != "hello" {
		t.Fatalf("Ping got (%q, %v)", string(pong), err)
	}

	// 2. Unauthenticated call to protected method is blocked by middleware.
	err = clientSess.Call(ctx, "blob.echo", map[string]any{"size": 10}, nil)
	var rpcErr *Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeUnauthorized {
		t.Fatalf("expected UNAUTHORIZED before login, got %v", err)
	}

	// 3. Login issues token.
	var loginRes struct {
		Token string `json:"token"`
	}
	if err := clientSess.Call(ctx, "auth.login", map[string]string{"user": "admin", "pass": "secret"}, &loginRes); err != nil {
		t.Fatalf("auth.login failed: %v", err)
	}
	if loginRes.Token == "" {
		t.Fatal("expected non-empty token")
	}

	// 4. Forged explicit token in params is still rejected even on authenticated session.
	err = clientSess.Call(ctx, "blob.echo", map[string]any{"size": 10, "token": "forged"}, nil)
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeUnauthorized {
		t.Fatalf("expected UNAUTHORIZED on forged token, got %v", err)
	}

	// 5. Concurrent multi-fragment (>16KB) binary RPC calls succeed cleanly.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		wantSize := 40*1024 + i*111 // spans 3+ 16KB frames each
		go func(sz int) {
			defer wg.Done()
			data, callErr := clientSess.CallBinary(ctx, "blob.echo", map[string]any{"size": sz, "token": loginRes.Token})
			if callErr != nil {
				t.Errorf("CallBinary(%d) failed: %v", sz, callErr)
				return
			}
			if len(data) != sz {
				t.Errorf("CallBinary(%d) got len %d", sz, len(data))
			}
		}(wantSize)
	}
	wg.Wait()

	// 6. Server Push notification (>16KB) arrives intact on client, AND calling RPC inside OnPush does not self-deadlock!
	pushCh := make(chan string, 1)
	clientSess.OnPush("sys.notice", func(raw json.RawMessage) {
		var who struct {
			Subject string `json:"subject"`
		}
		if callErr := clientSess.Call(ctx, "who.am.i", map[string]string{"token": loginRes.Token}, &who); callErr != nil {
			t.Errorf("Call inside OnPush failed: %v", callErr)
			return
		}
		var s string
		_ = json.Unmarshal(raw, &s)
		pushCh <- who.Subject + ":" + s
	})
	bigNotice := string(bytes.Repeat([]byte("P"), 35*1024))
	if err := hostSess.Push("sys.notice", bigNotice); err != nil {
		t.Fatalf("Push failed: %v", err)
	}
	select {
	case gotNotice := <-pushCh:
		if gotNotice != "admin:"+bigNotice {
			t.Fatalf("push payload mismatch: len=%d", len(gotNotice))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for server push")
	}

	// 7. Handler panic is recovered cleanly and returns sanitized INTERNAL_ERROR.
	err = clientSess.Call(ctx, "boom.panic", map[string]string{"token": loginRes.Token}, nil)
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeInternal || rpcErr.Message != "internal server error" {
		t.Fatalf("expected sanitized INTERNAL_ERROR on handler panic, got %v", err)
	}

	// 8. Oversized response (> MaxMessageBytes) returns RESPONSE_TOO_LARGE instead of hanging caller.
	_, err = clientSess.CallBinary(ctx, "blob.oversized", map[string]string{"token": loginRes.Token})
	if !errors.As(err, &rpcErr) || rpcErr.Code != ErrCodeResponseTooLarge {
		t.Fatalf("expected RESPONSE_TOO_LARGE, got %v", err)
	}
}
