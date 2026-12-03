package ws

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebSocketRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r)
		if err != nil {
			t.Errorf("Upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		var in map[string]string
		if err := conn.ReadJSON(&in); err != nil {
			t.Errorf("server ReadJSON failed: %v", err)
			return
		}
		if err := conn.WriteJSON(map[string]string{"echo": in["msg"]}); err != nil {
			t.Errorf("server WriteJSON failed: %v", err)
			return
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, err := Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	largeMsg := strings.Repeat("hello-p2p-web-", 200)
	if err := conn.WriteJSON(map[string]string{"msg": largeMsg}); err != nil {
		t.Fatalf("client WriteJSON failed: %v", err)
	}

	var out map[string]string
	if err := conn.ReadJSON(&out); err != nil {
		t.Fatalf("client ReadJSON failed: %v", err)
	}
	if out["echo"] != largeMsg {
		t.Fatalf("echo mismatch: got len %d, want len %d", len(out["echo"]), len(largeMsg))
	}
}

func TestReadFrameRejects64BitOverflowAndOversizedFrames(t *testing.T) {
	t.Run("msb_set_overflow_does_not_panic", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		serverConn := &Conn{
			netConn:         c1,
			br:              bufio.NewReader(c1),
			bw:              bufio.NewWriter(c1),
			isClient:        false,
			maxMessageBytes: DefaultMaxMessageBytes,
		}

		go func() {
			var frame [10]byte
			frame[0] = 0x80 | OpText
			frame[1] = 0x80 | 127 // masked + 64-bit length
			binary.BigEndian.PutUint64(frame[2:10], 0x8000000000000000)
			_, _ = c2.Write(frame[:])
		}()

		_, _, err := serverConn.ReadMessage()
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol for MSB-set 64-bit length, got %v", err)
		}
	})

	t.Run("huge_positive_64bit_length_rejected_before_alloc", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		serverConn := &Conn{
			netConn:         c1,
			br:              bufio.NewReader(c1),
			bw:              bufio.NewWriter(c1),
			isClient:        false,
			maxMessageBytes: DefaultMaxMessageBytes,
		}

		go func() {
			var frame [10]byte
			frame[0] = 0x80 | OpText
			frame[1] = 0x80 | 127
			binary.BigEndian.PutUint64(frame[2:10], 0x7FFFFFFFFFFFFFFF)
			_, _ = c2.Write(frame[:])
		}()

		_, _, err := serverConn.ReadMessage()
		if !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("expected ErrMessageTooLarge, got %v", err)
		}
	})

	t.Run("large_chunked_payload_roundtrip", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := Upgrade(w, r)
			if err != nil {
				t.Errorf("Upgrade failed: %v", err)
				return
			}
			defer conn.Close()
			_, data, err := conn.ReadMessage()
			if err != nil {
				t.Errorf("ReadMessage failed: %v", err)
				return
			}
			_ = conn.WriteText(data)
		}))
		defer srv.Close()

		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
		conn, err := Dial(context.Background(), wsURL, nil)
		if err != nil {
			t.Fatalf("Dial failed: %v", err)
		}
		defer conn.Close()

		// > 4096 bytes exercises the streaming read path.
		payload := strings.Repeat("A", 16384)
		if err := conn.WriteText([]byte(payload)); err != nil {
			t.Fatalf("WriteText failed: %v", err)
		}
		_, got, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		if string(got) != payload {
			t.Fatalf("payload mismatch: len=%d, want %d", len(got), len(payload))
		}
	})
}

func TestCloseDoesNotDeadlockOnBlockedWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	conn := &Conn{
		netConn:         c1,
		br:              bufio.NewReader(c1),
		bw:              bufio.NewWriterSize(c1, 64),
		isClient:        false,
		maxMessageBytes: DefaultMaxMessageBytes,
	}
	// Disable write timeout so write blocks indefinitely until Close() unblocks it.
	conn.SetWriteTimeout(0)

	writeDone := make(chan error, 1)
	go func() {
		// Peer c2 never reads, so writing >64B blocks inside net.Pipe while holding writeMu.
		writeDone <- conn.WriteText([]byte(strings.Repeat("X", 4096)))
	}()

	time.Sleep(20 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = conn.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Conn.Close() deadlocked on blocked write")
	}

	select {
	case <-writeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked WriteText did not unblock after Conn.Close()")
	}
}

func TestRFC6455FramingValidation(t *testing.T) {
	cases := []struct {
		name     string
		isClient bool
		raw      []byte
	}{
		{
			name:     "unmasked_client_frame_rejected_by_server",
			isClient: false,
			raw:      []byte{0x80 | OpText, 0x02, 'h', 'i'},
		},
		{
			name:     "masked_server_frame_rejected_by_client",
			isClient: true,
			raw:      []byte{0x80 | OpText, 0x80 | 0x02, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2},
		},
		{
			name:     "nonzero_rsv_bits_rejected",
			isClient: false,
			raw:      []byte{0x80 | 0x40 | OpText, 0x80 | 0x00, 0, 0, 0, 0},
		},
		{
			name:     "fragmented_control_frame_rejected",
			isClient: false,
			raw:      []byte{OpPing, 0x80 | 0x00, 0, 0, 0, 0}, // FIN=0 on Ping
		},
		{
			name:     "oversized_control_frame_rejected",
			isClient: false,
			raw:      []byte{0x80 | OpPing, 0x80 | 126, 0, 126},
		},
		{
			name:     "unknown_opcode_rejected",
			isClient: false,
			raw:      []byte{0x80 | 0x03, 0x80 | 0x00, 0, 0, 0, 0},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			conn := &Conn{
				netConn:         c1,
				br:              bufio.NewReader(c1),
				bw:              bufio.NewWriter(c1),
				isClient:        tc.isClient,
				maxMessageBytes: DefaultMaxMessageBytes,
			}
			go func() {
				_, _ = c2.Write(tc.raw)
			}()

			_, _, err := conn.ReadMessage()
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("expected ErrProtocol, got %v", err)
			}
		})
	}
}

func TestDialHonorsContextCancelDuringStalledHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	defer func() {
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = Dial(ctx, "ws://"+ln.Addr().String()+"/stalled", nil)
	if err == nil {
		t.Fatal("expected Dial error on stalled handshake")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Dial took too long (%s) instead of honoring ctx deadline", elapsed)
	}
}

func TestFragmentedMessageInterleavedWithPingAndFragmentCap(t *testing.T) {
	t.Run("fragmented_with_ping_reassembles_cleanly", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		// c1 acts as client (expects unmasked server frames, replies masked Pong).
		clientConn := &Conn{
			netConn:         c1,
			br:              bufio.NewReader(c1),
			bw:              bufio.NewWriter(c1),
			isClient:        true,
			maxMessageBytes: DefaultMaxMessageBytes,
		}

		pongCh := make(chan []byte, 1)
		go func() {
			// Frame 1: FIN=0, OpText, "hel"
			_, _ = c2.Write([]byte{OpText, 3, 'h', 'e', 'l'})
			// Interleaved Ping: FIN=1, OpPing, "p!"
			_, _ = c2.Write([]byte{0x80 | OpPing, 2, 'p', '!'})
			// Read back masked Pong from clientConn so pipe doesn't block.
			serverView := &Conn{
				netConn:         c2,
				br:              bufio.NewReader(c2),
				bw:              bufio.NewWriter(c2),
				isClient:        false,
				maxMessageBytes: DefaultMaxMessageBytes,
			}
			_, op, pongPayload, err := serverView.readFrame()
			if err == nil && op == OpPong {
				pongCh <- pongPayload
			}
			// Frame 2: FIN=1, OpContinuation, "lo"
			_, _ = c2.Write([]byte{0x80 | OpContinuation, 2, 'l', 'o'})
		}()

		op, got, err := clientConn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		if op != OpText || string(got) != "hello" {
			t.Fatalf("got (op=%d, %q), want (OpText, \"hello\")", op, string(got))
		}
		select {
		case p := <-pongCh:
			if string(p) != "p!" {
				t.Fatalf("unexpected pong payload %q", string(p))
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("did not receive expected Pong frame")
		}
	})

	t.Run("excessive_empty_fragments_rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		clientConn := &Conn{
			netConn:         c1,
			br:              bufio.NewReader(c1),
			bw:              bufio.NewWriter(c1),
			isClient:        true,
			maxMessageBytes: DefaultMaxMessageBytes,
		}

		go func() {
			_, _ = c2.Write([]byte{OpText, 0})
			for i := 0; i < MaxMessageFragments+2; i++ {
				if _, err := c2.Write([]byte{OpContinuation, 0}); err != nil {
					return
				}
			}
		}()

		_, _, err := clientConn.ReadMessage()
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol on excessive fragments, got %v", err)
		}
	})
}
