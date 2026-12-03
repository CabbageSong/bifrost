package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA

	DefaultMaxMessageBytes  = 2 << 20 // 2 MiB
	DefaultWriteTimeout     = 10 * time.Second
	DefaultHandshakeTimeout = 15 * time.Second
	MaxMessageFragments     = 256
	MaxControlFramesPerRead = 64
)

var (
	ErrMessageTooLarge = errors.New("websocket message too large")
	ErrProtocol        = errors.New("websocket protocol error")
)

// Conn represents a single RFC 6455 WebSocket connection.
type Conn struct {
	netConn  net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	isClient bool

	maxMessageBytes int64
	readTimeoutNs   atomic.Int64
	writeTimeoutNs  atomic.Int64
	writeMu         sync.Mutex
	closeOnce       sync.Once
}

func computeAcceptKey(secKey string) string {
	h := sha1.New()
	h.Write([]byte(secKey))
	h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// Upgrade upgrades an incoming HTTP request to a server-side WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, fmt.Errorf("%w: method %s", ErrProtocol, r.Method)
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, fmt.Errorf("%w: missing upgrade headers", ErrProtocol)
	}
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: missing Sec-WebSocket-Key", ErrProtocol)
	}
	if ver := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")); ver != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, fmt.Errorf("%w: unsupported Sec-WebSocket-Version %q", ErrProtocol, ver)
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return nil, errors.New("response writer does not support hijacking")
	}

	netConn, rw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack connection: %w", err)
	}

	accept := computeAcceptKey(secKey)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := rw.WriteString(resp); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("write upgrade response: %w", err)
	}
	if err := rw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("flush upgrade response: %w", err)
	}

	c := &Conn{
		netConn:         netConn,
		br:              rw.Reader,
		bw:              rw.Writer,
		isClient:        false,
		maxMessageBytes: DefaultMaxMessageBytes,
	}
	c.SetWriteTimeout(DefaultWriteTimeout)
	return c, nil
}

// Dial connects to a ws:// or wss:// endpoint and performs the RFC 6455 handshake.
func Dial(ctx context.Context, rawURL string, extraHeaders http.Header) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse ws url: %w", err)
	}

	var dialTLS bool
	var defaultPort string
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
		dialTLS = false
		defaultPort = "80"
	case "wss", "https":
		dialTLS = true
		defaultPort = "443"
	default:
		return nil, fmt.Errorf("unsupported websocket scheme: %s", u.Scheme)
	}

	addr := u.Host
	if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
		addr = net.JoinHostPort(u.Hostname(), defaultPort)
	}

	var netConn net.Conn
	if dialTLS {
		d := &tls.Dialer{
			Config: &tls.Config{ServerName: u.Hostname()},
		}
		netConn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		netConn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	handshakeDeadline := time.Now().Add(DefaultHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(handshakeDeadline) {
		handshakeDeadline = ctxDeadline
	}
	_ = netConn.SetDeadline(handshakeDeadline)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = netConn.Close()
	})

	keyBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		stopCancel()
		_ = netConn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	hostHeader := u.Host
	if extraHeaders != nil && extraHeaders.Get("Host") != "" {
		hostHeader = extraHeaders.Get("Host")
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&sb, "Host: %s\r\n", hostHeader)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", secKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range extraHeaders {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(netConn, sb.String()); err != nil {
		stopCancel()
		_ = netConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("write handshake request: %w", err)
	}

	br := bufio.NewReader(netConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		stopCancel()
		_ = netConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("read handshake response: %w", err)
	}
	_ = resp.Body.Close()

	if !stopCancel() {
		_ = netConn.Close()
		return nil, ctx.Err()
	}
	_ = netConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = netConn.Close()
		return nil, fmt.Errorf("unexpected handshake status: %s", resp.Status)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAcceptKey(secKey) {
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: invalid Sec-WebSocket-Accept", ErrProtocol)
	}

	c := &Conn{
		netConn:         netConn,
		br:              br,
		bw:              bufio.NewWriter(netConn),
		isClient:        true,
		maxMessageBytes: DefaultMaxMessageBytes,
	}
	c.SetWriteTimeout(DefaultWriteTimeout)
	return c, nil
}

// SetReadTimeout sets the idle read timeout refreshed before reading each frame.
// Zero or negative disables automatic read deadlines.
func (c *Conn) SetReadTimeout(d time.Duration) {
	if d <= 0 {
		c.readTimeoutNs.Store(0)
		if c.netConn != nil {
			_ = c.netConn.SetReadDeadline(time.Time{})
		}
		return
	}
	c.readTimeoutNs.Store(int64(d))
}

// SetWriteTimeout sets the per-frame write timeout.
// Zero or negative disables automatic write deadlines.
func (c *Conn) SetWriteTimeout(d time.Duration) {
	if d <= 0 {
		c.writeTimeoutNs.Store(0)
		return
	}
	c.writeTimeoutNs.Store(int64(d))
}

// WritePing sends a WebSocket Ping control frame.
func (c *Conn) WritePing(payload []byte) error {
	return c.writeFrame(OpPing, payload)
}

// ReadMessage reads a complete WebSocket data message (handling fragmentation and control frames).
func (c *Conn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var msgBuf []byte
	var dataFrames int
	var controlFrames int

	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}

		// Handle control frames inline with a cap to prevent infinite control-frame loops.
		switch op {
		case OpPing:
			controlFrames++
			if controlFrames > MaxControlFramesPerRead {
				return 0, nil, fmt.Errorf("%w: excessive consecutive control frames", ErrProtocol)
			}
			_ = c.writeFrame(OpPong, payload)
			continue
		case OpPong:
			controlFrames++
			if controlFrames > MaxControlFramesPerRead {
				return 0, nil, fmt.Errorf("%w: excessive consecutive control frames", ErrProtocol)
			}
			continue
		case OpClose:
			_ = c.writeFrame(OpClose, nil)
			return 0, nil, io.EOF
		}

		dataFrames++
		if dataFrames > MaxMessageFragments {
			return 0, nil, fmt.Errorf("%w: message exceeds maximum fragment count", ErrProtocol)
		}

		if op != OpContinuation {
			if msgOp != 0 {
				return 0, nil, fmt.Errorf("%w: unexpected non-continuation frame", ErrProtocol)
			}
			msgOp = op
		} else if msgOp == 0 {
			return 0, nil, fmt.Errorf("%w: unexpected continuation frame", ErrProtocol)
		}

		if int64(len(msgBuf)+len(payload)) > c.maxMessageBytes {
			return 0, nil, ErrMessageTooLarge
		}
		msgBuf = append(msgBuf, payload...)

		if fin {
			return msgOp, msgBuf, nil
		}
	}
}

func (c *Conn) readFrame() (fin bool, op byte, payload []byte, err error) {
	if rt := c.readTimeoutNs.Load(); rt > 0 && c.netConn != nil {
		_ = c.netConn.SetReadDeadline(time.Now().Add(time.Duration(rt)))
	}
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	fin = (hdr[0] & 0x80) != 0
	if (hdr[0] & 0x70) != 0 {
		return false, 0, nil, fmt.Errorf("%w: non-zero RSV bits", ErrProtocol)
	}
	op = hdr[0] & 0x0F
	switch op {
	case OpContinuation, OpText, OpBinary, OpClose, OpPing, OpPong:
	default:
		return false, 0, nil, fmt.Errorf("%w: unknown opcode 0x%x", ErrProtocol, op)
	}

	masked := (hdr[1] & 0x80) != 0
	if !c.isClient && !masked {
		return false, 0, nil, fmt.Errorf("%w: client frame must be masked", ErrProtocol)
	}
	if c.isClient && masked {
		return false, 0, nil, fmt.Errorf("%w: server frame must not be masked", ErrProtocol)
	}

	length := uint64(hdr[1] & 0x7F)
	if op >= 0x8 {
		if !fin {
			return false, 0, nil, fmt.Errorf("%w: fragmented control frame", ErrProtocol)
		}
		if length > 125 {
			return false, 0, nil, fmt.Errorf("%w: control frame payload exceeds 125 bytes", ErrProtocol)
		}
	}

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		if (ext[0] & 0x80) != 0 {
			return false, 0, nil, fmt.Errorf("%w: most significant bit of 64-bit length must be 0", ErrProtocol)
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if c.maxMessageBytes <= 0 || length > uint64(c.maxMessageBytes) {
		return false, 0, nil, ErrMessageTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	const maxPrealloc = 4096
	if length <= maxPrealloc {
		payload = make([]byte, length)
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
	} else {
		payload, err = io.ReadAll(io.LimitReader(c.br, int64(length)))
		if err != nil {
			return false, 0, nil, err
		}
		if uint64(len(payload)) < length {
			return false, 0, nil, io.ErrUnexpectedEOF
		}
	}

	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return fin, op, payload, nil
}

func (c *Conn) writeFrame(op byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var deadline time.Time
	if wt := c.writeTimeoutNs.Load(); wt > 0 {
		deadline = time.Now().Add(time.Duration(wt))
	}
	return c.writeFrameLocked(op, payload, deadline)
}

func (c *Conn) writeFrameLocked(op byte, payload []byte, deadline time.Time) error {
	if c.netConn != nil {
		_ = c.netConn.SetWriteDeadline(deadline)
	}

	var hdr [14]byte
	hdr[0] = 0x80 | (op & 0x0F)

	n := len(payload)
	pos := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		pos = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		pos = 10
	}

	if c.isClient {
		hdr[1] |= 0x80
		var maskKey [4]byte
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		copy(hdr[pos:pos+4], maskKey[:])
		pos += 4

		if _, err := c.bw.Write(hdr[:pos]); err != nil {
			return err
		}
		if n > 0 {
			masked := make([]byte, n)
			for i := 0; i < n; i++ {
				masked[i] = payload[i] ^ maskKey[i%4]
			}
			if _, err := c.bw.Write(masked); err != nil {
				return err
			}
		}
	} else {
		if _, err := c.bw.Write(hdr[:pos]); err != nil {
			return err
		}
		if n > 0 {
			if _, err := c.bw.Write(payload); err != nil {
				return err
			}
		}
	}

	return c.bw.Flush()
}

// WriteText writes a UTF-8 text WebSocket frame.
func (c *Conn) WriteText(data []byte) error {
	return c.writeFrame(OpText, data)
}

// WriteJSON marshals v as JSON and writes it as a text frame.
func (c *Conn) WriteJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteText(raw)
}

// ReadJSON reads the next WebSocket message and unmarshals it as JSON into v.
func (c *Conn) ReadJSON(v any) error {
	_, payload, err := c.ReadMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

// Close closes the underlying TCP connection without blocking on stalled writes.
func (c *Conn) Close() error {
	if c == nil || c.netConn == nil {
		return nil
	}
	var err error
	c.closeOnce.Do(func() {
		if c.writeMu.TryLock() {
			_ = c.writeFrameLocked(OpClose, nil, time.Now().Add(100*time.Millisecond))
			c.writeMu.Unlock()
		}
		err = c.netConn.Close()
	})
	return err
}
