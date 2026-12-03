package p2p

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

const (
	StreamLabelPrefix  = "stream:"
	MaxStreamChunkSize = MaxDataChannelFrameBytes - 1 // 16383 bytes (1B header + 16383B payload = 16384B)

	StreamFrameData  byte = 0x01
	StreamFrameEOF   byte = 0x02
	StreamFrameAbort byte = 0x03

	DefaultMaxStreamsPerPeer = 8
	DefaultStreamOpenTimeout = 60 * time.Second
	streamEOFCloseGrace      = 5 * time.Second
)

var (
	ErrInvalidStreamFrame = errors.New("invalid stream frame")
	ErrTooManyStreams     = errors.New("maximum concurrent streams per peer reached")
	ErrStreamNotFound     = errors.New("stream ticket not found or expired")
)

// StreamMetadata is returned over the "rpc" control channel prior to opening "stream:<stream_id>".
type StreamMetadata struct {
	StreamID string `json:"stream_id"`
	Filename string `json:"filename,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Mime     string `json:"mime,omitempty"`
}

// EncodeStreamData builds a DATA (0x01) stream frame (strictly <= 16 KiB).
func EncodeStreamData(chunk []byte) ([]byte, error) {
	if len(chunk) == 0 || len(chunk) > MaxStreamChunkSize {
		return nil, fmt.Errorf("%w: DATA payload length %d out of bounds [1, %d]", ErrInvalidStreamFrame, len(chunk), MaxStreamChunkSize)
	}
	frame := make([]byte, 1+len(chunk))
	frame[0] = StreamFrameData
	copy(frame[1:], chunk)
	return frame, nil
}

// EncodeStreamEOF builds an EOF (0x02) stream frame with an optional 32-byte SHA-256 digest.
func EncodeStreamEOF(sum *[32]byte) []byte {
	if sum == nil {
		return []byte{StreamFrameEOF}
	}
	frame := make([]byte, 1+32)
	frame[0] = StreamFrameEOF
	copy(frame[1:], sum[:])
	return frame
}

// EncodeStreamAbort builds an ABORT (0x03) stream frame carrying a UTF-8 error message.
func EncodeStreamAbort(reason string) []byte {
	msg := []byte(reason)
	if len(msg) > MaxStreamChunkSize {
		msg = msg[:MaxStreamChunkSize]
	}
	frame := make([]byte, 1+len(msg))
	frame[0] = StreamFrameAbort
	copy(frame[1:], msg)
	return frame
}

// ParseStreamFrame decodes a single raw binary frame on a "stream:<id>" DataChannel.
func ParseStreamFrame(raw []byte) (frameType byte, payload []byte, err error) {
	if len(raw) < 1 || len(raw) > MaxDataChannelFrameBytes {
		return 0, nil, fmt.Errorf("%w: frame length %d out of bounds [1, %d]", ErrInvalidStreamFrame, len(raw), MaxDataChannelFrameBytes)
	}
	ft := raw[0]
	body := raw[1:]
	switch ft {
	case StreamFrameData:
		if len(body) == 0 {
			return 0, nil, fmt.Errorf("%w: empty DATA frame", ErrInvalidStreamFrame)
		}
		return ft, body, nil
	case StreamFrameEOF:
		if len(body) != 0 && len(body) != 32 {
			return 0, nil, fmt.Errorf("%w: EOF payload length must be 0 or 32, got %d", ErrInvalidStreamFrame, len(body))
		}
		return ft, body, nil
	case StreamFrameAbort:
		return ft, body, nil
	default:
		return 0, nil, fmt.Errorf("%w: unknown stream frame type 0x%02x", ErrInvalidStreamFrame, ft)
	}
}

type streamTicket struct {
	streamID     string
	peerID       string
	rc           io.ReadCloser
	withSHA256   bool
	cancel       context.CancelFunc
	ctx          context.Context
	openTimer    *time.Timer
	opened       bool
	closeCleanup sync.Once
}

func (t *streamTicket) releaseSource() {
	t.closeCleanup.Do(func() {
		if t.openTimer != nil {
			t.openTimer.Stop()
		}
		t.cancel()
		if t.rc != nil {
			_ = t.rc.Close()
		}
	})
}

// StreamManager coordinates dynamic "stream:<stream_id>" DataChannels negotiated via RPC.
type StreamManager struct {
	mu               sync.Mutex
	maxPerPeer       int
	openTimeout      time.Duration
	tickets          map[string]*streamTicket
	peerStreamCounts map[string]int
}

// NewStreamManager constructs a StreamManager with bounded per-peer stream quotas.
func NewStreamManager(maxStreamsPerPeer int, openTimeout time.Duration) *StreamManager {
	if maxStreamsPerPeer <= 0 {
		maxStreamsPerPeer = DefaultMaxStreamsPerPeer
	}
	if openTimeout <= 0 {
		openTimeout = DefaultStreamOpenTimeout
	}
	return &StreamManager{
		maxPerPeer:       maxStreamsPerPeer,
		openTimeout:      openTimeout,
		tickets:          make(map[string]*streamTicket),
		peerStreamCounts: make(map[string]int),
	}
}

// RegisterReadStream registers an outbound stream source for peer and returns StreamMetadata
// containing a unique stream_id. The client subsequently opens DataChannel("stream:<stream_id>").
func (sm *StreamManager) RegisterReadStream(peer *Peer, filename, mime string, size int64, rc io.ReadCloser, withSHA256 bool) (StreamMetadata, error) {
	if peer == nil || peer.closed.Load() {
		if rc != nil {
			_ = rc.Close()
		}
		return StreamMetadata{}, errors.New("peer is not active")
	}
	if rc == nil {
		return StreamMetadata{}, errors.New("nil stream reader")
	}

	streamID := randomStreamID()
	peerID := peer.ID()

	sm.mu.Lock()
	if sm.peerStreamCounts[peerID] >= sm.maxPerPeer {
		sm.mu.Unlock()
		_ = rc.Close()
		return StreamMetadata{}, ErrTooManyStreams
	}

	ctx, cancel := context.WithCancel(context.Background())
	ticket := &streamTicket{
		streamID:   streamID,
		peerID:     peerID,
		rc:         rc,
		withSHA256: withSHA256,
		cancel:     cancel,
		ctx:        ctx,
	}
	ticket.openTimer = time.AfterFunc(sm.openTimeout, func() {
		sm.abortPendingIfUnopened(streamID)
	})

	sm.tickets[streamID] = ticket
	sm.peerStreamCounts[peerID]++
	sm.mu.Unlock()

	return StreamMetadata{
		StreamID: streamID,
		Filename: filename,
		Size:     size,
		Mime:     mime,
	}, nil
}

func (sm *StreamManager) abortPendingIfUnopened(streamID string) {
	sm.mu.Lock()
	t, ok := sm.tickets[streamID]
	if !ok || t.opened {
		sm.mu.Unlock()
		return
	}
	delete(sm.tickets, streamID)
	sm.decrementPeerCountLocked(t.peerID)
	sm.mu.Unlock()

	t.releaseSource()
}

// CleanupPeer cancels and releases all pending or active streams belonging to peerID.
func (sm *StreamManager) CleanupPeer(peerID string) {
	sm.mu.Lock()
	var toRelease []*streamTicket
	for id, t := range sm.tickets {
		if t.peerID == peerID {
			toRelease = append(toRelease, t)
			delete(sm.tickets, id)
		}
	}
	delete(sm.peerStreamCounts, peerID)
	sm.mu.Unlock()

	for _, t := range toRelease {
		t.releaseSource()
	}
}

func (sm *StreamManager) finishTicket(streamID string) {
	sm.mu.Lock()
	t, ok := sm.tickets[streamID]
	if ok {
		delete(sm.tickets, streamID)
		sm.decrementPeerCountLocked(t.peerID)
	}
	sm.mu.Unlock()

	if ok {
		t.releaseSource()
	}
}

func (sm *StreamManager) decrementPeerCountLocked(peerID string) {
	cur := sm.peerStreamCounts[peerID]
	if cur <= 1 {
		delete(sm.peerStreamCounts, peerID)
	} else {
		sm.peerStreamCounts[peerID] = cur - 1
	}
}

// HandleDataChannel attaches a client-initiated "stream:<stream_id>" DataChannel to its registered ticket
// and pumps <= 16 KiB chunks with HighWater/LowWater bufferedAmount backpressure.
func (sm *StreamManager) HandleDataChannel(peer *Peer, dc *webrtc.DataChannel) bool {
	label := dc.Label()
	if !strings.HasPrefix(label, StreamLabelPrefix) {
		return false
	}
	streamID := strings.TrimPrefix(label, StreamLabelPrefix)
	if streamID == "" {
		_ = dc.Close()
		return true
	}

	// Stream channels MUST be reliable and ordered so file chunks arrive intact and in sequence.
	if !dc.Ordered() || dc.MaxPacketLifeTime() != nil || dc.MaxRetransmits() != nil {
		_ = dc.Close()
		return true
	}

	sm.mu.Lock()
	ticket, ok := sm.tickets[streamID]
	if !ok || ticket.opened || ticket.peerID != peer.ID() {
		sm.mu.Unlock()
		_ = dc.Close()
		return true
	}
	ticket.opened = true
	if ticket.openTimer != nil {
		ticket.openTimer.Stop()
	}
	sm.mu.Unlock()

	bpWriter := NewBackpressureWriter(dc)

	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		if msg.IsString {
			ticket.cancel()
			_ = dc.Close()
			return
		}
		ft, _, err := ParseStreamFrame(msg.Data)
		if err != nil || ft == StreamFrameAbort {
			ticket.cancel()
			_ = dc.Close()
		}
	})

	dc.OnClose(func() {
		bpWriter.NotifyClosed()
		sm.finishTicket(streamID)
	})

	dc.OnOpen(func() {
		go sm.pumpOutboundStream(ticket, dc, bpWriter)
	})

	return true
}

func (sm *StreamManager) pumpOutboundStream(ticket *streamTicket, dc *webrtc.DataChannel, bpWriter *BackpressureWriter) {
	defer sm.finishTicket(ticket.streamID)

	var hasher hash.Hash
	if ticket.withSHA256 {
		hasher = sha256.New()
	}

	frameBuf := make([]byte, 1+MaxStreamChunkSize)
	frameBuf[0] = StreamFrameData

	for {
		if ticket.ctx.Err() != nil {
			_ = dc.Close()
			return
		}

		n, readErr := ticket.rc.Read(frameBuf[1:])
		if n > 0 {
			if hasher != nil {
				_, _ = hasher.Write(frameBuf[1 : 1+n])
			}
			if sendErr := bpWriter.Send(ticket.ctx, frameBuf[:1+n]); sendErr != nil {
				_ = dc.Close()
				return
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				var eofFrame []byte
				if hasher != nil {
					var sum [32]byte
					copy(sum[:], hasher.Sum(nil))
					eofFrame = EncodeStreamEOF(&sum)
				} else {
					eofFrame = EncodeStreamEOF(nil)
				}
				if sendErr := bpWriter.Send(ticket.ctx, eofFrame); sendErr != nil {
					_ = dc.Close()
					return
				}
				// Allow receiver to read EOF and initiate close, with a bounded fallback close timer.
				time.AfterFunc(streamEOFCloseGrace, func() {
					_ = dc.Close()
				})
				return
			}

			if ticket.ctx.Err() == nil {
				abortFrame := EncodeStreamAbort("stream read error")
				_ = bpWriter.Send(context.Background(), abortFrame)
				time.AfterFunc(500*time.Millisecond, func() {
					_ = dc.Close()
				})
			} else {
				_ = dc.Close()
			}
			return
		}
	}
}

func randomStreamID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return "s_" + hex.EncodeToString(b[:])
}
