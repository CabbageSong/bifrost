package rpc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

const (
	ProtocolVersion byte = 0x01

	HeaderSize          = 16
	MaxFrameSize        = 16 * 1024 // 16384 bytes strict DataChannel frame cap
	MaxChunkPayloadSize = MaxFrameSize - HeaderSize

	DefaultMaxMessageBytes     = 4 << 20 // 4 MiB max logical RPC message
	DefaultMaxInFlightMessages = 32
	DefaultReassemblyTTL       = 30 * time.Second
)

const (
	FrameReq  byte = 0x01
	FrameResp byte = 0x02
	FramePush byte = 0x03
	FrameErr  byte = 0x04
	FramePing byte = 0x05
	FramePong byte = 0x06
)

const (
	FlagMoreFragments byte = 0x01
	FlagIsBinary      byte = 0x02
	knownFlagsMask    byte = FlagMoreFragments | FlagIsBinary
)

var (
	ErrInvalidFrame      = errors.New("invalid rpc frame")
	ErrUnsupportedVer    = errors.New("unsupported rpc protocol version")
	ErrMessageTooLarge   = errors.New("rpc message exceeds maximum allowed size")
	ErrTooManyInFlight   = errors.New("too many concurrent fragmented rpc messages")
	ErrFragmentMismatch  = errors.New("rpc fragment sequence or metadata mismatch")
)

// FrameHeader represents the 16-byte Big-Endian header on the "rpc" DataChannel.
type FrameHeader struct {
	Version     byte
	Type        byte
	Flags       byte
	Reserved    byte
	RequestID   uint32
	TotalLength uint32
	ChunkOffset uint32
}

// Message represents a complete reassembled logical control-plane message.
type Message struct {
	Type      byte
	IsBinary  bool
	RequestID uint32
	Payload   []byte
}

func isValidFrameType(t byte) bool {
	switch t {
	case FrameReq, FrameResp, FramePush, FrameErr, FramePing, FramePong:
		return true
	default:
		return false
	}
}

// ParseFrame decodes and validates a single binary frame from the "rpc" DataChannel.
func ParseFrame(raw []byte) (FrameHeader, []byte, error) {
	if len(raw) < HeaderSize || len(raw) > MaxFrameSize {
		return FrameHeader{}, nil, fmt.Errorf("%w: frame size %d out of bounds [%d, %d]", ErrInvalidFrame, len(raw), HeaderSize, MaxFrameSize)
	}
	hdr := FrameHeader{
		Version:     raw[0],
		Type:        raw[1],
		Flags:       raw[2],
		Reserved:    raw[3],
		RequestID:   binary.BigEndian.Uint32(raw[4:8]),
		TotalLength: binary.BigEndian.Uint32(raw[8:12]),
		ChunkOffset: binary.BigEndian.Uint32(raw[12:16]),
	}
	if hdr.Version != ProtocolVersion {
		return FrameHeader{}, nil, fmt.Errorf("%w: got 0x%02x", ErrUnsupportedVer, hdr.Version)
	}
	if !isValidFrameType(hdr.Type) {
		return FrameHeader{}, nil, fmt.Errorf("%w: unknown frame type 0x%02x", ErrInvalidFrame, hdr.Type)
	}
	if (hdr.Flags &^ knownFlagsMask) != 0 {
		return FrameHeader{}, nil, fmt.Errorf("%w: unknown flags 0x%02x", ErrInvalidFrame, hdr.Flags)
	}
	if hdr.Reserved != 0 {
		return FrameHeader{}, nil, fmt.Errorf("%w: non-zero reserved byte 0x%02x", ErrInvalidFrame, hdr.Reserved)
	}
	if hdr.Type == FramePush && hdr.RequestID != 0 {
		return FrameHeader{}, nil, fmt.Errorf("%w: PUSH frame must have RequestID 0", ErrInvalidFrame)
	}
	return hdr, raw[HeaderSize:], nil
}

// SplitFrames fragments a logical message into one or more binary frames, each strictly <= 16 KiB.
func SplitFrames(frameType byte, isBinary bool, requestID uint32, payload []byte, maxMsgBytes int) ([][]byte, error) {
	if !isValidFrameType(frameType) {
		return nil, fmt.Errorf("%w: unknown frame type 0x%02x", ErrInvalidFrame, frameType)
	}
	if frameType == FramePush && requestID != 0 {
		return nil, fmt.Errorf("%w: PUSH frame must have RequestID 0", ErrInvalidFrame)
	}
	if maxMsgBytes <= 0 {
		maxMsgBytes = DefaultMaxMessageBytes
	}
	if uint64(maxMsgBytes) > math.MaxUint32 {
		maxMsgBytes = math.MaxUint32
	}
	total := len(payload)
	if total > maxMsgBytes {
		return nil, ErrMessageTooLarge
	}

	var baseFlags byte
	if isBinary {
		baseFlags |= FlagIsBinary
	}

	if total == 0 {
		frame := make([]byte, HeaderSize)
		frame[0] = ProtocolVersion
		frame[1] = frameType
		frame[2] = baseFlags
		frame[3] = 0
		binary.BigEndian.PutUint32(frame[4:8], requestID)
		binary.BigEndian.PutUint32(frame[8:12], 0)
		binary.BigEndian.PutUint32(frame[12:16], 0)
		return [][]byte{frame}, nil
	}

	numFrames := (total + MaxChunkPayloadSize - 1) / MaxChunkPayloadSize
	frames := make([][]byte, 0, numFrames)

	for offset := 0; offset < total; offset += MaxChunkPayloadSize {
		end := offset + MaxChunkPayloadSize
		flags := baseFlags
		if end < total {
			flags |= FlagMoreFragments
		} else {
			end = total
		}
		chunkLen := end - offset
		frame := make([]byte, HeaderSize+chunkLen)
		frame[0] = ProtocolVersion
		frame[1] = frameType
		frame[2] = flags
		frame[3] = 0
		binary.BigEndian.PutUint32(frame[4:8], requestID)
		binary.BigEndian.PutUint32(frame[8:12], uint32(total))
		binary.BigEndian.PutUint32(frame[12:16], uint32(offset))
		copy(frame[HeaderSize:], payload[offset:end])
		frames = append(frames, frame)
	}

	return frames, nil
}

type reassemblyKey struct {
	frameType byte
	requestID uint32
}

type partialMessage struct {
	totalLength uint32
	isBinary    bool
	buf         []byte
	expiresAt   time.Time
}

// Reassembler reassembles <= 16 KiB fragments on an ordered DataChannel into complete Messages,
// enforcing memory caps against oversized TotalLength declarations and concurrent fragment floods.
type Reassembler struct {
	mu          sync.Mutex
	maxBytes    uint32
	maxInFlight int
	ttl         time.Duration
	inflight    map[reassemblyKey]*partialMessage
}

// NewReassembler constructs a bounded frame reassembler.
func NewReassembler(maxMessageBytes int, maxInFlight int) *Reassembler {
	if maxMessageBytes <= 0 {
		maxMessageBytes = DefaultMaxMessageBytes
	}
	if uint64(maxMessageBytes) > math.MaxUint32 {
		maxMessageBytes = math.MaxUint32
	}
	if maxInFlight <= 0 {
		maxInFlight = DefaultMaxInFlightMessages
	}
	return &Reassembler{
		maxBytes:    uint32(maxMessageBytes),
		maxInFlight: maxInFlight,
		ttl:         DefaultReassemblyTTL,
		inflight:    make(map[reassemblyKey]*partialMessage),
	}
}

// Push feeds a single raw DataChannel frame into the reassembler.
// It returns a non-nil *Message once all fragments for that message have arrived.
func (r *Reassembler) Push(raw []byte) (*Message, error) {
	hdr, chunk, err := ParseFrame(raw)
	if err != nil {
		return nil, err
	}
	if hdr.TotalLength > r.maxBytes {
		return nil, ErrMessageTooLarge
	}

	more := (hdr.Flags & FlagMoreFragments) != 0
	isBin := (hdr.Flags & FlagIsBinary) != 0
	chunkLen := uint32(len(chunk))

	if chunkLen > hdr.TotalLength || hdr.ChunkOffset > hdr.TotalLength-chunkLen {
		return nil, fmt.Errorf("%w: chunk [%d, %d) exceeds total length %d", ErrFragmentMismatch, hdr.ChunkOffset, hdr.ChunkOffset+chunkLen, hdr.TotalLength)
	}

	key := reassemblyKey{frameType: hdr.Type, requestID: hdr.RequestID}
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	existing, hasExisting := r.inflight[key]
	if hasExisting && now.After(existing.expiresAt) {
		delete(r.inflight, key)
		existing = nil
		hasExisting = false
	}

	// Fast path: unfragmented single-frame message.
	if !hasExisting && !more {
		if hdr.ChunkOffset != 0 || chunkLen != hdr.TotalLength {
			return nil, fmt.Errorf("%w: invalid single-frame bounds offset=%d len=%d total=%d", ErrFragmentMismatch, hdr.ChunkOffset, chunkLen, hdr.TotalLength)
		}
		out := make([]byte, chunkLen)
		copy(out, chunk)
		return &Message{
			Type:      hdr.Type,
			IsBinary:  isBin,
			RequestID: hdr.RequestID,
			Payload:   out,
		}, nil
	}

	if !hasExisting {
		// First fragment of a multi-frame message.
		if hdr.ChunkOffset != 0 || chunkLen == 0 || chunkLen >= hdr.TotalLength {
			return nil, fmt.Errorf("%w: invalid initial fragment offset=%d len=%d total=%d", ErrFragmentMismatch, hdr.ChunkOffset, chunkLen, hdr.TotalLength)
		}
		r.pruneExpiredLocked(now)
		if len(r.inflight) >= r.maxInFlight {
			return nil, ErrTooManyInFlight
		}
		// Cap initial capacity to 64 KiB so an attacker declaring 4 MiB TotalLength
		// cannot trigger a 4 MiB allocation with a single small initial frame.
		initCap := int(hdr.TotalLength)
		if initCap > 64*1024 {
			initCap = 64 * 1024
		}
		buf := make([]byte, 0, initCap)
		buf = append(buf, chunk...)
		r.inflight[key] = &partialMessage{
			totalLength: hdr.TotalLength,
			isBinary:    isBin,
			buf:         buf,
			expiresAt:   now.Add(r.ttl),
		}
		return nil, nil
	}

	// Subsequent fragment of an existing multi-frame message.
	if hdr.TotalLength != existing.totalLength || isBin != existing.isBinary {
		delete(r.inflight, key)
		return nil, fmt.Errorf("%w: inconsistent fragment metadata", ErrFragmentMismatch)
	}
	if hdr.ChunkOffset != uint32(len(existing.buf)) {
		delete(r.inflight, key)
		return nil, fmt.Errorf("%w: expected offset %d, got %d", ErrFragmentMismatch, len(existing.buf), hdr.ChunkOffset)
	}
	if more && chunkLen == 0 {
		delete(r.inflight, key)
		return nil, fmt.Errorf("%w: empty intermediate fragment", ErrFragmentMismatch)
	}

	existing.buf = append(existing.buf, chunk...)
	existing.expiresAt = now.Add(r.ttl)
	if more {
		if uint32(len(existing.buf)) >= existing.totalLength {
			delete(r.inflight, key)
			return nil, fmt.Errorf("%w: MORE_FRAGMENTS set at end of payload", ErrFragmentMismatch)
		}
		return nil, nil
	}

	delete(r.inflight, key)
	if uint32(len(existing.buf)) != existing.totalLength {
		return nil, fmt.Errorf("%w: final length %d != expected %d", ErrFragmentMismatch, len(existing.buf), existing.totalLength)
	}
	return &Message{
		Type:      hdr.Type,
		IsBinary:  existing.isBinary,
		RequestID: hdr.RequestID,
		Payload:   existing.buf,
	}, nil
}

func (r *Reassembler) pruneExpiredLocked(now time.Time) {
	for k, p := range r.inflight {
		if now.After(p.expiresAt) {
			delete(r.inflight, k)
		}
	}
}
