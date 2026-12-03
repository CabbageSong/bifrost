package p2p

import (
	"context"
	"errors"
	"sync"
)

const (
	MaxDataChannelFrameBytes = 16 * 1024 // 16384 bytes strict per-frame ceiling
	LowWaterMark      uint64 = 64 * 1024  // 64 KiB
	HighWaterMark     uint64 = 256 * 1024 // 256 KiB
)

var (
	ErrDataChannelClosed = errors.New("datachannel closed")
	ErrFrameTooLarge     = errors.New("datachannel frame exceeds 16 KiB limit")
)

// DataChannelLike abstracts a WebRTC DataChannel for backpressure-controlled sending and unit testing.
type DataChannelLike interface {
	Send(data []byte) error
	BufferedAmount() uint64
	SetBufferedAmountLowThreshold(th uint64)
	OnBufferedAmountLow(f func())
}

// BackpressureWriter wraps a WebRTC DataChannel and enforces HighWaterMark (256 KiB) /
// LowWaterMark (64 KiB) flow control after each Send.
type BackpressureWriter struct {
	dc        DataChannelLike
	lowWater  uint64
	highWater uint64

	mu      sync.Mutex
	lowCh   chan struct{}
	closeCh chan struct{}
	once    sync.Once
}

// NewBackpressureWriter configures bufferedAmount thresholds on dc and returns a flow-controlled writer.
func NewBackpressureWriter(dc DataChannelLike) *BackpressureWriter {
	return NewBackpressureWriterWithThresholds(dc, LowWaterMark, HighWaterMark)
}

// NewBackpressureWriterWithThresholds creates a BackpressureWriter with custom thresholds.
func NewBackpressureWriterWithThresholds(dc DataChannelLike, lowWater, highWater uint64) *BackpressureWriter {
	if lowWater == 0 {
		lowWater = LowWaterMark
	}
	if highWater <= lowWater {
		highWater = HighWaterMark
	}
	w := &BackpressureWriter{
		dc:        dc,
		lowWater:  lowWater,
		highWater: highWater,
		lowCh:     make(chan struct{}, 1),
		closeCh:   make(chan struct{}),
	}
	dc.SetBufferedAmountLowThreshold(lowWater)
	dc.OnBufferedAmountLow(func() {
		select {
		case w.lowCh <- struct{}{}:
		default:
		}
	})
	return w
}

// NotifyClosed unblocks any goroutine waiting on bufferedAmountLow when the DataChannel closes.
func (w *BackpressureWriter) NotifyClosed() {
	w.once.Do(func() {
		close(w.closeCh)
	})
}

// Send writes a single frame (<= 16 KiB) to the DataChannel and pauses if bufferedAmount >= highWater
// until bufferedAmount drops to or below lowWater (or ctx/channel closes).
func (w *BackpressureWriter) Send(ctx context.Context, frame []byte) error {
	if len(frame) > MaxDataChannelFrameBytes {
		return ErrFrameTooLarge
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	select {
	case <-w.closeCh:
		return ErrDataChannelClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := w.dc.Send(frame); err != nil {
		return err
	}

	for w.dc.BufferedAmount() >= w.highWater {
		select {
		case <-w.lowCh:
		case <-w.closeCh:
			return ErrDataChannelClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
