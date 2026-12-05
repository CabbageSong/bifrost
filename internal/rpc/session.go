package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	DefaultMaxConcurrentRequests = 64
	maxConcurrentMultiFrameSends = 16
	asyncQueueSize               = 64
	ErrCodeTooManyRequests       = "TOO_MANY_REQUESTS"
	ErrCodeResponseTooLarge      = "RESPONSE_TOO_LARGE"
)

var ErrSessionClosed = errors.New("rpc session closed")

type requestWire struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type pushWire struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data,omitempty"`
}

type pendingCall struct {
	msg *Message
	err error
}

type controlReply struct {
	frameType byte
	isBinary  bool
	requestID uint32
	payload   []byte
}

// SessionConfig configures a bidirectional RPC control-channel Session.
type SessionConfig struct {
	PeerID                string
	Router                *Router
	MaxMessageBytes       int
	MaxInFlightFragments  int
	MaxConcurrentRequests int
}

// Session multiplexes fragmented <= 16 KiB REQ/RESP/PUSH/ERR/PING/PONG messages
// over a single ordered WebRTC "rpc" DataChannel.
type Session struct {
	peerID      string
	router      *Router
	sendFrame   func([]byte) error
	maxMsgBytes int
	reassembler *Reassembler
	reqSem      chan struct{}
	fragSendSem chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	pushSendMu sync.Mutex
	ctrlOutCh  chan controlReply
	pushInCh   chan *Message

	nextReqID atomic.Uint32
	callsMu   sync.Mutex
	calls     map[uint32]chan pendingCall
	pings     map[uint32]chan []byte

	pushMu       sync.RWMutex
	pushHandlers map[string][]func(json.RawMessage)

	stateMu     sync.RWMutex
	authToken   string
	authSubject string
	meta        map[string]any
}

// NewSession constructs a new RPC Session over sendFrame.
func NewSession(cfg SessionConfig, sendFrame func([]byte) error) *Session {
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.MaxConcurrentRequests <= 0 {
		cfg.MaxConcurrentRequests = DefaultMaxConcurrentRequests
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		peerID:       cfg.PeerID,
		router:       cfg.Router,
		sendFrame:    sendFrame,
		maxMsgBytes:  cfg.MaxMessageBytes,
		reassembler:  NewReassembler(cfg.MaxMessageBytes, cfg.MaxInFlightFragments),
		reqSem:       make(chan struct{}, cfg.MaxConcurrentRequests),
		fragSendSem:  make(chan struct{}, maxConcurrentMultiFrameSends),
		ctx:          ctx,
		cancel:       cancel,
		ctrlOutCh:    make(chan controlReply, asyncQueueSize),
		pushInCh:     make(chan *Message, asyncQueueSize),
		calls:        make(map[uint32]chan pendingCall),
		pings:        make(map[uint32]chan []byte),
		pushHandlers: make(map[string][]func(json.RawMessage)),
		meta:         make(map[string]any),
	}
	go s.controlWriteWorker()
	go s.pushDispatchWorker()
	return s
}

func (s *Session) controlWriteWorker() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case item := <-s.ctrlOutCh:
			_ = s.sendLogical(item.frameType, item.isBinary, item.requestID, item.payload)
		}
	}
}

func (s *Session) pushDispatchWorker() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.pushInCh:
			s.dispatchPushSync(msg)
		}
	}
}

func (s *Session) enqueueControlReply(frameType byte, isBinary bool, requestID uint32, payload []byte) {
	select {
	case <-s.ctx.Done():
	case s.ctrlOutCh <- controlReply{
		frameType: frameType,
		isBinary:  isBinary,
		requestID: requestID,
		payload:   payload,
	}:
	default:
		// Control outbound queue saturated; drop non-critical reply rather than deadlocking readLoop.
	}
}

func (s *Session) enqueueErrorReply(requestID uint32, err error) {
	wireErr := toWireError(err)
	raw, marshalErr := json.Marshal(wireErr)
	if marshalErr != nil {
		raw = []byte(`{"code":"INTERNAL_ERROR","message":"internal server error"}`)
	}
	s.enqueueControlReply(FrameErr, false, requestID, raw)
}

// PeerID returns the peer identifier (e.g. signaling client_id) associated with this session.
func (s *Session) PeerID() string {
	return s.peerID
}

// Context returns a context canceled when the Session closes.
func (s *Session) Context() context.Context {
	return s.ctx
}

// SetAuthToken records authenticated state on the session.
func (s *Session) SetAuthToken(token, subject string) {
	s.stateMu.Lock()
	s.authToken = token
	s.authSubject = subject
	s.stateMu.Unlock()
}

// AuthToken returns the session's bound authentication token, if any.
func (s *Session) AuthToken() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.authToken
}

// Subject returns the authenticated user/principal name on this session, if any.
func (s *Session) Subject() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.authSubject
}

// SetMeta stores an arbitrary key-value pair scoped to this session.
func (s *Session) SetMeta(key string, val any) {
	s.stateMu.Lock()
	s.meta[key] = val
	s.stateMu.Unlock()
}

// GetMeta retrieves a session-scoped value by key.
func (s *Session) GetMeta(key string) (any, bool) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	v, ok := s.meta[key]
	return v, ok
}

// Close terminates the session and fails any pending outbound calls.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.callsMu.Lock()
		for id, ch := range s.calls {
			ch <- pendingCall{err: ErrSessionClosed}
			delete(s.calls, id)
		}
		for id, ch := range s.pings {
			close(ch)
			delete(s.pings, id)
		}
		s.callsMu.Unlock()
	})
	return nil
}

// HandleRawFrame feeds a single raw DataChannel binary frame into the session.
// It never performs synchronous network writes or user callbacks on the caller's readLoop goroutine.
func (s *Session) HandleRawFrame(raw []byte) error {
	if s.ctx.Err() != nil {
		return ErrSessionClosed
	}
	msg, err := s.reassembler.Push(raw)
	if err != nil {
		return err
	}
	if msg == nil {
		return nil
	}

	switch msg.Type {
	case FramePing:
		s.enqueueControlReply(FramePong, msg.IsBinary, msg.RequestID, msg.Payload)
	case FramePong:
		s.resolvePing(msg.RequestID, msg.Payload)
	case FrameReq:
		s.handleIncomingRequest(msg)
	case FrameResp, FrameErr:
		s.resolveCall(msg)
	case FramePush:
		select {
		case <-s.ctx.Done():
		case s.pushInCh <- msg:
		default:
		}
	}
	return nil
}

func (s *Session) handleIncomingRequest(msg *Message) {
	if s.router == nil {
		s.enqueueErrorReply(msg.RequestID, NewError(ErrCodeMethodNotFound, "rpc router not configured"))
		return
	}
	if msg.IsBinary {
		s.enqueueErrorReply(msg.RequestID, NewError(ErrCodeBadRequest, "REQ frame must use JSON envelope"))
		return
	}

	select {
	case s.reqSem <- struct{}{}:
	default:
		s.enqueueErrorReply(msg.RequestID, NewError(ErrCodeTooManyRequests, "too many concurrent rpc requests"))
		return
	}

	go func() {
		defer func() {
			<-s.reqSem
			if r := recover(); r != nil {
				_ = s.sendError(msg.RequestID, NewError(ErrCodeInternal, "internal server error"))
			}
		}()

		var wire requestWire
		if err := json.Unmarshal(msg.Payload, &wire); err != nil || wire.Method == "" {
			_ = s.sendError(msg.RequestID, NewError(ErrCodeBadRequest, "invalid rpc request envelope"))
			return
		}

		resp, err := s.router.Dispatch(s.ctx, s, &Request{
			RequestID: msg.RequestID,
			Method:    wire.Method,
			Params:    wire.Params,
			Subject:   s.Subject(),
		})
		if s.ctx.Err() != nil {
			return
		}
		if err != nil {
			_ = s.sendError(msg.RequestID, err)
			return
		}

		if resp.IsBinary {
			if sendErr := s.sendLogical(FrameResp, true, msg.RequestID, resp.Binary); errors.Is(sendErr, ErrMessageTooLarge) {
				_ = s.sendError(msg.RequestID, NewError(ErrCodeResponseTooLarge, "response exceeds maximum RPC message size"))
			}
			return
		}
		encoded, marshalErr := json.Marshal(resp.Data)
		if marshalErr != nil {
			_ = s.sendError(msg.RequestID, fmt.Errorf("encode response: %w", marshalErr))
			return
		}
		if sendErr := s.sendLogical(FrameResp, false, msg.RequestID, encoded); errors.Is(sendErr, ErrMessageTooLarge) {
			_ = s.sendError(msg.RequestID, NewError(ErrCodeResponseTooLarge, "response exceeds maximum RPC message size"))
		}
	}()
}

func (s *Session) sendError(requestID uint32, err error) error {
	wireErr := toWireError(err)
	raw, marshalErr := json.Marshal(wireErr)
	if marshalErr != nil {
		raw = []byte(`{"code":"INTERNAL_ERROR","message":"internal server error"}`)
	}
	return s.sendLogical(FrameErr, false, requestID, raw)
}

// Push sends an asynchronous server push notification (RequestID=0) to the peer.
func (s *Session) Push(event string, data any) error {
	if s.ctx.Err() != nil {
		return ErrSessionClosed
	}
	rawData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal push data: %w", err)
	}
	env, err := json.Marshal(pushWire{
		Event: event,
		Data:  rawData,
	})
	if err != nil {
		return err
	}
	return s.sendLogical(FramePush, false, 0, env)
}

// OnPush registers a callback invoked when a PUSH frame for event arrives.
func (s *Session) OnPush(event string, fn func(raw json.RawMessage)) {
	s.pushMu.Lock()
	s.pushHandlers[event] = append(s.pushHandlers[event], fn)
	s.pushMu.Unlock()
}

func (s *Session) dispatchPushSync(msg *Message) {
	if msg.IsBinary {
		return
	}
	var env pushWire
	if err := json.Unmarshal(msg.Payload, &env); err != nil || env.Event == "" {
		return
	}
	s.pushMu.RLock()
	handlers := make([]func(json.RawMessage), len(s.pushHandlers[env.Event]))
	copy(handlers, s.pushHandlers[env.Event])
	s.pushMu.RUnlock()

	for _, fn := range handlers {
		func() {
			defer func() { _ = recover() }()
			fn(env.Data)
		}()
	}
}

// Call invokes a remote RPC method and unmarshals its JSON response into result (if non-nil).
func (s *Session) Call(ctx context.Context, method string, params any, result any) error {
	msg, err := s.callRaw(ctx, method, params)
	if err != nil {
		return err
	}
	if msg.IsBinary {
		return errors.New("unexpected binary response for JSON Call; use CallBinary")
	}
	if result != nil && len(msg.Payload) > 0 {
		if err := json.Unmarshal(msg.Payload, result); err != nil {
			return fmt.Errorf("unmarshal rpc response: %w", err)
		}
	}
	return nil
}

// CallBinary invokes a remote RPC method and returns its raw binary payload.
func (s *Session) CallBinary(ctx context.Context, method string, params any) ([]byte, error) {
	msg, err := s.callRaw(ctx, method, params)
	if err != nil {
		return nil, err
	}
	return msg.Payload, nil
}

func (s *Session) callRaw(ctx context.Context, method string, params any) (*Message, error) {
	if s.ctx.Err() != nil {
		return nil, ErrSessionClosed
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}
	payload, err := json.Marshal(requestWire{
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return nil, err
	}

	reqID := s.allocRequestID()
	waitCh := make(chan pendingCall, 1)

	s.callsMu.Lock()
	if s.ctx.Err() != nil {
		s.callsMu.Unlock()
		return nil, ErrSessionClosed
	}
	s.calls[reqID] = waitCh
	s.callsMu.Unlock()

	if err := s.sendLogical(FrameReq, false, reqID, payload); err != nil {
		s.callsMu.Lock()
		delete(s.calls, reqID)
		s.callsMu.Unlock()
		return nil, err
	}

	select {
	case res := <-waitCh:
		if res.err != nil {
			return nil, res.err
		}
		if res.msg.Type == FrameErr {
			var rpcErr Error
			if jsonErr := json.Unmarshal(res.msg.Payload, &rpcErr); jsonErr != nil {
				return nil, NewError(ErrCodeInternal, string(res.msg.Payload))
			}
			return nil, &rpcErr
		}
		return res.msg, nil
	case <-ctx.Done():
		s.callsMu.Lock()
		delete(s.calls, reqID)
		s.callsMu.Unlock()
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, ErrSessionClosed
	}
}

// Ping sends a PING control frame and waits for the matching PONG.
func (s *Session) Ping(ctx context.Context, payload []byte) ([]byte, error) {
	if s.ctx.Err() != nil {
		return nil, ErrSessionClosed
	}
	reqID := s.allocRequestID()
	ch := make(chan []byte, 1)

	s.callsMu.Lock()
	if s.ctx.Err() != nil {
		s.callsMu.Unlock()
		return nil, ErrSessionClosed
	}
	s.pings[reqID] = ch
	s.callsMu.Unlock()

	if err := s.sendLogical(FramePing, true, reqID, payload); err != nil {
		s.callsMu.Lock()
		delete(s.pings, reqID)
		s.callsMu.Unlock()
		return nil, err
	}

	select {
	case out, ok := <-ch:
		if !ok {
			return nil, ErrSessionClosed
		}
		return out, nil
	case <-ctx.Done():
		s.callsMu.Lock()
		delete(s.pings, reqID)
		s.callsMu.Unlock()
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, ErrSessionClosed
	}
}

func (s *Session) allocRequestID() uint32 {
	for {
		id := s.nextReqID.Add(1)
		if id != 0 {
			return id
		}
	}
}

func (s *Session) resolveCall(msg *Message) {
	s.callsMu.Lock()
	ch, ok := s.calls[msg.RequestID]
	if ok {
		delete(s.calls, msg.RequestID)
	}
	s.callsMu.Unlock()
	if ok {
		ch <- pendingCall{msg: msg}
	}
}

func (s *Session) resolvePing(reqID uint32, payload []byte) {
	s.callsMu.Lock()
	ch, ok := s.pings[reqID]
	if ok {
		delete(s.pings, reqID)
	}
	s.callsMu.Unlock()
	if ok {
		ch <- payload
	}
}

func (s *Session) sendLogical(frameType byte, isBinary bool, requestID uint32, payload []byte) error {
	frames, err := SplitFrames(frameType, isBinary, requestID, payload, s.maxMsgBytes)
	if err != nil {
		return err
	}

	// PUSH frames share RequestID=0, so serialize multi-frame/concurrent pushes to prevent interleaving.
	if frameType == FramePush {
		s.pushSendMu.Lock()
		defer s.pushSendMu.Unlock()
	} else if len(frames) > 1 {
		// Bound concurrent multi-frame streams below peer's DefaultMaxInFlightMessages (32)
		// while allowing single-frame PING/PONG/ERR/small-RPC frames to interleave without head-of-line blocking.
		select {
		case <-s.ctx.Done():
			return ErrSessionClosed
		case s.fragSendSem <- struct{}{}:
			defer func() { <-s.fragSendSem }()
		}
	}

	for _, f := range frames {
		if s.ctx.Err() != nil {
			return ErrSessionClosed
		}
		if err := s.sendFrame(f); err != nil {
			return err
		}
	}
	return nil
}
