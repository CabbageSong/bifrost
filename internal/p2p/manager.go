package p2p

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/rpc"
	"github.com/pion/webrtc/v4"
)

const (
	LabelRPC = "rpc"

	DefaultMaxPeers             = 64
	DefaultHandshakeTimeout     = 20 * time.Second
	DefaultDisconnectedGrace    = 10 * time.Second
	DefaultSignalCloseGrace     = 3 * time.Second
	MaxPendingICECandidates     = 64
	sessionMetaPeerKey          = "_p2p_peer"
)

var (
	ErrTURNForbidden  = errors.New("TURN relay servers are strictly forbidden; only stun:/stuns: URLs are allowed")
	ErrTooManyPeers   = errors.New("maximum concurrent WebRTC peers reached")
	ErrDuplicateOffer = errors.New("duplicate SDP offer for existing client_id")
)

// ParseSTUNServers validates and converts STUN URL strings into webrtc.ICEServer entries.
// Any turn: or turns: URL is rejected to enforce the pure-P2P architecture boundary.
func ParseSTUNServers(urls []string) ([]webrtc.ICEServer, error) {
	var clean []string
	for _, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		if err := ValidateICEURL(u); err != nil {
			return nil, err
		}
		clean = append(clean, u)
	}
	if len(clean) == 0 {
		return nil, nil
	}
	return []webrtc.ICEServer{{URLs: clean}}, nil
}

// ValidateICEServers ensures every configured ICE server URL uses stun: or stuns: only.
func ValidateICEServers(servers []webrtc.ICEServer) error {
	for _, s := range servers {
		if s.Username != "" || s.Credential != nil {
			return ErrTURNForbidden
		}
		for _, u := range s.URLs {
			if err := ValidateICEURL(u); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateICEURL verifies u is a valid RFC 7064 stun: or stuns: URI and never turn:/turns:.
func ValidateICEURL(u string) error {
	trimmed := strings.TrimSpace(u)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "turn:") || strings.HasPrefix(lower, "turns:") {
		return fmt.Errorf("%w: %q", ErrTURNForbidden, u)
	}
	if !strings.HasPrefix(lower, "stun:") && !strings.HasPrefix(lower, "stuns:") {
		return fmt.Errorf("unsupported ICE server URL scheme in %q (must be stun: or stuns:)", u)
	}
	rest := trimmed[strings.IndexByte(trimmed, ':')+1:]
	if rest == "" || strings.HasPrefix(rest, "//") || strings.ContainsAny(rest, "/?# \t\r\n") {
		return fmt.Errorf("invalid STUN URI authority in %q", u)
	}
	return nil
}

// PeerFromSession retrieves the *Peer bound to an active *rpc.Session.
func PeerFromSession(sess *rpc.Session) (*Peer, bool) {
	if sess == nil {
		return nil, false
	}
	v, ok := sess.GetMeta(sessionMetaPeerKey)
	if !ok {
		return nil, false
	}
	p, ok := v.(*Peer)
	return p, ok
}

// Config configures the Host-side WebRTC PeerManager.
type Config struct {
	ICEServers        []webrtc.ICEServer
	Router            *rpc.Router
	MaxPeers          int
	MaxStreamsPerPeer int
	StreamOpenTimeout time.Duration
	HandshakeTimeout  time.Duration
	DisconnectedGrace time.Duration
	SignalCloseGrace  time.Duration
	SignalSend        func(msg protocol.Message) error
	OnDataChannel     func(peer *Peer, dc *webrtc.DataChannel)
	Logger            *log.Logger
}

// Peer represents a single browser client connected (or connecting) to the Host via WebRTC.
type Peer struct {
	id         string
	pc         *webrtc.PeerConnection
	mgr        *Manager
	rpcBound   atomic.Bool
	rpcReady   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once

	rpcMu   sync.RWMutex
	rpcSess *rpc.Session

	candMu        sync.Mutex
	remoteDescSet bool
	pendingCands  []webrtc.ICECandidateInit

	timerMu          sync.Mutex
	handshakeTimer   *time.Timer
	disconnectTimer  *time.Timer
	signalGraceTimer *time.Timer
}

// ID returns the signaling client_id of this peer.
func (p *Peer) ID() string {
	return p.id
}

// PeerConnection returns the underlying Pion RTCPeerConnection.
func (p *Peer) PeerConnection() *webrtc.PeerConnection {
	return p.pc
}

// RPCSession returns the active RPC control session once the "rpc" DataChannel has opened.
func (p *Peer) RPCSession() *rpc.Session {
	p.rpcMu.RLock()
	defer p.rpcMu.RUnlock()
	return p.rpcSess
}

// CreateDataChannel opens a new DataChannel (e.g. "stream:<id>") on this peer's PeerConnection.
func (p *Peer) CreateDataChannel(label string, opts *webrtc.DataChannelInit) (*webrtc.DataChannel, error) {
	if p.closed.Load() {
		return nil, errors.New("peer closed")
	}
	return p.pc.CreateDataChannel(label, opts)
}

// RegisterReadStream registers an outbound stream source for this peer and returns metadata
// with a unique stream_id for the browser client to open "stream:<stream_id>".
func (p *Peer) RegisterReadStream(filename, mime string, size int64, rc io.ReadCloser, withSHA256 bool) (StreamMetadata, error) {
	if p.mgr == nil || p.mgr.streams == nil {
		if rc != nil {
			_ = rc.Close()
		}
		return StreamMetadata{}, errors.New("stream manager not initialized")
	}
	return p.mgr.streams.RegisterReadStream(p, filename, mime, size, rc, withSHA256)
}

// Close tears down the PeerConnection, RPC session, active streams, and associated timers.
func (p *Peer) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.stopTimers()

		if p.mgr != nil && p.mgr.streams != nil {
			p.mgr.streams.CleanupPeer(p.id)
		}

		p.rpcMu.Lock()
		sess := p.rpcSess
		p.rpcSess = nil
		p.rpcMu.Unlock()
		if sess != nil {
			_ = sess.Close()
		}

		if p.pc != nil {
			err = p.pc.Close()
		}
		if p.mgr != nil {
			p.mgr.removePeerIfMatch(p.id, p)
		}
	})
	return err
}

func (p *Peer) stopTimers() {
	p.timerMu.Lock()
	defer p.timerMu.Unlock()
	if p.handshakeTimer != nil {
		p.handshakeTimer.Stop()
	}
	if p.disconnectTimer != nil {
		p.disconnectTimer.Stop()
	}
	if p.signalGraceTimer != nil {
		p.signalGraceTimer.Stop()
	}
}

// Manager manages Host-side pure-P2P WebRTC PeerConnections, RPC sessions, and dynamic stream channels.
type Manager struct {
	cfg     Config
	api     *webrtc.API
	streams *StreamManager
	log     *log.Logger

	signalMu   sync.RWMutex
	signalSend func(msg protocol.Message) error

	mu    sync.RWMutex
	peers map[string]*Peer
}

// NewManager validates pure-STUN configuration and returns a new Host WebRTC Manager.
func NewManager(cfg Config) (*Manager, error) {
	if err := ValidateICEServers(cfg.ICEServers); err != nil {
		return nil, err
	}
	if cfg.MaxPeers <= 0 {
		cfg.MaxPeers = DefaultMaxPeers
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.DisconnectedGrace <= 0 {
		cfg.DisconnectedGrace = DefaultDisconnectedGrace
	}
	if cfg.SignalCloseGrace <= 0 {
		cfg.SignalCloseGrace = DefaultSignalCloseGrace
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	// Bound per-peer SCTP receive buffer (512 KiB) and use an empty MediaEngine
	// (data-channels only) to prevent memory amplification by unauthenticated peers.
	var se webrtc.SettingEngine
	se.SetSCTPMaxReceiveBufferSize(512 * 1024)
	me := &webrtc.MediaEngine{}
	api := webrtc.NewAPI(
		webrtc.WithSettingEngine(se),
		webrtc.WithMediaEngine(me),
	)

	return &Manager{
		cfg:        cfg,
		api:        api,
		streams:    NewStreamManager(cfg.MaxStreamsPerPeer, cfg.StreamOpenTimeout),
		log:        logger,
		signalSend: cfg.SignalSend,
		peers:      make(map[string]*Peer),
	}, nil
}

// Streams returns the dynamic stream DataChannel manager.
func (m *Manager) Streams() *StreamManager {
	return m.streams
}

// SetSignalSender updates the callback used to send SDP answers and ICE candidates to Server.
// This allows surviving P2P PeerConnections to persist seamlessly across signaling reconnects.
func (m *Manager) SetSignalSender(fn func(msg protocol.Message) error) {
	m.signalMu.Lock()
	m.signalSend = fn
	m.signalMu.Unlock()
}

func (m *Manager) sendSignal(msg protocol.Message) error {
	m.signalMu.RLock()
	fn := m.signalSend
	m.signalMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(msg)
}

// PeerCount returns the current number of tracked peers.
func (m *Manager) PeerCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.peers)
}

// GetPeer looks up a tracked peer by clientID.
func (m *Manager) GetPeer(clientID string) (*Peer, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[clientID]
	return p, ok
}

// HandleOffer creates a new PeerConnection for clientID, applies the remote SDP offer,
// gathers/relays Trickle ICE candidates, and sends back an SDP answer.
func (m *Manager) HandleOffer(clientID, sdp string) error {
	if clientID == "" || strings.TrimSpace(sdp) == "" {
		return errors.New("missing client_id or offer sdp")
	}

	m.mu.RLock()
	_, dup := m.peers[clientID]
	full := len(m.peers) >= m.cfg.MaxPeers
	m.mu.RUnlock()
	if dup {
		return ErrDuplicateOffer
	}
	if full {
		return ErrTooManyPeers
	}

	// Construct PeerConnection (including DTLS certificate generation) outside m.mu.
	pc, err := m.api.NewPeerConnection(webrtc.Configuration{
		ICEServers: m.cfg.ICEServers,
	})
	if err != nil {
		return fmt.Errorf("create peer connection: %w", err)
	}

	peer := &Peer{
		id:  clientID,
		pc:  pc,
		mgr: m,
	}

	m.mu.Lock()
	if _, exists := m.peers[clientID]; exists {
		m.mu.Unlock()
		_ = pc.Close()
		return ErrDuplicateOffer
	}
	if len(m.peers) >= m.cfg.MaxPeers {
		m.mu.Unlock()
		_ = pc.Close()
		return ErrTooManyPeers
	}
	peer.timerMu.Lock()
	peer.handshakeTimer = time.AfterFunc(m.cfg.HandshakeTimeout, func() {
		if !peer.rpcReady.Load() {
			m.log.Printf("peer %s handshake timed out, closing", clientID)
			_ = peer.Close()
		}
	})
	peer.timerMu.Unlock()
	m.peers[clientID] = peer
	m.mu.Unlock()

	m.setupPeerCallbacks(peer)

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  sdp,
	}); err != nil {
		_ = peer.Close()
		return fmt.Errorf("set remote offer: %w", err)
	}

	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = peer.Close()
		return fmt.Errorf("create answer: %w", err)
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = peer.Close()
		return fmt.Errorf("set local answer: %w", err)
	}

	// Flush any Trickle ICE candidates that arrived while SetRemoteDescription was running.
	peer.candMu.Lock()
	peer.remoteDescSet = true
	queued := peer.pendingCands
	peer.pendingCands = nil
	peer.candMu.Unlock()

	for _, c := range queued {
		if addErr := pc.AddICECandidate(c); addErr != nil {
			m.log.Printf("peer %s add buffered ice candidate error: %v", clientID, addErr)
		}
	}

	if err := m.sendSignal(protocol.Message{
		Type:     protocol.TypeAnswer,
		ClientID: clientID,
		SDP:      answer.SDP,
	}); err != nil {
		_ = peer.Close()
		return fmt.Errorf("send answer signal: %w", err)
	}
	return nil
}

// HandleICECandidate adds or buffers a remote Trickle ICE candidate for clientID.
func (m *Manager) HandleICECandidate(clientID string, rawCandidate json.RawMessage) error {
	if clientID == "" || len(rawCandidate) == 0 || string(rawCandidate) == "null" {
		return nil
	}
	peer, ok := m.GetPeer(clientID)
	if !ok {
		return nil
	}

	var init webrtc.ICECandidateInit
	if err := json.Unmarshal(rawCandidate, &init); err != nil {
		return fmt.Errorf("unmarshal ice candidate: %w", err)
	}
	if strings.TrimSpace(init.Candidate) == "" {
		// End-of-candidates notification; safe to ignore.
		return nil
	}

	peer.candMu.Lock()
	if !peer.remoteDescSet {
		if len(peer.pendingCands) < MaxPendingICECandidates {
			peer.pendingCands = append(peer.pendingCands, init)
		}
		peer.candMu.Unlock()
		return nil
	}
	peer.candMu.Unlock()

	return peer.pc.AddICECandidate(init)
}

// HandleClientSignalDisconnected handles Server's client_disconnected notification.
// Once P2P "rpc" is open, the browser intentionally closes signaling WS, so active P2P peers
// MUST remain open; only unestablished half-open peers are cleaned up after a short grace window.
func (m *Manager) HandleClientSignalDisconnected(clientID string) {
	peer, ok := m.GetPeer(clientID)
	if !ok {
		return
	}
	if peer.rpcReady.Load() {
		return
	}

	peer.timerMu.Lock()
	if peer.signalGraceTimer == nil && !peer.closed.Load() {
		peer.signalGraceTimer = time.AfterFunc(m.cfg.SignalCloseGrace, func() {
			if !peer.rpcReady.Load() {
				_ = peer.Close()
			}
		})
	}
	peer.timerMu.Unlock()
}

// CleanupHalfOpenPeers closes peers that have not yet completed P2P connection establishment
// (e.g. when the Host's signaling WebSocket disconnects), while keeping established P2P peers alive.
func (m *Manager) CleanupHalfOpenPeers() {
	m.mu.RLock()
	var halfOpen []*Peer
	for _, p := range m.peers {
		if !p.rpcReady.Load() {
			halfOpen = append(halfOpen, p)
		}
	}
	m.mu.RUnlock()

	for _, p := range halfOpen {
		_ = p.Close()
	}
}

// CloseAll closes every tracked peer connection (used on Host shutdown).
func (m *Manager) CloseAll() {
	m.mu.RLock()
	all := make([]*Peer, 0, len(m.peers))
	for _, p := range m.peers {
		all = append(all, p)
	}
	m.mu.RUnlock()

	for _, p := range all {
		_ = p.Close()
	}
}

func (m *Manager) removePeerIfMatch(clientID string, target *Peer) {
	m.mu.Lock()
	if cur, ok := m.peers[clientID]; ok && cur == target {
		delete(m.peers, clientID)
	}
	m.mu.Unlock()
}

func (m *Manager) setupPeerCallbacks(peer *Peer) {
	pc := peer.pc

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil || peer.closed.Load() {
			return
		}
		raw, err := json.Marshal(c.ToJSON())
		if err != nil {
			return
		}
		_ = m.sendSignal(protocol.Message{
			Type:      protocol.TypeICECandidate,
			ClientID:  peer.id,
			Candidate: raw,
		})
	})

	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		switch state {
		case webrtc.PeerConnectionStateConnecting, webrtc.PeerConnectionStateConnected:
			peer.timerMu.Lock()
			if peer.disconnectTimer != nil {
				peer.disconnectTimer.Stop()
				peer.disconnectTimer = nil
			}
			peer.timerMu.Unlock()

		case webrtc.PeerConnectionStateDisconnected:
			peer.timerMu.Lock()
			if peer.disconnectTimer == nil && !peer.closed.Load() {
				var t *time.Timer
				t = time.AfterFunc(m.cfg.DisconnectedGrace, func() {
					peer.timerMu.Lock()
					if peer.disconnectTimer == t {
						peer.disconnectTimer = nil
					}
					peer.timerMu.Unlock()
					if pc.ConnectionState() == webrtc.PeerConnectionStateDisconnected {
						m.log.Printf("peer %s remained disconnected past grace period, closing", peer.id)
						_ = peer.Close()
					}
				})
				peer.disconnectTimer = t
			}
			peer.timerMu.Unlock()

		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			_ = peer.Close()
		}
	})

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		if peer.closed.Load() {
			_ = dc.Close()
			return
		}
		if dc.Label() == LabelRPC {
			if !dc.Ordered() || dc.MaxPacketLifeTime() != nil || dc.MaxRetransmits() != nil {
				m.log.Printf("peer %s opened unordered/unreliable rpc channel, rejecting", peer.id)
				_ = dc.Close()
				_ = peer.Close()
				return
			}
			if !peer.rpcBound.CompareAndSwap(false, true) {
				// Reject duplicate "rpc" control channels from the same peer.
				_ = dc.Close()
				return
			}
			m.attachRPCChannel(peer, dc)
			return
		}

		if m.streams != nil && m.streams.HandleDataChannel(peer, dc) {
			return
		}
		if m.cfg.OnDataChannel != nil {
			m.cfg.OnDataChannel(peer, dc)
		} else {
			_ = dc.Close()
		}
	})
}

func (m *Manager) attachRPCChannel(peer *Peer, dc *webrtc.DataChannel) {
	bpWriter := NewBackpressureWriter(dc)

	var sess *rpc.Session
	sess = rpc.NewSession(rpc.SessionConfig{
		PeerID: peer.id,
		Router: m.cfg.Router,
	}, func(frame []byte) error {
		return bpWriter.Send(sess.Context(), frame)
	})
	sess.SetMeta(sessionMetaPeerKey, peer)

	peer.rpcMu.Lock()
	if peer.closed.Load() {
		peer.rpcMu.Unlock()
		bpWriter.NotifyClosed()
		_ = sess.Close()
		_ = dc.Close()
		return
	}
	peer.rpcSess = sess
	peer.rpcMu.Unlock()

	dc.OnOpen(func() {
		if peer.closed.Load() {
			return
		}
		peer.rpcReady.Store(true)
		peer.timerMu.Lock()
		if peer.handshakeTimer != nil {
			peer.handshakeTimer.Stop()
		}
		if peer.signalGraceTimer != nil {
			peer.signalGraceTimer.Stop()
		}
		peer.timerMu.Unlock()
		m.log.Printf("peer %s P2P rpc DataChannel open", peer.id)
	})

	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		if msg.IsString {
			m.log.Printf("peer %s sent non-binary frame on rpc channel, closing peer", peer.id)
			_ = peer.Close()
			return
		}
		if err := sess.HandleRawFrame(msg.Data); err != nil {
			m.log.Printf("peer %s rpc protocol error (%v), closing peer", peer.id, err)
			_ = peer.Close()
		}
	})

	dc.OnClose(func() {
		bpWriter.NotifyClosed()
		_ = sess.Close()
		_ = peer.Close()
	})
}
