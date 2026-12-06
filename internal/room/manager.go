package room

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/ws"
)

const (
	DefaultClientSendQueueSize = 32
	DefaultMaxClientsPerRoom   = 64
)

var (
	ErrRoomNotFound       = errors.New("room not found")
	ErrHostNotBound       = errors.New("host_id is not bound to any room")
	ErrRoomOffline        = errors.New("room is offline")
	ErrRoomFull           = errors.New("room signaling client limit reached")
	ErrP2PDisabled        = errors.New("room is static-only (P2P disabled)")
	ErrModeNotAllowed     = errors.New("registration mode not allowed for this room")
	ErrInvalidUploadToken = errors.New("invalid or expired upload token")
	ErrHostDisconnected   = errors.New("host signaling connection closed before activation")
)

// Binding configures how a room_id is served and authenticated.
// In rooms.json, each entry can be either a host_id string shorthand
// or a structured Binding object (supporting static/no-P2P or server-local static_dir rooms).
type Binding struct {
	HostID    string `json:"host_id,omitempty"`
	Mode      string `json:"mode,omitempty"`       // "", "p2p", or "static"
	StaticDir string `json:"static_dir,omitempty"` // optional pure local directory on Server (no P2P, no keepalive)
}

// StaticRoom stores a persisted bundle-backed static (non-P2P) room that remains online without keepalive.
type StaticRoom struct {
	RoomID       string `json:"room_id"`
	HostID       string `json:"host_id,omitempty"`
	BundleSHA256 string `json:"bundle_sha256"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ClientSession represents an active browser signaling connection with an isolated outbound queue.
type ClientSession struct {
	ID     string
	Conn   *ws.Conn
	SendCh chan protocol.Message
}

// OnlineRoom holds runtime state for a registered and connected P2P room.
type OnlineRoom struct {
	RoomID       string
	HostID       string
	BundleSHA256 string
	HostConn     *ws.Conn
	Clients      map[string]*ClientSession
}

// PendingUpload tracks a one-time upload token issued when a bundle is not cached.
type PendingUpload struct {
	Token        string
	RoomID       string
	HostID       string
	BundleSHA256 string
	Mode         string
	HostConn     *ws.Conn
	ExpiresAt    time.Time
}

// Manager maintains static room bindings, active P2P rooms, persistent static rooms, and pending uploads.
type Manager struct {
	mu                sync.RWMutex
	persistMu         sync.Mutex
	stateFile         string
	bindings          map[string]Binding
	hostToRoom        map[string]string
	onlineRooms       map[string]*OnlineRoom
	staticRooms       map[string]*StaticRoom
	uploadTokens      map[string]*PendingUpload
	claimedHosts      map[string]*ws.Conn
	claimedBundles    map[string]string
	maxClientsPerRoom int
}

// NewManager constructs a room Manager from a simple room_id -> host_id map.
func NewManager(bindings map[string]string) (*Manager, error) {
	cfg := make(map[string]Binding, len(bindings))
	for roomID, hostID := range bindings {
		cfg[roomID] = Binding{HostID: hostID}
	}
	return NewManagerWithBindings(cfg)
}

// NewManagerWithBindings constructs a room Manager supporting both P2P and static/local room bindings.
func NewManagerWithBindings(rawBindings map[string]Binding) (*Manager, error) {
	bindings := make(map[string]Binding, len(rawBindings))
	hostToRoom := make(map[string]string, len(rawBindings))

	for rawRoomID, rawBinding := range rawBindings {
		roomID := normalizeRoomID(rawRoomID)
		if !isValidRoomID(roomID) {
			return nil, fmt.Errorf("invalid room_id %q", rawRoomID)
		}
		if _, dup := bindings[roomID]; dup {
			return nil, fmt.Errorf("duplicate room_id %q", roomID)
		}

		mode := strings.ToLower(strings.TrimSpace(rawBinding.Mode))
		if mode != "" && mode != protocol.RoomModeP2P && mode != protocol.RoomModeStatic {
			return nil, fmt.Errorf("invalid mode %q for room %q (must be empty, %q, or %q)", rawBinding.Mode, roomID, protocol.RoomModeP2P, protocol.RoomModeStatic)
		}

		hostID := strings.ToLower(strings.TrimSpace(rawBinding.HostID))
		staticDir := strings.TrimSpace(rawBinding.StaticDir)

		if staticDir != "" {
			if hostID != "" {
				return nil, fmt.Errorf("room %q cannot specify both static_dir and host_id", roomID)
			}
			if mode == protocol.RoomModeP2P {
				return nil, fmt.Errorf("room %q with static_dir cannot use mode %q", roomID, protocol.RoomModeP2P)
			}
			absDir, err := filepath.Abs(staticDir)
			if err != nil {
				return nil, fmt.Errorf("resolve static_dir for room %q: %w", roomID, err)
			}
			realDir, err := filepath.EvalSymlinks(absDir)
			if err != nil {
				return nil, fmt.Errorf("eval static_dir for room %q: %w", roomID, err)
			}
			st, err := os.Stat(realDir)
			if err != nil || !st.IsDir() {
				return nil, fmt.Errorf("static_dir %q for room %q is not a directory", staticDir, roomID)
			}
			idxStat, err := os.Stat(filepath.Join(realDir, "index.html"))
			if err != nil || idxStat.IsDir() {
				return nil, fmt.Errorf("static_dir %q for room %q does not contain index.html", staticDir, roomID)
			}
			bindings[roomID] = Binding{
				Mode:      protocol.RoomModeStatic,
				StaticDir: realDir,
			}
			continue
		}

		if _, err := auth.DecodeHostID(hostID); err != nil {
			return nil, fmt.Errorf("invalid host_id for room %q: %w", roomID, err)
		}
		if prevRoom, exists := hostToRoom[hostID]; exists {
			return nil, fmt.Errorf("host_id %s already bound to room %q", hostID, prevRoom)
		}
		bindings[roomID] = Binding{
			HostID: hostID,
			Mode:   mode,
		}
		hostToRoom[hostID] = roomID
	}

	return &Manager{
		bindings:          bindings,
		hostToRoom:        hostToRoom,
		onlineRooms:       make(map[string]*OnlineRoom),
		staticRooms:       make(map[string]*StaticRoom),
		uploadTokens:      make(map[string]*PendingUpload),
		claimedHosts:      make(map[string]*ws.Conn),
		claimedBundles:    make(map[string]string),
		maxClientsPerRoom: DefaultMaxClientsPerRoom,
	}, nil
}

// SetMaxClientsPerRoom configures the maximum concurrent signaling clients per room.
func (m *Manager) SetMaxClientsPerRoom(limit int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		m.maxClientsPerRoom = DefaultMaxClientsPerRoom
		return
	}
	m.maxClientsPerRoom = limit
}

// LoadManagerFromFile reads rooms.json (supporting both "room": "host_id" and Binding objects).
func LoadManagerFromFile(path string) (*Manager, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rooms file: %w", err)
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("parse rooms json: %w", err)
	}

	bindings := make(map[string]Binding, len(rawMap))
	for roomID, rawVal := range rawMap {
		var hostStr string
		if err := json.Unmarshal(rawVal, &hostStr); err == nil {
			bindings[roomID] = Binding{HostID: hostStr}
			continue
		}
		var b Binding
		if err := json.Unmarshal(rawVal, &b); err != nil {
			return nil, fmt.Errorf("parse room binding %q: %w", roomID, err)
		}
		bindings[roomID] = b
	}
	return NewManagerWithBindings(bindings)
}

// SetStateFile configures the file path used to persist published static (non-P2P) rooms.
func (m *Manager) SetStateFile(path string) {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	m.stateFile = strings.TrimSpace(path)
	m.mu.Unlock()
}

// LoadStaticState restores persisted static rooms whose bindings and cached bundles are still valid.
func (m *Manager) LoadStaticState(hasBundle func(sha string) bool) (int, error) {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.RLock()
	stateFile := m.stateFile
	m.mu.RUnlock()
	if stateFile == "" {
		return 0, nil
	}

	data, err := os.ReadFile(stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read static rooms state %q: %w", stateFile, err)
	}

	var saved map[string]*StaticRoom
	if err := json.Unmarshal(data, &saved); err != nil {
		return 0, fmt.Errorf("parse static rooms state %q: %w", stateFile, err)
	}

	validBundles := make(map[string]bool)
	if hasBundle != nil {
		for _, sr := range saved {
			if sr == nil || sr.BundleSHA256 == "" {
				continue
			}
			if _, seen := validBundles[sr.BundleSHA256]; !seen {
				validBundles[sr.BundleSHA256] = hasBundle(sr.BundleSHA256)
			}
		}
	}

	m.mu.Lock()
	restored := 0
	for rawID, sr := range saved {
		if sr == nil || sr.BundleSHA256 == "" {
			continue
		}
		roomID := normalizeRoomID(rawID)
		b, bound := m.bindings[roomID]
		if !bound || b.StaticDir != "" {
			continue
		}
		if b.HostID != "" && strings.ToLower(strings.TrimSpace(sr.HostID)) != b.HostID {
			continue
		}
		if b.Mode == protocol.RoomModeP2P {
			continue
		}
		if hasBundle != nil && !validBundles[sr.BundleSHA256] {
			continue
		}
		m.staticRooms[roomID] = &StaticRoom{
			RoomID:       roomID,
			HostID:       b.HostID,
			BundleSHA256: sr.BundleSHA256,
			UpdatedAt:    sr.UpdatedAt,
		}
		restored++
	}
	m.mu.Unlock()

	return restored, nil
}

func (m *Manager) persistStaticState() error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.RLock()
	stateFile := m.stateFile
	if stateFile == "" {
		m.mu.RUnlock()
		return nil
	}
	snapshot := make(map[string]*StaticRoom, len(m.staticRooms))
	for k, v := range m.staticRooms {
		cp := *v
		snapshot[k] = &cp
	}
	m.mu.RUnlock()

	encoded, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(stateFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".static-state-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, stateFile); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isValidRoomID(id string) bool {
	if len(id) == 0 || len(id) > 63 {
		return false
	}
	if id[0] == '-' || id[len(id)-1] == '-' {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// LookupRoomByHostID returns the room_id bound to hostID.
func (m *Manager) LookupRoomByHostID(hostID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	roomID, ok := m.hostToRoom[strings.ToLower(strings.TrimSpace(hostID))]
	if !ok {
		return "", ErrHostNotBound
	}
	return roomID, nil
}

// CanRegisterMode verifies whether roomID allows registering with mode ("p2p" or "static").
func (m *Manager) CanRegisterMode(roomID, mode string) bool {
	roomID = normalizeRoomID(roomID)
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.bindings[roomID]
	if !ok || b.StaticDir != "" {
		return false
	}
	if b.Mode == "" {
		return true
	}
	return b.Mode == mode
}

// IsBoundRoom returns true if roomID exists in the static binding table.
func (m *Manager) IsBoundRoom(roomID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.bindings[normalizeRoomID(roomID)]
	return ok
}

func normalizeRoomID(roomID string) string {
	return strings.ToLower(strings.TrimSpace(roomID))
}

// ClaimRoomWithBundle records hostConn and its target bundle SHA-256 as the latest
// authenticated session for roomID, displacing any older pending or online host session.
func (m *Manager) ClaimRoomWithBundle(roomID, bundleSHA256 string, hostConn *ws.Conn) {
	roomID = normalizeRoomID(roomID)

	m.mu.Lock()
	prevClaim := m.claimedHosts[roomID]
	m.claimedHosts[roomID] = hostConn
	if bundleSHA256 != "" {
		m.claimedBundles[roomID] = bundleSHA256
	} else {
		delete(m.claimedBundles, roomID)
	}

	for tok, pending := range m.uploadTokens {
		if pending.RoomID == roomID && pending.HostConn != hostConn {
			delete(m.uploadTokens, tok)
		}
	}

	var displacedRoom *OnlineRoom
	if cur, ok := m.onlineRooms[roomID]; ok && cur.HostConn != hostConn {
		displacedRoom = cur
		delete(m.onlineRooms, roomID)
	}
	m.mu.Unlock()

	if prevClaim != nil && prevClaim != hostConn {
		_ = prevClaim.Close()
	}
	closeReplacedRoom(displacedRoom, hostConn)
}

// ClaimRoom records hostConn as the latest authenticated session for roomID.
func (m *Manager) ClaimRoom(roomID string, hostConn *ws.Conn) {
	m.ClaimRoomWithBundle(roomID, "", hostConn)
}

// ActivateRoom marks a room online in P2P mode with the specified bundle SHA-256 and host connection.
func (m *Manager) ActivateRoom(roomID, hostID, bundleSHA256 string, hostConn *ws.Conn) {
	roomID = normalizeRoomID(roomID)

	m.mu.Lock()
	prevClaim := m.claimedHosts[roomID]
	m.claimedHosts[roomID] = hostConn
	for tok, pending := range m.uploadTokens {
		if pending.RoomID == roomID && pending.HostConn != hostConn {
			delete(m.uploadTokens, tok)
		}
	}
	_, wasStatic := m.staticRooms[roomID]
	delete(m.staticRooms, roomID)
	old := m.assignOnlineRoomLocked(roomID, hostID, bundleSHA256, hostConn)
	m.mu.Unlock()

	if prevClaim != nil && prevClaim != hostConn {
		_ = prevClaim.Close()
	}
	closeReplacedRoom(old, hostConn)
	if wasStatic {
		_ = m.persistStaticState()
	}
}

// PublishStaticRoom activates a room in persistent static-only (no-P2P, no-keepalive) mode.
func (m *Manager) PublishStaticRoom(roomID, hostID, bundleSHA256 string) error {
	return m.PublishStaticRoomForSession(roomID, hostID, bundleSHA256, nil)
}

// PublishStaticRoomForSession activates a static room while preserving keepConn until caller sends TypeRegistered.
func (m *Manager) PublishStaticRoomForSession(roomID, hostID, bundleSHA256 string, keepConn *ws.Conn) error {
	roomID = normalizeRoomID(roomID)

	m.mu.Lock()
	b, ok := m.bindings[roomID]
	if !ok || b.StaticDir != "" || (b.Mode != "" && b.Mode != protocol.RoomModeStatic) {
		m.mu.Unlock()
		return ErrModeNotAllowed
	}

	prevStatic, hadPrevStatic := m.staticRooms[roomID]
	entry := &StaticRoom{
		RoomID:       roomID,
		HostID:       hostID,
		BundleSHA256: bundleSHA256,
		UpdatedAt:    time.Now().Unix(),
	}
	m.staticRooms[roomID] = entry
	m.mu.Unlock()

	if err := m.persistStaticState(); err != nil {
		m.mu.Lock()
		if m.staticRooms[roomID] == entry {
			if hadPrevStatic {
				m.staticRooms[roomID] = prevStatic
			} else {
				delete(m.staticRooms, roomID)
			}
		}
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	prevClaim := m.claimedHosts[roomID]
	delete(m.claimedHosts, roomID)
	delete(m.claimedBundles, roomID)
	for tok, pending := range m.uploadTokens {
		if pending.RoomID == roomID {
			delete(m.uploadTokens, tok)
		}
	}
	oldOnline := m.onlineRooms[roomID]
	delete(m.onlineRooms, roomID)
	m.mu.Unlock()

	if prevClaim != nil && prevClaim != keepConn {
		_ = prevClaim.Close()
	}
	closeReplacedRoom(oldOnline, nil)
	return nil
}

// ActivateUploadedRoom activates a room after bundle upload only if p.HostConn
// is still the latest claimed host session for p.RoomID.
func (m *Manager) ActivateUploadedRoom(p *PendingUpload) error {
	roomID := normalizeRoomID(p.RoomID)

	m.mu.Lock()
	if curClaim, ok := m.claimedHosts[roomID]; !ok || curClaim != p.HostConn {
		m.mu.Unlock()
		return ErrHostDisconnected
	}

	if p.Mode == protocol.RoomModeStatic {
		b, ok := m.bindings[roomID]
		if !ok || b.StaticDir != "" || (b.Mode != "" && b.Mode != protocol.RoomModeStatic) {
			m.mu.Unlock()
			return ErrModeNotAllowed
		}
		prevStatic, hadPrevStatic := m.staticRooms[roomID]
		entry := &StaticRoom{
			RoomID:       roomID,
			HostID:       p.HostID,
			BundleSHA256: p.BundleSHA256,
			UpdatedAt:    time.Now().Unix(),
		}
		m.staticRooms[roomID] = entry
		m.mu.Unlock()

		if err := m.persistStaticState(); err != nil {
			m.mu.Lock()
			if m.staticRooms[roomID] == entry {
				if hadPrevStatic {
					m.staticRooms[roomID] = prevStatic
				} else {
					delete(m.staticRooms, roomID)
				}
			}
			m.mu.Unlock()
			return err
		}

		m.mu.Lock()
		if curClaim, ok := m.claimedHosts[roomID]; !ok || curClaim != p.HostConn {
			if m.staticRooms[roomID] == entry {
				if hadPrevStatic {
					m.staticRooms[roomID] = prevStatic
				} else {
					delete(m.staticRooms, roomID)
				}
				m.mu.Unlock()
				_ = m.persistStaticState()
			} else {
				m.mu.Unlock()
			}
			return ErrHostDisconnected
		}
		oldOnline := m.onlineRooms[roomID]
		delete(m.onlineRooms, roomID)
		m.mu.Unlock()

		closeReplacedRoom(oldOnline, nil)
		return nil
	}

	_, wasStatic := m.staticRooms[roomID]
	delete(m.staticRooms, roomID)
	old := m.assignOnlineRoomLocked(roomID, p.HostID, p.BundleSHA256, p.HostConn)
	m.mu.Unlock()

	closeReplacedRoom(old, p.HostConn)
	if wasStatic {
		_ = m.persistStaticState()
	}
	return nil
}

func (m *Manager) assignOnlineRoomLocked(roomID, hostID, bundleSHA256 string, hostConn *ws.Conn) *OnlineRoom {
	old := m.onlineRooms[roomID]
	m.onlineRooms[roomID] = &OnlineRoom{
		RoomID:       roomID,
		HostID:       hostID,
		BundleSHA256: bundleSHA256,
		HostConn:     hostConn,
		Clients:      make(map[string]*ClientSession),
	}
	return old
}

func closeReplacedRoom(old *OnlineRoom, newHostConn *ws.Conn) {
	if old == nil {
		return
	}
	if old.HostConn != nil && old.HostConn != newHostConn {
		_ = old.HostConn.Close()
	}
	if old.HostConn != newHostConn {
		for _, c := range old.Clients {
			_ = c.Conn.Close()
		}
	}
}

// DeactivateRoom marks a P2P room offline if hostConn matches the currently active connection,
// and revokes any unconsumed upload tokens or pending claims associated with hostConn.
func (m *Manager) DeactivateRoom(roomID string, hostConn *ws.Conn) {
	roomID = normalizeRoomID(roomID)

	m.mu.Lock()
	if m.claimedHosts[roomID] == hostConn {
		delete(m.claimedHosts, roomID)
		delete(m.claimedBundles, roomID)
	}
	for tok, pending := range m.uploadTokens {
		if pending.HostConn == hostConn && (hostConn != nil || pending.RoomID == roomID) {
			delete(m.uploadTokens, tok)
		}
	}
	cur, ok := m.onlineRooms[roomID]
	if !ok || cur.HostConn != hostConn {
		m.mu.Unlock()
		return
	}
	delete(m.onlineRooms, roomID)
	clients := make([]*ws.Conn, 0, len(cur.Clients))
	for _, c := range cur.Clients {
		clients = append(clients, c.Conn)
	}
	m.mu.Unlock()

	for _, c := range clients {
		_ = c.Close()
	}
}

// ResolveStaticTarget resolves how HTTP static files should be served for roomID.
// For P2P online rooms and persisted static rooms it returns bundleSHA;
// for server-local static_dir rooms it returns staticDir.
func (m *Manager) ResolveStaticTarget(roomID string) (bundleSHA, staticDir string, isP2P bool, err error) {
	roomID = normalizeRoomID(roomID)
	m.mu.RLock()
	defer m.mu.RUnlock()

	b, bound := m.bindings[roomID]
	if !bound {
		return "", "", false, ErrRoomNotFound
	}
	if b.StaticDir != "" {
		return "", b.StaticDir, false, nil
	}
	if r, ok := m.onlineRooms[roomID]; ok {
		return r.BundleSHA256, "", true, nil
	}
	if st, ok := m.staticRooms[roomID]; ok {
		return st.BundleSHA256, "", false, nil
	}
	return "", "", false, ErrRoomOffline
}

// GetBundleSHA returns the active bundle SHA-256 for an online or published static room.
func (m *Manager) GetBundleSHA(roomID string) (string, error) {
	sha, _, _, err := m.ResolveStaticTarget(roomID)
	return sha, err
}

// RegisterClient attaches a browser signaling connection to an online P2P room and returns its ClientSession.
func (m *Manager) RegisterClient(roomID string, clientConn *ws.Conn) (sess *ClientSession, hostConn *ws.Conn, err error) {
	roomID = normalizeRoomID(roomID)
	m.mu.Lock()
	defer m.mu.Unlock()

	b, bound := m.bindings[roomID]
	if !bound {
		return nil, nil, ErrRoomNotFound
	}
	if b.StaticDir != "" {
		return nil, nil, ErrP2PDisabled
	}
	r, ok := m.onlineRooms[roomID]
	if !ok {
		if _, isStatic := m.staticRooms[roomID]; isStatic || b.Mode == protocol.RoomModeStatic {
			return nil, nil, ErrP2PDisabled
		}
		return nil, nil, ErrRoomOffline
	}
	if m.maxClientsPerRoom > 0 && len(r.Clients) >= m.maxClientsPerRoom {
		return nil, nil, ErrRoomFull
	}

	clientID := "c_" + randomHex(8)
	sess = &ClientSession{
		ID:     clientID,
		Conn:   clientConn,
		SendCh: make(chan protocol.Message, DefaultClientSendQueueSize),
	}
	r.Clients[clientID] = sess
	return sess, r.HostConn, nil
}

// RemoveClient removes a browser signaling connection from an online room
// only if clientConn still belongs to the currently active room session.
func (m *Manager) RemoveClient(roomID, clientID string, clientConn *ws.Conn) *ws.Conn {
	roomID = normalizeRoomID(roomID)
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.onlineRooms[roomID]
	if !ok {
		return nil
	}
	cur, exists := r.Clients[clientID]
	if !exists || cur.Conn != clientConn {
		return nil
	}
	delete(r.Clients, clientID)
	return r.HostConn
}

// SendToClient enqueues a signaling message from senderHost for a client without blocking the caller.
func (m *Manager) SendToClient(roomID string, senderHost *ws.Conn, clientID string, msg protocol.Message) bool {
	roomID = normalizeRoomID(roomID)
	m.mu.RLock()
	r, ok := m.onlineRooms[roomID]
	if !ok || r.HostConn != senderHost {
		m.mu.RUnlock()
		return false
	}
	sess, exists := r.Clients[clientID]
	m.mu.RUnlock()
	if !exists {
		return false
	}

	select {
	case sess.SendCh <- msg:
		return true
	default:
		_ = sess.Conn.Close()
		return false
	}
}

// IssueUploadToken creates a P2P-mode one-time upload token bound to a pending host registration.
func (m *Manager) IssueUploadToken(roomID, hostID, bundleSHA256 string, hostConn *ws.Conn, ttl time.Duration) string {
	return m.IssueUploadTokenForMode(roomID, hostID, bundleSHA256, protocol.RoomModeP2P, hostConn, ttl)
}

// IssueUploadTokenForMode creates a one-time upload token bound to a pending host registration and mode.
func (m *Manager) IssueUploadTokenForMode(roomID, hostID, bundleSHA256, mode string, hostConn *ws.Conn, ttl time.Duration) string {
	roomID = normalizeRoomID(roomID)
	if mode == "" {
		mode = protocol.RoomModeP2P
	}
	token := randomHex(24)
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	// Prune expired tokens opportunistically.
	for k, v := range m.uploadTokens {
		if now.After(v.ExpiresAt) {
			delete(m.uploadTokens, k)
		}
	}

	m.uploadTokens[token] = &PendingUpload{
		Token:        token,
		RoomID:       roomID,
		HostID:       hostID,
		BundleSHA256: bundleSHA256,
		Mode:         mode,
		HostConn:     hostConn,
		ExpiresAt:    now.Add(ttl),
	}
	return token
}

// ConsumeUploadToken atomically validates and consumes a one-time upload token.
func (m *Manager) ConsumeUploadToken(token string) (*PendingUpload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, ok := m.uploadTokens[token]
	if !ok {
		return nil, ErrInvalidUploadToken
	}
	delete(m.uploadTokens, token)
	if time.Now().After(p.ExpiresAt) {
		return nil, ErrInvalidUploadToken
	}
	if curClaim, claimed := m.claimedHosts[p.RoomID]; !claimed || curClaim != p.HostConn {
		return nil, ErrInvalidUploadToken
	}
	return p, nil
}

// Stats returns point-in-time counts of configured rooms, online P2P rooms, static rooms, and signaling clients.
func (m *Manager) Stats() (boundRooms, onlineRooms, staticRooms, signalingClients int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	boundRooms = len(m.bindings)
	onlineRooms = len(m.onlineRooms)
	for _, b := range m.bindings {
		if b.StaticDir != "" {
			staticRooms++
		}
	}
	staticRooms += len(m.staticRooms)
	for _, r := range m.onlineRooms {
		signalingClients += len(r.Clients)
	}
	return boundRooms, onlineRooms, staticRooms, signalingClients
}

// ActiveBundleSHAs returns the set of bundle SHA-256 digests currently referenced by
// online rooms, persisted static rooms, claimed sessions, or unexpired pending uploads.
func (m *Manager) ActiveBundleSHAs() map[string]struct{} {
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()

	keep := make(map[string]struct{}, len(m.onlineRooms)+len(m.staticRooms)+len(m.uploadTokens)+len(m.claimedBundles))
	for _, r := range m.onlineRooms {
		if r.BundleSHA256 != "" {
			keep[r.BundleSHA256] = struct{}{}
		}
	}
	for _, st := range m.staticRooms {
		if st.BundleSHA256 != "" {
			keep[st.BundleSHA256] = struct{}{}
		}
	}
	for _, sha := range m.claimedBundles {
		if sha != "" {
			keep[sha] = struct{}{}
		}
	}
	for _, p := range m.uploadTokens {
		if now.Before(p.ExpiresAt) && p.BundleSHA256 != "" {
			keep[p.BundleSHA256] = struct{}{}
		}
	}
	return keep
}

// IsBundleActive reports whether sha is currently referenced by any online room,
// persisted static room, claimed host registration, or unexpired pending upload.
func (m *Manager) IsBundleActive(sha string) bool {
	if sha == "" {
		return false
	}
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, r := range m.onlineRooms {
		if r.BundleSHA256 == sha {
			return true
		}
	}
	for _, st := range m.staticRooms {
		if st.BundleSHA256 == sha {
			return true
		}
	}
	for _, s := range m.claimedBundles {
		if s == sha {
			return true
		}
	}
	for _, p := range m.uploadTokens {
		if p.BundleSHA256 == sha && now.Before(p.ExpiresAt) {
			return true
		}
	}
	return false
}

// CloseAll closes all active and claimed WebSocket connections during server shutdown.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	var conns []*ws.Conn
	seen := make(map[*ws.Conn]struct{})
	addConn := func(c *ws.Conn) {
		if c == nil {
			return
		}
		if _, dup := seen[c]; !dup {
			seen[c] = struct{}{}
			conns = append(conns, c)
		}
	}

	for _, hc := range m.claimedHosts {
		addConn(hc)
	}
	for _, r := range m.onlineRooms {
		addConn(r.HostConn)
		for _, cl := range r.Clients {
			addConn(cl.Conn)
		}
	}
	m.claimedHosts = make(map[string]*ws.Conn)
	m.claimedBundles = make(map[string]string)
	m.onlineRooms = make(map[string]*OnlineRoom)
	m.uploadTokens = make(map[string]*PendingUpload)
	m.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
