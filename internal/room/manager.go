package room

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	ErrInvalidUploadToken = errors.New("invalid or expired upload token")
	ErrHostDisconnected   = errors.New("host signaling connection closed before activation")
)

// ClientSession represents an active browser signaling connection with an isolated outbound queue.
type ClientSession struct {
	ID     string
	Conn   *ws.Conn
	SendCh chan protocol.Message
}

// OnlineRoom holds runtime state for a registered and connected room.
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
	HostConn     *ws.Conn
	ExpiresAt    time.Time
}

// Manager maintains static room bindings, active rooms, and pending uploads.
type Manager struct {
	mu                sync.RWMutex
	roomToHost        map[string]string
	hostToRoom        map[string]string
	onlineRooms       map[string]*OnlineRoom
	uploadTokens      map[string]*PendingUpload
	claimedHosts      map[string]*ws.Conn
	claimedBundles    map[string]string
	maxClientsPerRoom int
}

// NewManager constructs a room Manager from a room_id -> host_id map.
func NewManager(bindings map[string]string) (*Manager, error) {
	roomToHost := make(map[string]string, len(bindings))
	hostToRoom := make(map[string]string, len(bindings))

	for rawRoomID, rawHostID := range bindings {
		roomID := strings.ToLower(strings.TrimSpace(rawRoomID))
		hostID := strings.ToLower(strings.TrimSpace(rawHostID))
		if !isValidRoomID(roomID) {
			return nil, fmt.Errorf("invalid room_id %q", rawRoomID)
		}
		if _, err := auth.DecodeHostID(hostID); err != nil {
			return nil, fmt.Errorf("invalid host_id for room %q: %w", roomID, err)
		}
		if prevRoom, exists := hostToRoom[hostID]; exists {
			return nil, fmt.Errorf("host_id %s already bound to room %q", hostID, prevRoom)
		}
		roomToHost[roomID] = hostID
		hostToRoom[hostID] = roomID
	}

	return &Manager{
		roomToHost:        roomToHost,
		hostToRoom:        hostToRoom,
		onlineRooms:       make(map[string]*OnlineRoom),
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

// LoadManagerFromFile reads a JSON object {"room_id": "host_id"} and constructs a Manager.
func LoadManagerFromFile(path string) (*Manager, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rooms file: %w", err)
	}
	var bindings map[string]string
	if err := json.Unmarshal(data, &bindings); err != nil {
		return nil, fmt.Errorf("parse rooms json: %w", err)
	}
	return NewManager(bindings)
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

// IsBoundRoom returns true if roomID exists in the static binding table.
func (m *Manager) IsBoundRoom(roomID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.roomToHost[normalizeRoomID(roomID)]
	return ok
}

func normalizeRoomID(roomID string) string {
	return strings.ToLower(strings.TrimSpace(roomID))
}

// ClaimRoomWithBundle records hostConn and its target bundle SHA-256 as the latest
// authenticated session for roomID, displacing any older pending or online host session.
// Keeping the bundle SHA-256 pinned in claimedBundles ensures concurrent cache LRU GC
// cannot evict a hit bundle between Store.Has and ActivateRoom.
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

// ClaimRoom records hostConn as the latest authenticated session for roomID,
// displacing any older pending or online host session for the same room.
func (m *Manager) ClaimRoom(roomID string, hostConn *ws.Conn) {
	m.ClaimRoomWithBundle(roomID, "", hostConn)
}

// ActivateRoom marks a room online with the specified bundle SHA-256 and host connection.
// If an older host connection was active or pending for the same room, it is closed.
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
	old := m.assignOnlineRoomLocked(roomID, hostID, bundleSHA256, hostConn)
	m.mu.Unlock()

	if prevClaim != nil && prevClaim != hostConn {
		_ = prevClaim.Close()
	}
	closeReplacedRoom(old, hostConn)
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
	old := m.assignOnlineRoomLocked(roomID, p.HostID, p.BundleSHA256, p.HostConn)
	m.mu.Unlock()

	closeReplacedRoom(old, p.HostConn)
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

// DeactivateRoom marks a room offline if hostConn matches the currently active connection,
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

// GetBundleSHA returns the active bundle SHA-256 for an online room.
func (m *Manager) GetBundleSHA(roomID string) (string, error) {
	roomID = normalizeRoomID(roomID)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, bound := m.roomToHost[roomID]; !bound {
		return "", ErrRoomNotFound
	}
	r, ok := m.onlineRooms[roomID]
	if !ok {
		return "", ErrRoomOffline
	}
	return r.BundleSHA256, nil
}

// RegisterClient attaches a browser signaling connection to an online room and returns its ClientSession.
func (m *Manager) RegisterClient(roomID string, clientConn *ws.Conn) (sess *ClientSession, hostConn *ws.Conn, err error) {
	roomID = normalizeRoomID(roomID)
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, bound := m.roomToHost[roomID]; !bound {
		return nil, nil, ErrRoomNotFound
	}
	r, ok := m.onlineRooms[roomID]
	if !ok {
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
// It verifies senderHost matches the room's active HostConn, and closes stalled client connections.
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

// IssueUploadToken creates a one-time upload token bound to a pending host registration.
func (m *Manager) IssueUploadToken(roomID, hostID, bundleSHA256 string, hostConn *ws.Conn, ttl time.Duration) string {
	roomID = normalizeRoomID(roomID)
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

// Stats returns point-in-time counts of configured rooms, online rooms, and active signaling clients.
func (m *Manager) Stats() (boundRooms, onlineRooms, signalingClients int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	boundRooms = len(m.roomToHost)
	onlineRooms = len(m.onlineRooms)
	for _, r := range m.onlineRooms {
		signalingClients += len(r.Clients)
	}
	return boundRooms, onlineRooms, signalingClients
}

// ActiveBundleSHAs returns the set of bundle SHA-256 digests currently referenced by
// online rooms, claimed sessions, or unexpired pending uploads so cache GC never evicts live bundles.
func (m *Manager) ActiveBundleSHAs() map[string]struct{} {
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()

	keep := make(map[string]struct{}, len(m.onlineRooms)+len(m.uploadTokens)+len(m.claimedBundles))
	for _, r := range m.onlineRooms {
		if r.BundleSHA256 != "" {
			keep[r.BundleSHA256] = struct{}{}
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
// claimed host registration, or unexpired pending upload.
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
