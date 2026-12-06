package room

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	ErrHostConflict       = errors.New("host_id is already bound to another room")
	ErrInvalidRoomID      = errors.New("invalid room_id")
	ErrInvalidMode        = errors.New("invalid room mode")
	ErrRoomOffline        = errors.New("room is offline")
	ErrRoomFull           = errors.New("room signaling client limit reached")
	ErrP2PDisabled        = errors.New("room is static-only (P2P disabled)")
	ErrModeNotAllowed     = errors.New("registration mode not allowed for this room")
	ErrInvalidUploadToken = errors.New("invalid or expired upload token")
	ErrHostDisconnected   = errors.New("host signaling connection closed before activation")
)

// Binding configures how a room_id is authenticated and whether its registration mode is restricted.
type Binding struct {
	HostID    string `json:"host_id"`
	Mode      string `json:"mode,omitempty"` // "", "p2p", or "static"
	UpdatedAt int64  `json:"updated_at,omitempty"`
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

// Manager maintains dynamic room bindings, active P2P rooms, persistent static rooms, and pending uploads.
type Manager struct {
	mu                sync.RWMutex
	bindingsPersistMu sync.Mutex
	staticPersistMu   sync.Mutex
	bindingsFile      string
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

// NewManager constructs a room Manager from an optional initial room_id -> host_id map.
func NewManager(bindings map[string]string) (*Manager, error) {
	cfg := make(map[string]Binding, len(bindings))
	for roomID, hostID := range bindings {
		cfg[roomID] = Binding{HostID: hostID}
	}
	return NewManagerWithBindings(cfg)
}

// NewManagerWithBindings constructs a room Manager supporting P2P and static room bindings.
func NewManagerWithBindings(rawBindings map[string]Binding) (*Manager, error) {
	bindings, hostToRoom, err := validateBindingsMap(rawBindings)
	if err != nil {
		return nil, err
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

func validateBindingsMap(rawBindings map[string]Binding) (map[string]Binding, map[string]string, error) {
	bindings := make(map[string]Binding, len(rawBindings))
	hostToRoom := make(map[string]string, len(rawBindings))

	for rawRoomID, rawBinding := range rawBindings {
		roomID := NormalizeRoomID(rawRoomID)
		if !IsValidRoomID(roomID) {
			return nil, nil, fmt.Errorf("%w: %q", ErrInvalidRoomID, rawRoomID)
		}
		if _, dup := bindings[roomID]; dup {
			return nil, nil, fmt.Errorf("duplicate room_id %q", roomID)
		}

		mode := NormalizeMode(rawBinding.Mode)
		if !IsValidMode(mode) {
			return nil, nil, fmt.Errorf("%w: %q for room %q", ErrInvalidMode, rawBinding.Mode, roomID)
		}

		hostID := strings.ToLower(strings.TrimSpace(rawBinding.HostID))
		if _, err := auth.DecodeHostID(hostID); err != nil {
			return nil, nil, fmt.Errorf("invalid host_id for room %q: %w", roomID, err)
		}
		if _, exists := hostToRoom[hostID]; exists {
			return nil, nil, fmt.Errorf("%w: %s", ErrHostConflict, hostID)
		}
		bindings[roomID] = Binding{
			HostID:    hostID,
			Mode:      mode,
			UpdatedAt: rawBinding.UpdatedAt,
		}
		hostToRoom[hostID] = roomID
	}

	return bindings, hostToRoom, nil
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

// SetBindingsFile configures the file path used to persist dynamic room_id <-> host_id bindings.
func (m *Manager) SetBindingsFile(path string) {
	m.bindingsPersistMu.Lock()
	defer m.bindingsPersistMu.Unlock()
	m.mu.Lock()
	m.bindingsFile = strings.TrimSpace(path)
	m.mu.Unlock()
}

// LoadBindings restores persisted dynamic room bindings from disk.
func (m *Manager) LoadBindings() (int, error) {
	m.bindingsPersistMu.Lock()
	defer m.bindingsPersistMu.Unlock()

	m.mu.RLock()
	bindingsFile := m.bindingsFile
	m.mu.RUnlock()
	if bindingsFile == "" {
		return 0, nil
	}

	data, err := os.ReadFile(bindingsFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read bindings file %q: %w", bindingsFile, err)
	}

	var rawMap map[string]Binding
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return 0, fmt.Errorf("parse bindings file %q: %w", bindingsFile, err)
	}

	bindings, hostToRoom, err := validateBindingsMap(rawMap)
	if err != nil {
		return 0, fmt.Errorf("validate bindings file %q: %w", bindingsFile, err)
	}

	m.mu.Lock()
	m.bindings = bindings
	m.hostToRoom = hostToRoom
	m.mu.Unlock()

	return len(bindings), nil
}

// SetStateFile configures the file path used to persist published static (non-P2P) rooms.
func (m *Manager) SetStateFile(path string) {
	m.staticPersistMu.Lock()
	defer m.staticPersistMu.Unlock()
	m.mu.Lock()
	m.stateFile = strings.TrimSpace(path)
	m.mu.Unlock()
}

// LoadStaticState restores persisted static rooms whose bindings and cached bundles are still valid.
func (m *Manager) LoadStaticState(hasBundle func(sha string) bool) (int, error) {
	m.staticPersistMu.Lock()
	defer m.staticPersistMu.Unlock()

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
		roomID := NormalizeRoomID(rawID)
		b, bound := m.bindings[roomID]
		if !bound || b.HostID == "" {
			continue
		}
		if strings.ToLower(strings.TrimSpace(sr.HostID)) != b.HostID {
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

func (m *Manager) persistBindingsLocked() error {
	m.mu.RLock()
	bindingsFile := m.bindingsFile
	if bindingsFile == "" {
		m.mu.RUnlock()
		return nil
	}
	snapshot := make(map[string]Binding, len(m.bindings))
	for k, v := range m.bindings {
		snapshot[k] = v
	}
	m.mu.RUnlock()

	return writeJSONAtomic(bindingsFile, ".bindings-*.json", snapshot)
}

func (m *Manager) persistStaticState() error {
	m.staticPersistMu.Lock()
	defer m.staticPersistMu.Unlock()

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

	return writeJSONAtomic(stateFile, ".static-state-*.json", snapshot)
}

func writeJSONAtomic(filePath, tempPattern string, payload any) error {
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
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
	if err := os.Rename(tmpName, filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// NormalizeRoomID normalizes a room subdomain identifier.
func NormalizeRoomID(roomID string) string {
	return strings.ToLower(strings.TrimSpace(roomID))
}

// IsValidRoomID reports whether id is a valid single DNS subdomain label.
func IsValidRoomID(id string) bool {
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

// NormalizeMode normalizes a room registration mode constraint.
func NormalizeMode(mode string) string {
	return strings.ToLower(strings.TrimSpace(mode))
}

// IsValidMode reports whether mode is empty (flexible), "p2p", or "static".
func IsValidMode(mode string) bool {
	return mode == "" || mode == protocol.RoomModeP2P || mode == protocol.RoomModeStatic
}

// BindRoom creates or updates a dynamic room_id <-> host_id binding and persists it.
// If the bound host changes or the new mode conflicts with an active runtime state,
// incompatible live/static state is evicted cleanly.
func (m *Manager) BindRoom(rawRoomID, rawHostID, rawMode string) error {
	roomID := NormalizeRoomID(rawRoomID)
	if !IsValidRoomID(roomID) {
		return ErrInvalidRoomID
	}
	hostID := strings.ToLower(strings.TrimSpace(rawHostID))
	if _, err := auth.DecodeHostID(hostID); err != nil {
		return err
	}
	mode := NormalizeMode(rawMode)
	if !IsValidMode(mode) {
		return ErrInvalidMode
	}

	m.bindingsPersistMu.Lock()
	defer m.bindingsPersistMu.Unlock()

	m.mu.Lock()
	if existingRoom, exists := m.hostToRoom[hostID]; exists && existingRoom != roomID {
		m.mu.Unlock()
		return ErrHostConflict
	}
	prevBinding, hadPrev := m.bindings[roomID]
	if hadPrev && prevBinding.HostID != "" && prevBinding.HostID != hostID {
		if m.hostToRoom[prevBinding.HostID] == roomID {
			delete(m.hostToRoom, prevBinding.HostID)
		}
	}
	m.bindings[roomID] = Binding{
		HostID:    hostID,
		Mode:      mode,
		UpdatedAt: time.Now().Unix(),
	}
	m.hostToRoom[hostID] = roomID
	m.mu.Unlock()

	if err := m.persistBindingsLocked(); err != nil {
		m.mu.Lock()
		if hadPrev {
			if prevBinding.HostID != hostID && m.hostToRoom[hostID] == roomID {
				delete(m.hostToRoom, hostID)
			}
			m.bindings[roomID] = prevBinding
			m.hostToRoom[prevBinding.HostID] = roomID
		} else {
			delete(m.bindings, roomID)
			if m.hostToRoom[hostID] == roomID {
				delete(m.hostToRoom, hostID)
			}
		}
		m.mu.Unlock()
		return err
	}

	hostChanged := !hadPrev || prevBinding.HostID != hostID
	evictOnline := hostChanged || mode == protocol.RoomModeStatic
	evictStatic := hostChanged || mode == protocol.RoomModeP2P
	m.evictRoomRuntime(roomID, evictOnline, evictStatic)
	return nil
}

// UnbindRoom removes a room binding, persists the change, and tears down any active session.
func (m *Manager) UnbindRoom(rawRoomID string) error {
	roomID := NormalizeRoomID(rawRoomID)
	if !IsValidRoomID(roomID) {
		return ErrInvalidRoomID
	}

	m.bindingsPersistMu.Lock()
	defer m.bindingsPersistMu.Unlock()

	m.mu.Lock()
	prevBinding, exists := m.bindings[roomID]
	if !exists {
		m.mu.Unlock()
		return ErrRoomNotFound
	}
	delete(m.bindings, roomID)
	if prevBinding.HostID != "" && m.hostToRoom[prevBinding.HostID] == roomID {
		delete(m.hostToRoom, prevBinding.HostID)
	}
	m.mu.Unlock()

	if err := m.persistBindingsLocked(); err != nil {
		m.mu.Lock()
		m.bindings[roomID] = prevBinding
		if prevBinding.HostID != "" {
			m.hostToRoom[prevBinding.HostID] = roomID
		}
		m.mu.Unlock()
		return err
	}

	m.evictRoomRuntime(roomID, true, true)
	return nil
}

func (m *Manager) evictRoomRuntime(roomID string, evictOnline, evictStatic bool) {
	if !evictOnline && !evictStatic {
		return
	}

	var prevClaim *ws.Conn
	var oldOnline *OnlineRoom
	var removedStatic bool

	m.mu.Lock()
	if evictOnline {
		prevClaim = m.claimedHosts[roomID]
		delete(m.claimedHosts, roomID)
		delete(m.claimedBundles, roomID)
		for tok, pending := range m.uploadTokens {
			if pending.RoomID == roomID {
				delete(m.uploadTokens, tok)
			}
		}
		oldOnline = m.onlineRooms[roomID]
		delete(m.onlineRooms, roomID)
	}
	if evictStatic {
		if _, had := m.staticRooms[roomID]; had {
			delete(m.staticRooms, roomID)
			removedStatic = true
		}
	}
	m.mu.Unlock()

	if prevClaim != nil {
		_ = prevClaim.Close()
	}
	closeReplacedRoom(oldOnline, nil)
	if removedStatic {
		_ = m.persistStaticState()
	}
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
	roomID = NormalizeRoomID(roomID)
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.bindings[roomID]
	if !ok {
		return false
	}
	if b.Mode == "" {
		return true
	}
	return b.Mode == mode
}

// IsBoundRoom returns true if roomID exists in the binding table.
func (m *Manager) IsBoundRoom(roomID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.bindings[NormalizeRoomID(roomID)]
	return ok
}

// ListRooms returns a sorted snapshot of all bound rooms and their runtime status.
func (m *Manager) ListRooms() []protocol.AdminRoomInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	rooms := make([]protocol.AdminRoomInfo, 0, len(m.bindings))
	for roomID, b := range m.bindings {
		info := protocol.AdminRoomInfo{
			RoomID:    roomID,
			HostID:    b.HostID,
			Mode:      b.Mode,
			Status:    "offline",
			UpdatedAt: b.UpdatedAt,
		}
		if r, ok := m.onlineRooms[roomID]; ok {
			info.Status = "online"
			info.Clients = len(r.Clients)
			info.BundleSHA256 = r.BundleSHA256
		} else if st, ok := m.staticRooms[roomID]; ok {
			info.Status = "static"
			info.BundleSHA256 = st.BundleSHA256
			if st.UpdatedAt > info.UpdatedAt {
				info.UpdatedAt = st.UpdatedAt
			}
		}
		rooms = append(rooms, info)
	}
	sort.Slice(rooms, func(i, j int) bool {
		return rooms[i].RoomID < rooms[j].RoomID
	})
	return rooms
}

// ClaimRoomWithBundle records hostConn and its target bundle SHA-256 as the latest
// authenticated session for roomID, displacing any older pending or online host session.
func (m *Manager) ClaimRoomWithBundle(roomID, bundleSHA256 string, hostConn *ws.Conn) {
	roomID = NormalizeRoomID(roomID)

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
func (m *Manager) ActivateRoom(roomID, hostID, bundleSHA256 string, hostConn *ws.Conn) error {
	roomID = NormalizeRoomID(roomID)
	hostID = strings.ToLower(strings.TrimSpace(hostID))

	m.mu.Lock()
	b, ok := m.bindings[roomID]
	if !ok || b.HostID != hostID {
		m.mu.Unlock()
		return ErrHostNotBound
	}
	if b.Mode != "" && b.Mode != protocol.RoomModeP2P {
		m.mu.Unlock()
		return ErrModeNotAllowed
	}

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
	return nil
}

// PublishStaticRoom activates a room in persistent static-only (no-P2P, no-keepalive) mode.
func (m *Manager) PublishStaticRoom(roomID, hostID, bundleSHA256 string) error {
	return m.PublishStaticRoomForSession(roomID, hostID, bundleSHA256, nil)
}

// PublishStaticRoomForSession activates a static room while preserving keepConn until caller sends TypeRegistered.
func (m *Manager) PublishStaticRoomForSession(roomID, hostID, bundleSHA256 string, keepConn *ws.Conn) error {
	roomID = NormalizeRoomID(roomID)
	hostID = strings.ToLower(strings.TrimSpace(hostID))

	m.mu.Lock()
	b, ok := m.bindings[roomID]
	if !ok || b.HostID != hostID {
		m.mu.Unlock()
		return ErrHostNotBound
	}
	if b.Mode != "" && b.Mode != protocol.RoomModeStatic {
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
// is still the latest claimed host session for p.RoomID and binding still matches.
func (m *Manager) ActivateUploadedRoom(p *PendingUpload) error {
	roomID := NormalizeRoomID(p.RoomID)
	hostID := strings.ToLower(strings.TrimSpace(p.HostID))

	m.mu.Lock()
	if curClaim, ok := m.claimedHosts[roomID]; !ok || curClaim != p.HostConn {
		m.mu.Unlock()
		return ErrHostDisconnected
	}
	b, ok := m.bindings[roomID]
	if !ok || b.HostID != hostID {
		m.mu.Unlock()
		return ErrHostNotBound
	}

	if p.Mode == protocol.RoomModeStatic {
		if b.Mode != "" && b.Mode != protocol.RoomModeStatic {
			m.mu.Unlock()
			return ErrModeNotAllowed
		}
		prevStatic, hadPrevStatic := m.staticRooms[roomID]
		entry := &StaticRoom{
			RoomID:       roomID,
			HostID:       hostID,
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

	if b.Mode != "" && b.Mode != protocol.RoomModeP2P {
		m.mu.Unlock()
		return ErrModeNotAllowed
	}
	_, wasStatic := m.staticRooms[roomID]
	delete(m.staticRooms, roomID)
	old := m.assignOnlineRoomLocked(roomID, hostID, p.BundleSHA256, p.HostConn)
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
	roomID = NormalizeRoomID(roomID)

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

// ResolveStaticTarget resolves the active bundle SHA-256 for roomID and whether P2P is active.
func (m *Manager) ResolveStaticTarget(roomID string) (bundleSHA string, isP2P bool, err error) {
	roomID = NormalizeRoomID(roomID)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if _, bound := m.bindings[roomID]; !bound {
		return "", false, ErrRoomNotFound
	}
	if r, ok := m.onlineRooms[roomID]; ok {
		return r.BundleSHA256, true, nil
	}
	if st, ok := m.staticRooms[roomID]; ok {
		return st.BundleSHA256, false, nil
	}
	return "", false, ErrRoomOffline
}

// GetBundleSHA returns the active bundle SHA-256 for an online or published static room.
func (m *Manager) GetBundleSHA(roomID string) (string, error) {
	sha, _, err := m.ResolveStaticTarget(roomID)
	return sha, err
}

// RegisterClient attaches a browser signaling connection to an online P2P room and returns its ClientSession.
func (m *Manager) RegisterClient(roomID string, clientConn *ws.Conn) (sess *ClientSession, hostConn *ws.Conn, err error) {
	roomID = NormalizeRoomID(roomID)
	m.mu.Lock()
	defer m.mu.Unlock()

	b, bound := m.bindings[roomID]
	if !bound {
		return nil, nil, ErrRoomNotFound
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
	roomID = NormalizeRoomID(roomID)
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
	roomID = NormalizeRoomID(roomID)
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
	roomID = NormalizeRoomID(roomID)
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
