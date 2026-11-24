package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrDeviceNotFound  = errors.New("device not found")
	ErrDeviceDisabled  = errors.New("device is disabled")
	ErrAlreadyInit     = errors.New("admin passkey already initialized")
	ErrInvalidToken    = errors.New("invalid or expired init token")
	ErrAdminNotInit    = errors.New("admin passkey not initialized")
)

// Device represents a registered Host device bound to a specific Room.
type Device struct {
	PublicKey string    `json:"device_pubkey"` // Hex SEC1 or PEM string (unique primary identifier)
	RoomID    string    `json:"room_id"`       // Bound Room ID (administered solely by server admin)
	Remark    string    `json:"remark"`        // Optional remark / alias
	Status    string    `json:"status"`        // "active" | "disabled"
	CreatedAt time.Time `json:"created_at"`
}

// AdminAuth stores single-user WebAuthn root of trust configuration.
type AdminAuth struct {
	Initialized        bool      `json:"initialized"`
	InitToken          string    `json:"init_token,omitempty"`
	InitTokenCreatedAt time.Time `json:"init_token_created_at,omitempty"`
	CredentialID       string    `json:"credential_id,omitempty"` // base64url encoded credential ID
	PublicKeyPEM       string    `json:"public_key_pem,omitempty"` // PEM SPKI
	SignCount          uint32    `json:"sign_count,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

type dataModel struct {
	Admin   AdminAuth          `json:"admin"`
	Devices map[string]*Device `json:"devices"`
}

// Store provides thread-safe persistent storage for Admin Passkey and Device-Room bindings.
type Store struct {
	mu       sync.RWMutex
	filePath string
	data     dataModel
}

func generateInitToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "init_token_" + hex.EncodeToString(b)
}

// NormalizePubKey strips whitespaces and normalizes case if it's hex.
func NormalizePubKey(key string) string {
	k := strings.TrimSpace(key)
	if strings.HasPrefix(k, "-----BEGIN") {
		return k
	}
	return strings.ToLower(k)
}

// NewStore initializes or loads database from dataDir.
func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = "/tmp/starbase_data"
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create data dir: %w", err)
	}

	filePath := filepath.Join(dataDir, "starbase_db.json")
	s := &Store{
		filePath: filePath,
		data: dataModel{
			Devices: make(map[string]*Device),
		},
	}

	if content, err := os.ReadFile(filePath); err == nil {
		if err := json.Unmarshal(content, &s.data); err != nil {
			log.Printf("[STORE WARN] Corrupt db file %s, initializing clean: %v", filePath, err)
			s.data.Devices = make(map[string]*Device)
		}
	}

	if s.data.Devices == nil {
		s.data.Devices = make(map[string]*Device)
	}

	// First boot check: if admin is not initialized, generate and print INIT_TOKEN
	if !s.data.Admin.Initialized {
		if s.data.Admin.InitToken == "" {
			s.data.Admin.InitToken = generateInitToken()
			s.data.Admin.InitTokenCreatedAt = time.Now()
			_ = s.saveLocked()
		}
		printInitBanner(s.data.Admin.InitToken)
	}

	return s, nil
}

func printInitBanner(token string) {
	log.Printf("\n" +
		"================================================================================\n" +
		" [STARBASE-INIT] Initial Admin Token Generated!\n" +
		" Open Web Admin Panel at /admin and enter this token to configure Passkey:\n" +
		"\n" +
		"   INIT_TOKEN: %s\n" +
		"\n" +
		" (This single-use token will be permanently erased once Passkey setup is complete)\n" +
		"================================================================================\n",
		token,
	)
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmpFile := s.filePath + ".tmp"
	if err := os.WriteFile(tmpFile, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmpFile, s.filePath)
}

// GetAdminAuth returns a snapshot of admin status.
func (s *Store) GetAdminAuth() AdminAuth {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Admin
}

// VerifyInitToken validates the one-time setup token.
func (s *Store) VerifyInitToken(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.Admin.Initialized {
		return false
	}
	return s.data.Admin.InitToken != "" && s.data.Admin.InitToken == strings.TrimSpace(token)
}

// SetupAdminPasskey records admin passkey credentials and permanently destroys INIT_TOKEN.
func (s *Store) SetupAdminPasskey(initToken, credID, pubKeyPEM string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.data.Admin.Initialized {
		return ErrAlreadyInit
	}
	if s.data.Admin.InitToken == "" || s.data.Admin.InitToken != strings.TrimSpace(initToken) {
		return ErrInvalidToken
	}

	s.data.Admin.Initialized = true
	s.data.Admin.InitToken = "" // Zero & destroy token
	s.data.Admin.CredentialID = credID
	s.data.Admin.PublicKeyPEM = pubKeyPEM
	s.data.Admin.SignCount = 0
	s.data.Admin.UpdatedAt = time.Now()

	log.Printf("[STORE] Admin Passkey setup complete! INIT_TOKEN destroyed.")
	return s.saveLocked()
}

// UpdateSignCount updates WebAuthn counter to prevent authenticator clones.
func (s *Store) UpdateSignCount(count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Admin.SignCount = count
	return s.saveLocked()
}

// UpsertDevice adds or updates a device-room mapping.
func (s *Store) UpsertDevice(dev *Device) error {
	if dev.PublicKey == "" || dev.RoomID == "" {
		return errors.New("device public key and room_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	normKey := NormalizePubKey(dev.PublicKey)
	if existing, ok := s.data.Devices[normKey]; ok {
		existing.RoomID = dev.RoomID
		existing.Remark = dev.Remark
		if dev.Status != "" {
			existing.Status = dev.Status
		}
	} else {
		if dev.Status == "" {
			dev.Status = "active"
		}
		if dev.CreatedAt.IsZero() {
			dev.CreatedAt = time.Now()
		}
		dev.PublicKey = normKey
		s.data.Devices[normKey] = dev
	}

	return s.saveLocked()
}

// GetDevice retrieves a device by public key.
func (s *Store) GetDevice(pubKey string) (*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	normKey := NormalizePubKey(pubKey)
	dev, ok := s.data.Devices[normKey]
	if !ok {
		return nil, ErrDeviceNotFound
	}
	return dev, nil
}

// ListDevices returns all registered devices.
func (s *Store) ListDevices() []*Device {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]*Device, 0, len(s.data.Devices))
	for _, dev := range s.data.Devices {
		cp := *dev
		res = append(res, &cp)
	}
	return res
}

// DeleteDevice removes a device mapping.
func (s *Store) DeleteDevice(pubKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	normKey := NormalizePubKey(pubKey)
	if _, ok := s.data.Devices[normKey]; !ok {
		return ErrDeviceNotFound
	}
	delete(s.data.Devices, normKey)
	return s.saveLocked()
}

// SetDeviceStatus toggles status ("active" or "disabled").
func (s *Store) SetDeviceStatus(pubKey, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	normKey := NormalizePubKey(pubKey)
	dev, ok := s.data.Devices[normKey]
	if !ok {
		return ErrDeviceNotFound
	}
	dev.Status = status
	return s.saveLocked()
}
