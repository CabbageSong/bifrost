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
	ErrDeviceNotFound          = errors.New("device not found")
	ErrDeviceDisabled          = errors.New("device is disabled")
	ErrAlreadyInit             = errors.New("admin passkey already initialized")
	ErrInvalidToken            = errors.New("invalid or expired init token")
	ErrAdminNotInit            = errors.New("admin passkey not initialized")
	ErrInvalidBindToken        = errors.New("invalid or expired temporary bind token")
	ErrCredentialExists        = errors.New("passkey credential already registered")
	ErrCredentialNotFound      = errors.New("passkey credential not found")
	ErrCannotDeleteLastPasskey = errors.New("cannot delete the last remaining passkey")
)

// Device represents a registered Host device bound to a specific Room.
type Device struct {
	PublicKey string    `json:"device_pubkey"` // Hex SEC1 or PEM string (unique primary identifier)
	RoomID    string    `json:"room_id"`       // Bound Room ID (administered solely by server admin)
	Remark    string    `json:"remark"`        // Optional remark / alias
	Status    string    `json:"status"`        // "active" | "disabled"
	CreatedAt time.Time `json:"created_at"`
}

// PasskeyCredential represents one registered WebAuthn authenticator credential for the single root admin.
type PasskeyCredential struct {
	ID           string    `json:"credential_id"`
	PublicKeyPEM string    `json:"public_key_pem"`
	SignCount    uint32    `json:"sign_count,omitempty"`
	Name         string    `json:"name,omitempty"`
	AAGUID       string    `json:"aaguid,omitempty"`
	Provider     string    `json:"provider,omitempty"`
	Attachment   string    `json:"attachment,omitempty"`
	BackedUp     bool      `json:"backed_up,omitempty"`
	Transports   []string  `json:"transports,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LastUsedAt   time.Time `json:"last_used_at,omitempty"`
}

// PasskeyMetadata carries optional authenticator provenance extracted at registration time.
type PasskeyMetadata struct {
	AAGUID     string
	Provider   string
	Attachment string
	BackedUp   bool
	Transports []string
}

// AdminAuth stores single-user WebAuthn root of trust configuration (supporting multiple coexisting passkeys).
type AdminAuth struct {
	Initialized        bool                `json:"initialized"`
	InitToken          string              `json:"init_token,omitempty"`
	InitTokenCreatedAt time.Time           `json:"init_token_created_at,omitempty"`
	BindToken          string              `json:"bind_token,omitempty"`
	BindTokenExpiresAt time.Time           `json:"bind_token_expires_at,omitempty"`
	Credentials        []PasskeyCredential `json:"credentials,omitempty"`

	// Legacy single-credential fields retained only for automatic migration when loading older db files.
	CredentialID string    `json:"credential_id,omitempty"`
	PublicKeyPEM string    `json:"public_key_pem,omitempty"`
	SignCount    uint32    `json:"sign_count,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

type dataModel struct {
	Admin   AdminAuth          `json:"admin"`
	Devices map[string]*Device `json:"devices"`
}

// Store provides thread-safe persistent storage for Admin Passkeys and Device-Room bindings.
type Store struct {
	mu       sync.RWMutex
	filePath string
	data     dataModel
}

func generatePrefixedToken(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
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

	// Migrate legacy single-credential admin schema into Credentials slice
	if s.data.Admin.Initialized && s.data.Admin.CredentialID != "" && len(s.data.Admin.Credentials) == 0 {
		createdAt := s.data.Admin.UpdatedAt
		if createdAt.IsZero() {
			createdAt = time.Now()
		}
		s.data.Admin.Credentials = []PasskeyCredential{
			{
				ID:           s.data.Admin.CredentialID,
				PublicKeyPEM: s.data.Admin.PublicKeyPEM,
				SignCount:    s.data.Admin.SignCount,
				Name:         "Default Passkey",
				CreatedAt:    createdAt,
			},
		}
		s.data.Admin.CredentialID = ""
		s.data.Admin.PublicKeyPEM = ""
		s.data.Admin.SignCount = 0
		_ = s.saveLocked()
		log.Printf("[STORE] Migrated legacy admin passkey into multi-passkey list")
	}

	// First boot check: if admin is not initialized, generate and print INIT_TOKEN
	if !s.data.Admin.Initialized {
		if s.data.Admin.InitToken == "" {
			s.data.Admin.InitToken = generatePrefixedToken("init_token_")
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
		" Open Web Admin Panel at /qwe and enter this token to configure Passkey:\n" +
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
	cp := s.data.Admin
	if len(s.data.Admin.Credentials) > 0 {
		cp.Credentials = make([]PasskeyCredential, len(s.data.Admin.Credentials))
		copy(cp.Credentials, s.data.Admin.Credentials)
	}
	return cp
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

// SetupAdminPasskey records the first admin passkey credential and permanently destroys INIT_TOKEN.
func (s *Store) SetupAdminPasskey(initToken, credID, pubKeyPEM, name string, meta ...PasskeyMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.data.Admin.Initialized {
		return ErrAlreadyInit
	}
	if s.data.Admin.InitToken == "" || s.data.Admin.InitToken != strings.TrimSpace(initToken) {
		return ErrInvalidToken
	}
	if credID == "" || pubKeyPEM == "" {
		return errors.New("credentialId and publicKeyPEM are required")
	}

	label := strings.TrimSpace(name)
	if label == "" {
		label = "Primary Passkey"
	}

	var m PasskeyMetadata
	if len(meta) > 0 {
		m = meta[0]
	}

	now := time.Now()
	s.data.Admin.Initialized = true
	s.data.Admin.InitToken = "" // Zero & destroy token
	s.data.Admin.Credentials = []PasskeyCredential{
		{
			ID:           credID,
			PublicKeyPEM: pubKeyPEM,
			SignCount:    0,
			Name:         label,
			AAGUID:       m.AAGUID,
			Provider:     m.Provider,
			Attachment:   m.Attachment,
			BackedUp:     m.BackedUp,
			Transports:   m.Transports,
			CreatedAt:    now,
		},
	}
	s.data.Admin.UpdatedAt = now

	log.Printf("[STORE] Admin Passkey setup complete! INIT_TOKEN destroyed.")
	return s.saveLocked()
}

// GenerateBindToken creates a single-use, time-limited temporary token for adding another Passkey to root.
func (s *Store) GenerateBindToken(ttl time.Duration) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.data.Admin.Initialized {
		return "", time.Time{}, ErrAdminNotInit
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}

	tok := generatePrefixedToken("bind_token_")
	exp := time.Now().Add(ttl)
	s.data.Admin.BindToken = tok
	s.data.Admin.BindTokenExpiresAt = exp
	if err := s.saveLocked(); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// VerifyBindToken validates whether the temporary bind token is active and unexpired.
func (s *Store) VerifyBindToken(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.data.Admin.Initialized || s.data.Admin.BindToken == "" {
		return false
	}
	if time.Now().After(s.data.Admin.BindTokenExpiresAt) {
		return false
	}
	return s.data.Admin.BindToken == strings.TrimSpace(token)
}

// RevokeBindToken invalidates any active temporary bind token.
func (s *Store) RevokeBindToken() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Admin.BindToken = ""
	s.data.Admin.BindTokenExpiresAt = time.Time{}
	return s.saveLocked()
}

// AddAdminPasskey adds a new passkey credential to the single root admin using a temporary bind token.
func (s *Store) AddAdminPasskey(bindToken, credID, pubKeyPEM, name string, meta ...PasskeyMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.data.Admin.Initialized {
		return ErrAdminNotInit
	}
	if s.data.Admin.BindToken == "" || time.Now().After(s.data.Admin.BindTokenExpiresAt) || s.data.Admin.BindToken != strings.TrimSpace(bindToken) {
		return ErrInvalidBindToken
	}
	if credID == "" || pubKeyPEM == "" {
		return errors.New("credentialId and publicKeyPEM are required")
	}
	for _, existing := range s.data.Admin.Credentials {
		if existing.ID == credID {
			return ErrCredentialExists
		}
	}

	label := strings.TrimSpace(name)
	if label == "" {
		label = fmt.Sprintf("Passkey #%d", len(s.data.Admin.Credentials)+1)
	}

	var m PasskeyMetadata
	if len(meta) > 0 {
		m = meta[0]
	}

	now := time.Now()
	s.data.Admin.Credentials = append(s.data.Admin.Credentials, PasskeyCredential{
		ID:           credID,
		PublicKeyPEM: pubKeyPEM,
		SignCount:    0,
		Name:         label,
		AAGUID:       m.AAGUID,
		Provider:     m.Provider,
		Attachment:   m.Attachment,
		BackedUp:     m.BackedUp,
		Transports:   m.Transports,
		CreatedAt:    now,
	})
	s.data.Admin.BindToken = ""
	s.data.Admin.BindTokenExpiresAt = time.Time{}
	s.data.Admin.UpdatedAt = now

	log.Printf("[STORE] Added new admin Passkey (%s), total=%d. Temporary bind token destroyed.", label, len(s.data.Admin.Credentials))
	return s.saveLocked()
}

// ListPasskeys returns all bound passkey credentials for the root admin.
func (s *Store) ListPasskeys() []PasskeyCredential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	res := make([]PasskeyCredential, len(s.data.Admin.Credentials))
	copy(res, s.data.Admin.Credentials)
	return res
}

// GetPasskey looks up a bound passkey credential by credential ID.
func (s *Store) GetPasskey(credID string) (*PasskeyCredential, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.data.Admin.Credentials {
		if c.ID == credID {
			cp := c
			return &cp, true
		}
	}
	return nil, false
}

// DeletePasskey removes a bound passkey credential unless it is the last one.
func (s *Store) DeletePasskey(credID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.data.Admin.Credentials) <= 1 {
		for _, c := range s.data.Admin.Credentials {
			if c.ID == credID {
				return ErrCannotDeleteLastPasskey
			}
		}
		return ErrCredentialNotFound
	}

	idx := -1
	for i, c := range s.data.Admin.Credentials {
		if c.ID == credID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrCredentialNotFound
	}

	s.data.Admin.Credentials = append(s.data.Admin.Credentials[:idx], s.data.Admin.Credentials[idx+1:]...)
	s.data.Admin.UpdatedAt = time.Now()
	return s.saveLocked()
}

// UpdateSignCount updates WebAuthn counter and last used time for a specific credential.
func (s *Store) UpdateSignCount(credID string, count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for i := range s.data.Admin.Credentials {
		if s.data.Admin.Credentials[i].ID == credID || (credID == "" && len(s.data.Admin.Credentials) == 1) {
			s.data.Admin.Credentials[i].SignCount = count
			s.data.Admin.Credentials[i].LastUsedAt = now
			return s.saveLocked()
		}
	}
	return ErrCredentialNotFound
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
