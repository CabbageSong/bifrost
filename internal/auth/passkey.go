package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/store"
)

var (
	ErrSessionNotFound = errors.New("invalid or expired admin session")
	ErrInvalidOrigin   = errors.New("invalid WebAuthn origin")
	ErrChallengeFail   = errors.New("WebAuthn challenge mismatch")
)

type SessionManager struct {
	mu         sync.RWMutex
	sessions   map[string]time.Time // sessionToken -> expiresAt
	challenges map[string]ChallengeData // challengeId -> { challenge, expiresAt, initToken }
}

type ChallengeData struct {
	Challenge string
	ExpiresAt time.Time
	InitToken string
}

func NewSessionManager() *SessionManager {
	sm := &SessionManager{
		sessions:   make(map[string]time.Time),
		challenges: make(map[string]ChallengeData),
	}
	go sm.cleanupLoop()
	return sm
}

func (sm *SessionManager) cleanupLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		sm.mu.Lock()
		for k, exp := range sm.sessions {
			if now.After(exp) {
				delete(sm.sessions, k)
			}
		}
		for k, c := range sm.challenges {
			if now.After(c.ExpiresAt) {
				delete(sm.challenges, k)
			}
		}
		sm.mu.Unlock()
	}
}

func (sm *SessionManager) CreateChallenge(initToken string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	ch := base64.RawURLEncoding.EncodeToString(b)

	sm.mu.Lock()
	sm.challenges[ch] = ChallengeData{
		Challenge: ch,
		ExpiresAt: time.Now().Add(5 * time.Minute),
		InitToken: initToken,
	}
	sm.mu.Unlock()
	return ch
}

func (sm *SessionManager) ConsumeChallenge(ch string) (ChallengeData, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	c, ok := sm.challenges[ch]
	if !ok || time.Now().After(c.ExpiresAt) {
		delete(sm.challenges, ch)
		return ChallengeData{}, false
	}
	delete(sm.challenges, ch)
	return c, true
}

func (sm *SessionManager) CreateSession() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)

	sm.mu.Lock()
	sm.sessions[tok] = time.Now().Add(24 * time.Hour)
	sm.mu.Unlock()
	return tok
}

func (sm *SessionManager) DestroySession(token string) {
	sm.mu.Lock()
	delete(sm.sessions, token)
	sm.mu.Unlock()
}

func (sm *SessionManager) IsValidSession(token string) bool {
	if token == "" {
		return false
	}
	sm.mu.RLock()
	exp, ok := sm.sessions[token]
	sm.mu.RUnlock()
	return ok && time.Now().Before(exp)
}

// ClientDataJSON parses the WebAuthn clientDataJSON
type ClientDataJSON struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}

// ParseClientDataJSON decodes and unmarshals clientDataJSON
func ParseClientDataJSON(rawB64 string) (*ClientDataJSON, []byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode clientDataJSON: %w", err)
		}
	}
	var cd ClientDataJSON
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, nil, fmt.Errorf("failed to unmarshal clientDataJSON: %w", err)
	}
	return &cd, raw, nil
}

// ExtractRPID derives RP ID from Host header (e.g., "example.com:8080" -> "example.com")
func ExtractRPID(r *http.Request) string {
	host := r.Host
	if strings.Contains(host, ":") {
		host = strings.Split(host, ":")[0]
	}
	return host
}

var knownPasskeyProviders = map[string]string{
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google 密码管理器",
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "Apple 密码 (iCloud Keychain)",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "Apple 密码 (iCloud Keychain)",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"50726f74-6f6e-5061-7373-50726f746f6e": "Proton Pass",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
	"eaecdef2-1c31-5634-8639-f1cbd9c00a08": "KeePassDX",
	"fdb141b2-5d84-443e-8a35-4698c205a502": "KeePassXC",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome 浏览器本地",
	"b5397666-4885-aa6b-cebf-e52262a439a2": "Chromium 浏览器本地",
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func extractAuthDataFromAttestation(attestationB64 string) []byte {
	raw, err := decodeBase64Flexible(attestationB64)
	if err != nil {
		return nil
	}
	marker := []byte{0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'}
	idx := strings.Index(string(raw), string(marker))
	if idx < 0 {
		return nil
	}
	pos := idx + len(marker)
	if pos >= len(raw) {
		return nil
	}
	hdr := raw[pos]
	var dataLen int
	var start int
	switch {
	case hdr >= 0x40 && hdr <= 0x57:
		dataLen = int(hdr - 0x40)
		start = pos + 1
	case hdr == 0x58 && pos+1 < len(raw):
		dataLen = int(raw[pos+1])
		start = pos + 2
	case hdr == 0x59 && pos+2 < len(raw):
		dataLen = int(raw[pos+1])<<8 | int(raw[pos+2])
		start = pos + 3
	default:
		return nil
	}
	if start+dataLen > len(raw) {
		return nil
	}
	return raw[start : start+dataLen]
}

// ResolvePasskeyProvider maps an AAGUID UUID + attachment + backup flag to a readable provider description.
func ResolvePasskeyProvider(aaguid, attachment string, backedUp bool) string {
	if name, ok := knownPasskeyProviders[strings.ToLower(aaguid)]; ok {
		return name
	}
	if aaguid != "" && aaguid != "00000000-0000-0000-0000-000000000000" {
		return "未知密码器 (" + aaguid[:8] + ")"
	}
	if attachment == "cross-platform" {
		return "跨设备 / 硬件安全密钥"
	}
	if backedUp {
		return "云同步 Passkey"
	}
	if attachment == "platform" {
		return "本机设备 / 浏览器内置"
	}
	return "未上报提供方"
}

// ExtractPasskeyMetadata parses AAGUID, backup flag, and provider label from registration response fields.
func ExtractPasskeyMetadata(authDataB64, attestationB64, attachment string, transports []string) store.PasskeyMetadata {
	meta := store.PasskeyMetadata{
		Attachment: strings.TrimSpace(attachment),
		Transports: transports,
	}

	var authData []byte
	if authDataB64 != "" {
		authData, _ = decodeBase64Flexible(authDataB64)
	}
	if len(authData) < 37 && attestationB64 != "" {
		authData = extractAuthDataFromAttestation(attestationB64)
	}

	if len(authData) >= 33 {
		flags := authData[32]
		meta.BackedUp = (flags & 0x10) != 0
		hasAttestedCredData := (flags & 0x40) != 0
		if hasAttestedCredData && len(authData) >= 53 {
			g := authData[37:53]
			meta.AAGUID = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", g[0:4], g[4:6], g[6:8], g[8:10], g[10:16])
		}
	}

	meta.Provider = ResolvePasskeyProvider(meta.AAGUID, meta.Attachment, meta.BackedUp)
	return meta
}

// VerifyWebAuthnAssertion verifies the assertion signature of navigator.credentials.get
func VerifyWebAuthnAssertion(
	authDataB64, clientDataJSONB64, signatureB64 string,
	credID string,
	adminPubPEM string,
	expectedChallenge string,
	expectedRPID string,
	st *store.Store,
) error {
	cd, clientDataRaw, err := ParseClientDataJSON(clientDataJSONB64)
	if err != nil {
		return err
	}
	if cd.Challenge != expectedChallenge {
		return ErrChallengeFail
	}
	if cd.Type != "webauthn.get" {
		return fmt.Errorf("unexpected clientData type: %s", cd.Type)
	}

	authData, err := base64.RawURLEncoding.DecodeString(authDataB64)
	if err != nil {
		authData, err = base64.StdEncoding.DecodeString(authDataB64)
		if err != nil {
			return fmt.Errorf("failed to decode authData: %w", err)
		}
	}
	if len(authData) < 37 {
		return errors.New("authData too short")
	}

	// 1. Check RP ID Hash
	rpIdHash := sha256.Sum256([]byte(expectedRPID))
	if !strings.EqualFold(hex.EncodeToString(authData[0:32]), hex.EncodeToString(rpIdHash[:])) {
		// Tolerant fallback for localhost / 127.0.0.1
		lhHash := sha256.Sum256([]byte("localhost"))
		if !strings.EqualFold(hex.EncodeToString(authData[0:32]), hex.EncodeToString(lhHash[:])) {
			return fmt.Errorf("RP ID hash mismatch")
		}
	}

	// 2. Check User Present Flag (bit 0 of byte 32)
	flags := authData[32]
	if (flags & 0x01) == 0 {
		return errors.New("user present flag not set")
	}

	// 3. Signature verification: signedData = authData || SHA256(clientDataRaw)
	clientDataHash := sha256.Sum256(clientDataRaw)
	signedData := append(authData, clientDataHash[:]...)
	sigHash := sha256.Sum256(signedData)

	sigBytes, err := base64.RawURLEncoding.DecodeString(signatureB64)
	if err != nil {
		sigBytes, err = base64.StdEncoding.DecodeString(signatureB64)
		if err != nil {
			return fmt.Errorf("failed to decode signature: %w", err)
		}
	}

	pubKey, err := ParseECPublicKey(adminPubPEM)
	if err != nil {
		return fmt.Errorf("failed to parse stored admin public key: %w", err)
	}

	if !verifyES256Signature(pubKey, sigHash[:], sigBytes) {
		return errors.New("WebAuthn assertion signature verification failed")
	}

	// 4. Update sign count
	signCount := uint32(authData[33])<<24 | uint32(authData[34])<<16 | uint32(authData[35])<<8 | uint32(authData[36])
	_ = st.UpdateSignCount(credID, signCount)

	return nil
}
