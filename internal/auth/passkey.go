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
