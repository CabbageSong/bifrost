package auth

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/store"
)

var (
	ErrInvalidTokenFormat = errors.New("invalid JWT token format")
	ErrUnsupportedAlg     = errors.New("unsupported signature algorithm, ES256 required")
	ErrTokenExpired       = errors.New("JWT token has expired")
	ErrTokenFuture        = errors.New("JWT token issued in the future")
	ErrTokenWindowTooLong = errors.New("JWT token lifetime exceeds maximum allowed window (300s)")
	ErrReplayDetected     = errors.New("JWT replay attack detected (token already used)")
	ErrSignatureInvalid   = errors.New("invalid ECDSA ES256 signature")
)

// DeviceClaims matches the JWT payload sent by Host.
type DeviceClaims struct {
	Issuer    string `json:"iss"`           // device_pubkey (hex or pem)
	IssuedAt  int64  `json:"iat"`           // unix seconds
	ExpiresAt int64  `json:"exp"`           // unix seconds
	JWTID     string `json:"jti,omitempty"` // unique token id for anti-replay
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type ecdsaSignatureASN1 struct {
	R, S *big.Int
}

// ReplayCache tracks used tokens/JTIs to prevent replay attacks.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64 // key -> expiresAt (unix timestamp)
}

func NewReplayCache() *ReplayCache {
	rc := &ReplayCache{
		seen: make(map[string]int64),
	}
	go rc.cleanupLoop()
	return rc
}

func (rc *ReplayCache) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().Unix()
		rc.mu.Lock()
		for k, exp := range rc.seen {
			if now > exp {
				delete(rc.seen, k)
			}
		}
		rc.mu.Unlock()
	}
}

func (rc *ReplayCache) CheckAndRecord(key string, exp int64) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	now := time.Now().Unix()
	if savedExp, exists := rc.seen[key]; exists && now <= savedExp {
		return false // Replay!
	}
	rc.seen[key] = exp
	return true
}

var globalReplayCache = NewReplayCache()

// ParseUnverifiedClaims extracts iss and claims from JWT without signature check.
func ParseUnverifiedClaims(tokenString string) (*DeviceClaims, *jwtHeader, string, []byte, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, nil, "", nil, ErrInvalidTokenFormat
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("invalid header base64: %w", err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, "", nil, fmt.Errorf("invalid header json: %w", err)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("invalid claims base64: %w", err)
	}

	var claims DeviceClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, nil, "", nil, fmt.Errorf("invalid claims json: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("invalid signature base64: %w", err)
	}

	signedContent := parts[0] + "." + parts[1]
	return &claims, &header, signedContent, sigBytes, nil
}

// VerifyDeviceJWT validates the Host JWT, checks anti-replay, checks device registration and returns the device.
func VerifyDeviceJWT(tokenString string, getDevice func(pubKeyStr string) (*store.Device, error)) (*store.Device, error) {
	claims, header, signedContent, sigBytes, err := ParseUnverifiedClaims(tokenString)
	if err != nil {
		return nil, err
	}

	if !strings.EqualFold(header.Alg, "ES256") {
		return nil, ErrUnsupportedAlg
	}

	if claims.Issuer == "" {
		return nil, errors.New("missing iss (device_pubkey) in token")
	}

	now := time.Now().Unix()
	const clockSkew = 30 // allow 30s clock skew

	if claims.ExpiresAt == 0 {
		return nil, errors.New("missing exp claim in token")
	}
	if now > claims.ExpiresAt+clockSkew {
		return nil, ErrTokenExpired
	}
	if claims.IssuedAt > now+clockSkew {
		return nil, ErrTokenFuture
	}
	if claims.ExpiresAt-claims.IssuedAt > 300 {
		return nil, ErrTokenWindowTooLong
	}

	// Anti-replay check
	replayKey := claims.JWTID
	if replayKey == "" {
		// Fallback to signature hash if no jti provided
		h := sha256.Sum256(sigBytes)
		replayKey = hex.EncodeToString(h[:])
	}
	replayKey = claims.Issuer + ":" + replayKey
	if !globalReplayCache.CheckAndRecord(replayKey, claims.ExpiresAt) {
		return nil, ErrReplayDetected
	}

	// 2. Fetch device from store
	device, err := getDevice(claims.Issuer)
	if err != nil {
		return nil, fmt.Errorf("device not registered: %w", err)
	}
	if device.Status != "active" {
		return nil, store.ErrDeviceDisabled
	}

	// 3. Parse public key
	pubKey, err := ParseECPublicKey(device.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid stored device public key: %w", err)
	}

	// 4. Verify ECDSA signature
	hash := sha256.Sum256([]byte(signedContent))
	if !verifyES256Signature(pubKey, hash[:], sigBytes) {
		return nil, ErrSignatureInvalid
	}

	return device, nil
}

func verifyES256Signature(pubKey *ecdsa.PublicKey, hash, sigBytes []byte) bool {
	// Standard JWT ES256 signature is IEEE P1363: 64 bytes (R[32] || S[32])
	if len(sigBytes) == 64 {
		r := new(big.Int).SetBytes(sigBytes[:32])
		s := new(big.Int).SetBytes(sigBytes[32:])
		return ecdsa.Verify(pubKey, hash, r, s)
	}

	// ASN.1 DER fallback
	var sigASN1 ecdsaSignatureASN1
	if _, err := asn1.Unmarshal(sigBytes, &sigASN1); err == nil && sigASN1.R != nil && sigASN1.S != nil {
		return ecdsa.Verify(pubKey, hash, sigASN1.R, sigASN1.S)
	}

	return false
}
