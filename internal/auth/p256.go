package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxClockSkew       = 60 * time.Second
	defaultMaxReplayCacheSize = 16384
)

var (
	ErrInvalidHostID    = errors.New("invalid host_id")
	ErrTimestampExpired = errors.New("registration timestamp outside allowed window")
	ErrInvalidSignature = errors.New("invalid signature")
	ErrReplayDetected   = errors.New("registration signature replay detected")
)

// GenerateKey creates a new ECDSA P-256 private key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// SavePrivateKeyPEM atomically writes a P-256 private key to disk in PEM format with 0600 permissions.
func SavePrivateKeyPEM(path string, key *ecdsa.PrivateKey) error {
	if key == nil {
		return errors.New("nil private key")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal ec private key: %w", err)
	}
	block := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}
	encoded := pem.EncodeToMemory(block)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create key parent dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp key file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp key file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("commit key file: %w", err)
	}
	cleanup = false
	return nil
}

// LoadPrivateKeyPEM reads a P-256 private key from a SEC1 or PKCS#8 PEM file.
func LoadPrivateKeyPEM(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		if key.Curve != elliptic.P256() {
			return nil, errors.New("private key is not P-256")
		}
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key PEM (SEC1/PKCS8): %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("pkcs8 private key is not ECDSA")
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("private key is not P-256")
	}
	return key, nil
}

// EncodeHostID encodes a P-256 public key as compressed SEC1 hex (66 lowercase hex chars).
func EncodeHostID(pub *ecdsa.PublicKey) string {
	compressed := elliptic.MarshalCompressed(elliptic.P256(), pub.X, pub.Y)
	return hex.EncodeToString(compressed)
}

// DecodeHostID parses a compressed SEC1 hex string into a P-256 public key.
func DecodeHostID(hostID string) (*ecdsa.PublicKey, error) {
	raw, err := hex.DecodeString(hostID)
	if err != nil || len(raw) != 33 {
		return nil, ErrInvalidHostID
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), raw)
	if x == nil || y == nil {
		return nil, ErrInvalidHostID
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}, nil
}

// ParsePublicKey parses either a 66-char compressed SEC1 hex string or a SPKI PEM
// P-256 public key and returns the parsed key along with its canonical compressed hex ID.
func ParsePublicKey(raw string) (*ecdsa.PublicKey, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", ErrInvalidHostID
	}
	if strings.HasPrefix(trimmed, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, "", errors.New("failed to decode public key PEM block")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, "", fmt.Errorf("parse public key PEM: %w", err)
		}
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, "", errors.New("public key is not ECDSA P-256")
		}
		return pub, EncodeHostID(pub), nil
	}
	canonical := strings.ToLower(trimmed)
	pub, err := DecodeHostID(canonical)
	if err != nil {
		return nil, "", err
	}
	return pub, canonical, nil
}

func normalizeField(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func registrationPayload(bundleSHA256 string, timestamp int64) string {
	return bundleSHA256 + "|" + strconv.FormatInt(timestamp, 10)
}

// AdminBindPayload builds the canonical payload signed by the admin key to bind a room.
func AdminBindPayload(roomID, hostID, mode string, timestamp int64) string {
	return "admin-bind|" + normalizeField(roomID) + "|" + normalizeField(hostID) + "|" + normalizeField(mode) + "|" + strconv.FormatInt(timestamp, 10)
}

// AdminUnbindPayload builds the canonical payload signed by the admin key to unbind a room.
func AdminUnbindPayload(roomID string, timestamp int64) string {
	return "admin-unbind|" + normalizeField(roomID) + "|" + strconv.FormatInt(timestamp, 10)
}

// AdminListPayload builds the canonical payload signed by the admin key to list bound rooms.
func AdminListPayload(timestamp int64) string {
	return "admin-list|" + strconv.FormatInt(timestamp, 10)
}

func signPayload(priv *ecdsa.PrivateKey, payload string) (string, error) {
	if priv == nil {
		return "", errors.New("nil private key")
	}
	digest := sha256.Sum256([]byte(payload))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign payload: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

func checkClockSkew(timestamp int64, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	const maxAllowedSkew = 24 * time.Hour
	if maxSkew > maxAllowedSkew {
		maxSkew = maxAllowedSkew
	}

	nowSec := now.Unix()
	maxSkewSec := int64(maxSkew/time.Second) + 1
	if timestamp < nowSec-maxSkewSec || timestamp > nowSec+maxSkewSec {
		return ErrTimestampExpired
	}
	diffSec := nowSec - timestamp
	if diffSec < 0 {
		diffSec = -diffSec
	}
	if time.Duration(diffSec)*time.Second > maxSkew {
		return ErrTimestampExpired
	}
	return nil
}

func verifySignedPayload(pubKeyHex, payload string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	if err := checkClockSkew(timestamp, now, maxSkew); err != nil {
		return err
	}
	pub, err := DecodeHostID(strings.ToLower(strings.TrimSpace(pubKeyHex)))
	if err != nil {
		return err
	}
	sigBytes, err := decodeSignatureBase64URL(signature)
	if err != nil {
		return ErrInvalidSignature
	}
	digest := sha256.Sum256([]byte(payload))
	if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// SignRegistration signs "bundleSHA256|timestamp" using the host's P-256 private key.
func SignRegistration(priv *ecdsa.PrivateKey, bundleSHA256 string, timestamp int64) (string, error) {
	return signPayload(priv, registrationPayload(bundleSHA256, timestamp))
}

// VerifyRegistration checks clock skew without integer overflow and verifies the host P-256 ECDSA signature.
func VerifyRegistration(hostID, bundleSHA256 string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	return verifySignedPayload(hostID, registrationPayload(bundleSHA256, timestamp), timestamp, signature, now, maxSkew)
}

// SignAdminBind signs an admin room-binding payload using the admin P-256 private key.
func SignAdminBind(priv *ecdsa.PrivateKey, roomID, hostID, mode string, timestamp int64) (string, error) {
	return signPayload(priv, AdminBindPayload(roomID, hostID, mode, timestamp))
}

// VerifyAdminBind verifies clock skew and the admin P-256 ECDSA signature for a room binding request.
func VerifyAdminBind(adminPubKeyHex, roomID, hostID, mode string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	return verifySignedPayload(adminPubKeyHex, AdminBindPayload(roomID, hostID, mode, timestamp), timestamp, signature, now, maxSkew)
}

// SignAdminUnbind signs an admin room-unbinding payload using the admin P-256 private key.
func SignAdminUnbind(priv *ecdsa.PrivateKey, roomID string, timestamp int64) (string, error) {
	return signPayload(priv, AdminUnbindPayload(roomID, timestamp))
}

// VerifyAdminUnbind verifies clock skew and the admin P-256 ECDSA signature for a room unbinding request.
func VerifyAdminUnbind(adminPubKeyHex, roomID string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	return verifySignedPayload(adminPubKeyHex, AdminUnbindPayload(roomID, timestamp), timestamp, signature, now, maxSkew)
}

// SignAdminList signs an admin room-list query payload using the admin P-256 private key.
func SignAdminList(priv *ecdsa.PrivateKey, timestamp int64) (string, error) {
	return signPayload(priv, AdminListPayload(timestamp))
}

// VerifyAdminList verifies clock skew and the admin P-256 ECDSA signature for a room list request.
func VerifyAdminList(adminPubKeyHex string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	return verifySignedPayload(adminPubKeyHex, AdminListPayload(timestamp), timestamp, signature, now, maxSkew)
}

func decodeSignatureBase64URL(sig string) ([]byte, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(sig), "=")
	if trimmed == "" {
		return nil, ErrInvalidSignature
	}
	return base64.RawURLEncoding.DecodeString(trimmed)
}

type ecdsaSignature struct {
	R, S *big.Int
}

// ReplayCache tracks verified registration signatures within the allowed clock-skew window
// to prevent replay attacks (including ECDSA S-malleability variants).
type ReplayCache struct {
	mu         sync.Mutex
	seen       map[[32]byte]time.Time
	maxEntries int
}

// NewReplayCache creates a bounded concurrency-safe replay cache.
func NewReplayCache(maxEntries int) *ReplayCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxReplayCacheSize
	}
	return &ReplayCache{
		seen:       make(map[[32]byte]time.Time),
		maxEntries: maxEntries,
	}
}

// CheckAndRecord returns ErrReplayDetected if the host registration signature (or its malleable twin)
// was already used within its validity window; otherwise it records the canonical fingerprint.
func (rc *ReplayCache) CheckAndRecord(hostID, bundleSHA256 string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	return rc.CheckAndRecordPayload(hostID, "host-register", bundleSHA256, timestamp, signature, now, maxSkew)
}

// CheckAndRecordPayload returns ErrReplayDetected if the signature (or its malleable twin) for
// (signerID, domain, payload, timestamp) was already used within its validity window.
func (rc *ReplayCache) CheckAndRecordPayload(signerID, domain, payload string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	if rc == nil {
		return nil
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	fp, err := canonicalSignatureFingerprint(signerID, domain, payload, timestamp, signature)
	if err != nil {
		return ErrInvalidSignature
	}

	// A timestamp valid within [ts - maxSkew, ts + maxSkew] can remain valid up to ts + maxSkew,
	// which is at most now + 2*maxSkew when accepted at the earliest edge.
	expiresAt := now.Add(2*maxSkew + time.Second)

	rc.mu.Lock()
	defer rc.mu.Unlock()

	if exp, exists := rc.seen[fp]; exists && now.Before(exp) {
		return ErrReplayDetected
	}

	// Prune expired entries when needed or periodically when approaching capacity.
	if len(rc.seen) >= rc.maxEntries {
		for k, exp := range rc.seen {
			if !now.Before(exp) {
				delete(rc.seen, k)
			}
		}
		if len(rc.seen) >= rc.maxEntries {
			// Evict oldest expiring entry to bound memory usage.
			var oldestKey [32]byte
			var oldestExp time.Time
			first := true
			for k, exp := range rc.seen {
				if first || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
					first = false
				}
			}
			if !first {
				delete(rc.seen, oldestKey)
			}
		}
	}

	rc.seen[fp] = expiresAt
	return nil
}

func canonicalSignatureFingerprint(signerID, domain, payload string, timestamp int64, signature string) ([32]byte, error) {
	sigBytes, err := decodeSignatureBase64URL(signature)
	if err != nil {
		return [32]byte{}, err
	}
	var parsed ecdsaSignature
	rest, err := asn1.Unmarshal(sigBytes, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return [32]byte{}, ErrInvalidSignature
	}

	order := elliptic.P256().Params().N
	if parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 || parsed.R.Cmp(order) >= 0 || parsed.S.Cmp(order) >= 0 {
		return [32]byte{}, ErrInvalidSignature
	}
	halfOrder := new(big.Int).Rsh(order, 1)
	canonS := new(big.Int).Set(parsed.S)
	if canonS.Cmp(halfOrder) > 0 {
		canonS.Sub(order, canonS)
	}

	writeLenPrefixed := func(h interface{ Write([]byte) (int, error) }, s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}

	h := sha256.New()
	writeLenPrefixed(h, signerID)
	writeLenPrefixed(h, domain)
	writeLenPrefixed(h, payload)
	writeLenPrefixed(h, strconv.FormatInt(timestamp, 10))
	var buf [32]byte
	h.Write(parsed.R.FillBytes(buf[:]))
	h.Write(canonS.FillBytes(buf[:]))

	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
