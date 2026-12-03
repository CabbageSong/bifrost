package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"time"
)

const DefaultMaxClockSkew = 60 * time.Second

var (
	ErrInvalidHostID    = errors.New("invalid host_id")
	ErrTimestampExpired = errors.New("registration timestamp outside allowed window")
	ErrInvalidSignature = errors.New("invalid signature")
)

// GenerateKey creates a new ECDSA P-256 private key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// SavePrivateKeyPEM writes a P-256 private key to disk in PEM format with 0600 permissions.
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
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}

// LoadPrivateKeyPEM reads a P-256 private key from a PEM file.
func LoadPrivateKeyPEM(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ec private key: %w", err)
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

// registrationDigest builds the SHA-256 digest of "bundleSHA256|timestamp".
func registrationDigest(bundleSHA256 string, timestamp int64) [32]byte {
	payload := bundleSHA256 + "|" + strconv.FormatInt(timestamp, 10)
	return sha256.Sum256([]byte(payload))
}

// SignRegistration signs "bundleSHA256|timestamp" using the host's P-256 private key.
func SignRegistration(priv *ecdsa.PrivateKey, bundleSHA256 string, timestamp int64) (string, error) {
	if priv == nil {
		return "", errors.New("nil private key")
	}
	digest := registrationDigest(bundleSHA256, timestamp)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign registration: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyRegistration checks clock skew and verifies the P-256 ECDSA signature.
func VerifyRegistration(hostID, bundleSHA256 string, timestamp int64, signature string, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	skew := time.Duration(math.Abs(float64(now.Unix()-timestamp))) * time.Second
	if skew > maxSkew {
		return ErrTimestampExpired
	}

	pub, err := DecodeHostID(hostID)
	if err != nil {
		return err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return ErrInvalidSignature
	}

	digest := registrationDigest(bundleSHA256, timestamp)
	if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}
