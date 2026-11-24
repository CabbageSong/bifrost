package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// ParseECPublicKey parses an ECDSA P-256 public key from multiple possible representations:
// 1. Raw SEC1 uncompressed hex (65 bytes, e.g. "04a1b2...", 130 hex chars)
// 2. Raw SEC1 compressed hex (33 bytes, e.g. "02a1b2...", 66 hex chars)
// 3. Raw SEC1 Base64 / Base64URL string
// 4. Standard PKIX PEM ("-----BEGIN PUBLIC KEY-----")
// 5. Standard PKIX ASN.1 DER bytes
func ParseECPublicKey(input string) (*ecdsa.PublicKey, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty public key input")
	}

	// Case 1: PEM format
	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("failed to decode PEM block")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKIX PEM: %w", err)
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("PEM key is not an ECDSA public key")
		}
		return ecPub, nil
	}

	// Case 2: Hex-encoded SEC1 point (130 chars = 65 bytes uncompressed, or 66 chars = 33 bytes compressed)
	if len(trimmed) == 130 || len(trimmed) == 66 {
		rawBytes, err := hex.DecodeString(trimmed)
		if err == nil {
			x, y := elliptic.Unmarshal(elliptic.P256(), rawBytes)
			if x != nil && y != nil {
				return &ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     x,
					Y:     y,
				}, nil
			}
		}
	}

	// Case 3: Try decoding as Base64 / Base64URL
	b64Bytes, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		b64Bytes, err = base64.StdEncoding.DecodeString(trimmed)
	}
	if err == nil {
		// Could be raw SEC1 point
		if len(b64Bytes) == 65 || len(b64Bytes) == 33 {
			x, y := elliptic.Unmarshal(elliptic.P256(), b64Bytes)
			if x != nil && y != nil {
				return &ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     x,
					Y:     y,
				}, nil
			}
		}
		// Or could be DER encoded PKIX
		if pub, err := x509.ParsePKIXPublicKey(b64Bytes); err == nil {
			if ecPub, ok := pub.(*ecdsa.PublicKey); ok {
				return ecPub, nil
			}
		}
	}

	return nil, fmt.Errorf("unsupported public key format for: %s", trimmed[:min(len(trimmed), 32)])
}

// EncodeECPublicKeyHex exports an ECDSA P-256 public key as uncompressed SEC1 hex ("04...").
func EncodeECPublicKeyHex(pub *ecdsa.PublicKey) string {
	bytes := elliptic.Marshal(pub.Curve, pub.X, pub.Y)
	return hex.EncodeToString(bytes)
}

// EncodeECPublicKeyPEM exports an ECDSA P-256 public key as PKIX PEM string.
func EncodeECPublicKeyPEM(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}
	return string(pem.EncodeToMemory(block)), nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
