package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/store"
)

func TestParseECPublicKeyFormats(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. SEC1 Uncompressed Hex
	hexKey := EncodeECPublicKeyHex(&priv.PublicKey)
	if len(hexKey) != 130 {
		t.Fatalf("expected 130 hex chars, got %d", len(hexKey))
	}
	parsedHex, err := ParseECPublicKey(hexKey)
	if err != nil {
		t.Fatalf("ParseECPublicKey(hex) failed: %v", err)
	}
	if parsedHex.X.Cmp(priv.PublicKey.X) != 0 || parsedHex.Y.Cmp(priv.PublicKey.Y) != 0 {
		t.Fatal("parsed hex public key does not match original")
	}

	// 2. PKIX PEM
	pemKey, err := EncodeECPublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodeECPublicKeyPEM failed: %v", err)
	}
	parsedPEM, err := ParseECPublicKey(pemKey)
	if err != nil {
		t.Fatalf("ParseECPublicKey(pem) failed: %v", err)
	}
	if parsedPEM.X.Cmp(priv.PublicKey.X) != 0 || parsedPEM.Y.Cmp(priv.PublicKey.Y) != 0 {
		t.Fatal("parsed PEM public key does not match original")
	}
}

func TestVerifyDeviceJWT(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := EncodeECPublicKeyHex(&priv.PublicKey)

	// Mock device getter
	testDev := &store.Device{
		PublicKey: pubHex,
		RoomID:    "room-camera-01",
		Status:    "active",
	}
	getDevice := func(pk string) (*store.Device, error) {
		if pk == pubHex {
			return testDev, nil
		}
		return nil, store.ErrDeviceNotFound
	}

	// Helper to sign JWT (IEEE P1363: R || S 64 bytes)
	createTestToken := func(iss string, iat, exp int64, jti string) string {
		header := map[string]string{"alg": "ES256", "typ": "JWT"}
		headerB, _ := json.Marshal(header)
		headerB64 := base64.RawURLEncoding.EncodeToString(headerB)

		claims := map[string]interface{}{
			"iss": iss,
			"iat": iat,
			"exp": exp,
			"jti": jti,
		}
		claimsB, _ := json.Marshal(claims)
		claimsB64 := base64.RawURLEncoding.EncodeToString(claimsB)

		signingInput := headerB64 + "." + claimsB64
		hash := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, priv, hash[:])
		if err != nil {
			panic(err)
		}

		rBytes := r.Bytes()
		sBytes := s.Bytes()
		sig := make([]byte, 64)
		copy(sig[32-len(rBytes):32], rBytes)
		copy(sig[64-len(sBytes):64], sBytes)

		sigB64 := base64.RawURLEncoding.EncodeToString(sig)
		return signingInput + "." + sigB64
	}

	now := time.Now().Unix()

	// 1. Valid token
	tok1 := createTestToken(pubHex, now, now+60, "uuid-1")
	dev, err := VerifyDeviceJWT(tok1, getDevice)
	if err != nil {
		t.Fatalf("expected valid token, got: %v", err)
	}
	if dev.RoomID != "room-camera-01" {
		t.Fatalf("unexpected room: %s", dev.RoomID)
	}

	// 2. Anti-replay test: using tok1 again should fail
	_, err = VerifyDeviceJWT(tok1, getDevice)
	if err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got: %v", err)
	}

	// 3. Expired token
	tokExpired := createTestToken(pubHex, now-120, now-60, "uuid-2")
	_, err = VerifyDeviceJWT(tokExpired, getDevice)
	if err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got: %v", err)
	}

	// 4. Token from unregistered device
	tokUnknown := createTestToken("0411223344", now, now+60, "uuid-3")
	_, err = VerifyDeviceJWT(tokUnknown, getDevice)
	if err == nil {
		t.Fatal("expected error for unregistered device")
	}

	// 5. Disabled device
	testDev.Status = "disabled"
	tokDisabled := createTestToken(pubHex, now, now+60, "uuid-4")
	_, err = VerifyDeviceJWT(tokDisabled, getDevice)
	if err != store.ErrDeviceDisabled {
		t.Fatalf("expected ErrDeviceDisabled, got: %v", err)
	}
}

func TestExtractPasskeyMetadata(t *testing.T) {
	// Build synthetic authData with Bitwarden AAGUID (d548826e-79b4-db40-a3d8-11116f7e8349)
	authData := make([]byte, 55)
	authData[32] = 0x01 | 0x04 | 0x08 | 0x10 | 0x40 // UP + UV + BE + BS + AT
	aaguidBytes := []byte{0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40, 0xa3, 0xd8, 0x11, 0x11, 0x6f, 0x7e, 0x83, 0x49}
	copy(authData[37:53], aaguidBytes)

	meta := ExtractPasskeyMetadata(base64.RawURLEncoding.EncodeToString(authData), "", "platform", []string{"internal"})
	if meta.AAGUID != "d548826e-79b4-db40-a3d8-11116f7e8349" {
		t.Fatalf("unexpected AAGUID: %s", meta.AAGUID)
	}
	if meta.Provider != "Bitwarden" {
		t.Fatalf("unexpected provider: %s", meta.Provider)
	}
	if !meta.BackedUp {
		t.Fatal("expected BackedUp=true")
	}

	// Test fallback CBOR attestationObject extraction (Google Password Manager AAGUID)
	gpmBytes := []byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}
	copy(authData[37:53], gpmBytes)
	cborAtt := append([]byte{0xa1, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(authData))}, authData...)
	meta2 := ExtractPasskeyMetadata("", base64.RawURLEncoding.EncodeToString(cborAtt), "platform", nil)
	if meta2.Provider != "Google 密码管理器" {
		t.Fatalf("unexpected provider from attestationObject: %s", meta2.Provider)
	}
}
