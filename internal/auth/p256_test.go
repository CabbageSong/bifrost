package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeyGenSignAndVerify(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	hostID := EncodeHostID(&key.PublicKey)
	if len(hostID) != 66 {
		t.Fatalf("expected 66-char hex hostID, got %d (%s)", len(hostID), hostID)
	}

	pub, err := DecodeHostID(hostID)
	if err != nil {
		t.Fatalf("DecodeHostID failed: %v", err)
	}
	if EncodeHostID(pub) != hostID {
		t.Fatalf("round-trip hostID mismatch")
	}

	now := time.Unix(1733200000, 0)
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sig, err := SignRegistration(key, sha, now.Unix())
	if err != nil {
		t.Fatalf("SignRegistration failed: %v", err)
	}

	if err := VerifyRegistration(hostID, sha, now.Unix(), sig, now.Add(30*time.Second), DefaultMaxClockSkew); err != nil {
		t.Fatalf("VerifyRegistration expected nil, got %v", err)
	}

	// Expired timestamp must fail.
	if err := VerifyRegistration(hostID, sha, now.Unix(), sig, now.Add(120*time.Second), DefaultMaxClockSkew); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired, got %v", err)
	}

	// Extreme timestamps that would overflow int64 nanoseconds must also fail with ErrTimestampExpired.
	for _, extremeTS := range []int64{
		math.MinInt64,
		math.MaxInt64,
		now.Unix() + 10_000_000_000,
		now.Unix() - 10_000_000_000,
	} {
		badSig, err := SignRegistration(key, sha, extremeTS)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRegistration(hostID, sha, extremeTS, badSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("timestamp %d expected ErrTimestampExpired, got %v", extremeTS, err)
		}
	}

	// Tampered sha must fail.
	if err := VerifyRegistration(hostID, "0000"+sha[4:], now.Unix(), sig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Wrong host key must fail.
	otherKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	otherHostID := EncodeHostID(&otherKey.PublicKey)
	if err := VerifyRegistration(otherHostID, sha, now.Unix(), sig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong key, got %v", err)
	}
}

func TestSaveAndLoadPrivateKeyPEM(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host.key")

	orig, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := SavePrivateKeyPEM(keyPath, orig); err != nil {
		t.Fatalf("SavePrivateKeyPEM failed: %v", err)
	}
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
	}

	loaded, err := LoadPrivateKeyPEM(keyPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM failed: %v", err)
	}
	if EncodeHostID(&orig.PublicKey) != EncodeHostID(&loaded.PublicKey) {
		t.Fatalf("loaded key does not match original key")
	}

	// PKCS#8 PEM (as exported by WebCrypto / OpenSSL) must also load cleanly.
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(orig)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8Path := filepath.Join(dir, "host-pkcs8.key")
	if err := os.WriteFile(pkcs8Path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedPKCS8, err := LoadPrivateKeyPEM(pkcs8Path)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM PKCS#8 failed: %v", err)
	}
	if EncodeHostID(&orig.PublicKey) != EncodeHostID(&loadedPKCS8.PublicKey) {
		t.Fatalf("PKCS#8 loaded key mismatch")
	}

	// Non-P-256 EC key (e.g. P-384) must be rejected.
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384Key)
	p384Path := filepath.Join(dir, "p384.key")
	_ = os.WriteFile(p384Path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}), 0o600)
	if _, err := LoadPrivateKeyPEM(p384Path); err == nil {
		t.Fatal("expected error loading P-384 key")
	}

	// ParsePublicKey supports both compressed hex and SPKI PEM, and rejects P-384 PEM.
	spkiDER, err := x509.MarshalPKIXPublicKey(&orig.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	spkiPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER}))
	_, hexFromPEM, err := ParsePublicKey(spkiPEM)
	if err != nil {
		t.Fatalf("ParsePublicKey PEM failed: %v", err)
	}
	wantHex := EncodeHostID(&orig.PublicKey)
	if hexFromPEM != wantHex {
		t.Fatalf("ParsePublicKey PEM got %s, want %s", hexFromPEM, wantHex)
	}
	_, hexFromHex, err := ParsePublicKey("  " + wantHex + "\n")
	if err != nil || hexFromHex != wantHex {
		t.Fatalf("ParsePublicKey hex got (%q, %v), want %s", hexFromHex, err, wantHex)
	}
	p384PubDER, _ := x509.MarshalPKIXPublicKey(&p384Key.PublicKey)
	if _, _, err := ParsePublicKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384PubDER}))); err == nil {
		t.Fatal("expected error parsing P-384 public key PEM")
	}
}

func TestReplayCacheRejectsDuplicateAndAllowsFreshSignature(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := EncodeHostID(&key.PublicKey)
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	now := time.Unix(1733200000, 0)

	sig1, err := SignRegistration(key, sha, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	rc := NewReplayCache(16)

	if err := rc.CheckAndRecord(hostID, sha, now.Unix(), sig1, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("first CheckAndRecord expected nil, got %v", err)
	}
	// Exact replay within window must be rejected.
	if err := rc.CheckAndRecord(hostID, sha, now.Unix(), sig1, now.Add(10*time.Second), DefaultMaxClockSkew); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// ECDSA S-malleability twin (R, N-S) must also be rejected as replay.
	rawSig, _ := base64.RawURLEncoding.DecodeString(sig1)
	var parsed ecdsaSignature
	_, _ = asn1.Unmarshal(rawSig, &parsed)
	malleableS := new(big.Int).Sub(elliptic.P256().Params().N, parsed.S)
	malleableDER, _ := asn1.Marshal(ecdsaSignature{R: parsed.R, S: malleableS})
	malleableSig := base64.RawURLEncoding.EncodeToString(malleableDER)
	if err := VerifyRegistration(hostID, sha, now.Unix(), malleableSig, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("malleable twin should be mathematically valid ECDSA, got %v", err)
	}
	if err := rc.CheckAndRecord(hostID, sha, now.Unix(), malleableSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected for malleable twin, got %v", err)
	}

	// Fresh signature signed at the exact same unix second must succeed (distinct ECDSA nonce).
	sig2, err := SignRegistration(key, sha, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.CheckAndRecord(hostID, sha, now.Unix(), sig2, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("expected fresh same-second signature to pass, got %v", err)
	}

	// Bounded capacity eviction must not panic or block when cache is full.
	smallRC := NewReplayCache(2)
	for i := 0; i < 5; i++ {
		s, _ := SignRegistration(key, sha, now.Unix())
		if err := smallRC.CheckAndRecord(hostID, sha, now.Unix(), s, now, DefaultMaxClockSkew); err != nil {
			t.Fatalf("bounded cache insert %d failed: %v", i, err)
		}
	}
}

func TestAdminBindAndUnbindSignaturesAndReplay(t *testing.T) {
	adminKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	adminPub := EncodeHostID(&adminKey.PublicKey)

	hostKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := EncodeHostID(&hostKey.PublicKey)

	now := time.Unix(1733200000, 0)
	bindSig, err := SignAdminBind(adminKey, "Demo", hostID, "Static", now.Unix())
	if err != nil {
		t.Fatalf("SignAdminBind failed: %v", err)
	}
	if err := VerifyAdminBind(adminPub, "demo", hostID, "static", now.Unix(), bindSig, now.Add(10*time.Second), DefaultMaxClockSkew); err != nil {
		t.Fatalf("VerifyAdminBind failed: %v", err)
	}
	if err := VerifyAdminBind(adminPub, "other", hostID, "static", now.Unix(), bindSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered room_id, got %v", err)
	}
	if err := VerifyAdminBind(adminPub, "demo", hostID, "p2p", now.Unix(), bindSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered mode, got %v", err)
	}
	if err := VerifyAdminBind(hostID, "demo", hostID, "static", now.Unix(), bindSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for non-admin key, got %v", err)
	}

	unbindSig, err := SignAdminUnbind(adminKey, "demo", now.Unix())
	if err != nil {
		t.Fatalf("SignAdminUnbind failed: %v", err)
	}
	if err := VerifyAdminUnbind(adminPub, "demo", now.Unix(), unbindSig, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("VerifyAdminUnbind failed: %v", err)
	}
	if err := VerifyAdminUnbind(adminPub, "other", now.Unix(), unbindSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered unbind room_id, got %v", err)
	}

	rc := NewReplayCache(16)
	bindPayload := AdminBindPayload("demo", hostID, "static", now.Unix())
	if err := rc.CheckAndRecordPayload(adminPub, "admin-bind", bindPayload, now.Unix(), bindSig, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("first CheckAndRecordPayload failed: %v", err)
	}
	if err := rc.CheckAndRecordPayload(adminPub, "admin-bind", bindPayload, now.Unix(), bindSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on admin bind replay, got %v", err)
	}

	listSig, err := SignAdminList(adminKey, now.Unix())
	if err != nil {
		t.Fatalf("SignAdminList failed: %v", err)
	}
	if err := VerifyAdminList(adminPub, now.Unix(), listSig, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("VerifyAdminList failed: %v", err)
	}
	if err := VerifyAdminList(hostID, now.Unix(), listSig, now, DefaultMaxClockSkew); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for non-admin list sig, got %v", err)
	}
}
