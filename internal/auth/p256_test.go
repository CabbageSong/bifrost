package auth

import (
	"errors"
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

	loaded, err := LoadPrivateKeyPEM(keyPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM failed: %v", err)
	}
	if EncodeHostID(&orig.PublicKey) != EncodeHostID(&loaded.PublicKey) {
		t.Fatalf("loaded key does not match original key")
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
	// Fresh signature signed at the exact same unix second must succeed (distinct ECDSA nonce).
	sig2, err := SignRegistration(key, sha, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.CheckAndRecord(hostID, sha, now.Unix(), sig2, now, DefaultMaxClockSkew); err != nil {
		t.Fatalf("expected fresh same-second signature to pass, got %v", err)
	}
}
