package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreLifecycle(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "starbase_store_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	st, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}

	admin := st.GetAdminAuth()
	if admin.Initialized {
		t.Fatal("expected uninitialized admin on first run")
	}
	if admin.InitToken == "" {
		t.Fatal("expected non-empty InitToken")
	}

	if !st.VerifyInitToken(admin.InitToken) {
		t.Fatal("VerifyInitToken failed for generated token")
	}
	if st.VerifyInitToken("wrong_token") {
		t.Fatal("VerifyInitToken succeeded for wrong token")
	}

	// Setup first Passkey
	credID1 := "test_cred_id_123"
	pubPEM := "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7p96F4cM2tZ8Nl+w+6L1K3Uv2m+Y\n-----END PUBLIC KEY-----"
	if err := st.SetupAdminPasskey(admin.InitToken, credID1, pubPEM, "MacBook"); err != nil {
		t.Fatalf("SetupAdminPasskey failed: %v", err)
	}

	admin = st.GetAdminAuth()
	if !admin.Initialized {
		t.Fatal("expected admin to be initialized")
	}
	if admin.InitToken != "" {
		t.Fatal("expected InitToken to be destroyed")
	}
	if len(admin.Credentials) != 1 || admin.Credentials[0].ID != credID1 {
		t.Fatalf("unexpected credentials: %+v", admin.Credentials)
	}

	// Cannot delete the last remaining Passkey
	if err := st.DeletePasskey(credID1); err != ErrCannotDeleteLastPasskey {
		t.Fatalf("expected ErrCannotDeleteLastPasskey, got %v", err)
	}

	// Generate temporary bind token and add second Passkey
	bindTok, _, err := st.GenerateBindToken(10 * time.Minute)
	if err != nil {
		t.Fatalf("GenerateBindToken failed: %v", err)
	}
	if !st.VerifyBindToken(bindTok) {
		t.Fatal("VerifyBindToken failed")
	}
	credID2 := "test_cred_id_456"
	if err := st.AddAdminPasskey(bindTok, credID2, pubPEM, "Phone Bitwarden"); err != nil {
		t.Fatalf("AddAdminPasskey failed: %v", err)
	}
	if st.VerifyBindToken(bindTok) {
		t.Fatal("expected bindToken to be single-use and destroyed")
	}
	if pks := st.ListPasskeys(); len(pks) != 2 {
		t.Fatalf("expected 2 passkeys, got %d", len(pks))
	}

	// Delete first Passkey now that 2 exist
	if err := st.DeletePasskey(credID1); err != nil {
		t.Fatalf("DeletePasskey failed: %v", err)
	}
	if pks := st.ListPasskeys(); len(pks) != 1 || pks[0].ID != credID2 {
		t.Fatalf("expected only credID2 to remain, got %+v", pks)
	}

	// Add devices
	dev1 := &Device{
		PublicKey: "04a1b2c3d4e5f60011223344556677889900aabbccddeeff0011223344556677889900aabbccddeeff0011223344556677889900aabbccddeeff001122334455667788",
		RoomID:    "room-living",
		Remark:    "Camera 1",
	}
	if err := st.UpsertDevice(dev1); err != nil {
		t.Fatalf("UpsertDevice failed: %v", err)
	}

	got, err := st.GetDevice(dev1.PublicKey)
	if err != nil {
		t.Fatalf("GetDevice failed: %v", err)
	}
	if got.RoomID != "room-living" {
		t.Fatalf("unexpected room: %s", got.RoomID)
	}
	if got.Status != "active" {
		t.Fatalf("unexpected status: %s", got.Status)
	}

	// Disable device
	if err := st.SetDeviceStatus(dev1.PublicKey, "disabled"); err != nil {
		t.Fatalf("SetDeviceStatus failed: %v", err)
	}
	got, _ = st.GetDevice(dev1.PublicKey)
	if got.Status != "disabled" {
		t.Fatalf("expected disabled status")
	}

	// Re-open store from same file to test persistence
	st2, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("failed to re-open store: %v", err)
	}
	admin2 := st2.GetAdminAuth()
	if !admin2.Initialized || len(admin2.Credentials) != 1 || admin2.Credentials[0].ID != credID2 {
		t.Fatalf("persistence test failed for admin: %+v", admin2)
	}
	got2, err := st2.GetDevice(dev1.PublicKey)
	if err != nil || got2.RoomID != "room-living" || got2.Status != "disabled" {
		t.Fatal("persistence test failed for device")
	}
}

func TestLegacyAdminMigration(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "starbase_legacy_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	legacy := map[string]interface{}{
		"admin": map[string]interface{}{
			"initialized":    true,
			"credential_id":  "legacy_cred_1",
			"public_key_pem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7p96F4cM2tZ8Nl+w+6L1K3Uv2m+Y\n-----END PUBLIC KEY-----",
			"sign_count":     5,
			"updated_at":     time.Now().UTC().Format(time.RFC3339),
		},
		"devices": map[string]interface{}{},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(tmpDir, "starbase_db.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}

	st, err := NewStore(tmpDir)
	if err != nil {
		t.Fatalf("NewStore migration failed: %v", err)
	}
	pks := st.ListPasskeys()
	if len(pks) != 1 || pks[0].ID != "legacy_cred_1" || pks[0].SignCount != 5 {
		t.Fatalf("unexpected migrated passkeys: %+v", pks)
	}
}
