package store

import (
	"os"
	"testing"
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

	// Setup Passkey
	credID := "test_cred_id_123"
	pubPEM := "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7p96F4cM2tZ8Nl+w+6L1K3Uv2m+Y\n-----END PUBLIC KEY-----"
	err = st.SetupAdminPasskey(admin.InitToken, credID, pubPEM)
	if err != nil {
		t.Fatalf("SetupAdminPasskey failed: %v", err)
	}

	admin = st.GetAdminAuth()
	if !admin.Initialized {
		t.Fatal("expected admin to be initialized")
	}
	if admin.InitToken != "" {
		t.Fatal("expected InitToken to be destroyed")
	}
	if admin.CredentialID != credID {
		t.Fatalf("unexpected credID: %s", admin.CredentialID)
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
	if !admin2.Initialized || admin2.CredentialID != credID {
		t.Fatal("persistence test failed for admin")
	}
	got2, err := st2.GetDevice(dev1.PublicKey)
	if err != nil || got2.RoomID != "room-living" || got2.Status != "disabled" {
		t.Fatal("persistence test failed for device")
	}
}
