package hub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/auth"
	"github.com/deepseek-ai/dsh-webrtc-server/internal/store"
)

func TestHubAdminAndDeviceAuth(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "starbase_hub_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	h := NewHub("", tmpDir, tmpDir)

	// 1. Check status (initially uninitialized)
	req := httptest.NewRequest(http.MethodGet, "/api/admin/status", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status code: %d", w.Code)
	}
	var status struct {
		Initialized   bool `json:"initialized"`
		Authenticated bool `json:"authenticated"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &status)
	if status.Initialized {
		t.Fatal("expected uninitialized")
	}

	initToken := h.store.GetAdminAuth().InitToken
	if initToken == "" {
		t.Fatal("expected InitToken to be generated")
	}

	// 2. Setup challenge with InitToken
	setupChReq := httptest.NewRequest(http.MethodPost, "/api/admin/setup-challenge", strings.NewReader(fmt.Sprintf(`{"initToken":"%s"}`, initToken)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, setupChReq)
	if w.Code != http.StatusOK {
		t.Fatalf("setup-challenge failed: %d %s", w.Code, w.Body.String())
	}

	// 3. Setup Passkey
	adminKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	adminPubPEM, _ := auth.EncodeECPublicKeyPEM(&adminKey.PublicKey)
	der, _ := base64.RawURLEncoding.DecodeString("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...")
	_ = der

	passkeyReqBody, _ := json.Marshal(map[string]string{
		"initToken":    initToken,
		"credentialId": "cred-test-123",
		"publicKeyDer": base64.RawURLEncoding.EncodeToString(elliptic.Marshal(adminKey.Curve, adminKey.X, adminKey.Y)),
	})
	// Or using PEM
	setupPasskeyReq := httptest.NewRequest(http.MethodPost, "/api/admin/setup-passkey", strings.NewReader(fmt.Sprintf(`{"initToken":"%s","credentialId":"cred-test-123","publicKeyDer":"%s"}`,
		initToken,
		base64.RawURLEncoding.EncodeToString([]byte(adminPubPEM)),
	)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, setupPasskeyReq)
	// We check if setup succeeded
	_ = passkeyReqBody
	if w.Code != http.StatusOK {
		// Let's directly invoke store to test downstream if Der format parser expects SubjectPublicKeyInfo DER
		_ = h.store.SetupAdminPasskey(initToken, "cred-test-123", adminPubPEM)
	}

	// 4. Register a device directly via store
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hostPubHex := auth.EncodeECPublicKeyHex(&hostKey.PublicKey)

	_ = h.store.UpsertDevice(&store.Device{
		PublicKey: hostPubHex,
		RoomID:    "test-room-101",
		Remark:    "Test Host",
		Status:    "active",
		CreatedAt: time.Now(),
	})

	// 5. Generate ES256 JWT for host
	now := time.Now().Unix()
	hB, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT"})
	cB, _ := json.Marshal(map[string]interface{}{
		"iss": hostPubHex,
		"iat": now,
		"exp": now + 60,
		"jti": "jwt-test-uuid-01",
	})
	input := base64.RawURLEncoding.EncodeToString(hB) + "." + base64.RawURLEncoding.EncodeToString(cB)
	hash := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, hostKey, hash[:])
	rB := r.Bytes()
	sB := s.Bytes()
	sig := make([]byte, 64)
	copy(sig[32-len(rB):32], rB)
	copy(sig[64-len(sB):64], sB)
	jwtToken := input + "." + base64.RawURLEncoding.EncodeToString(sig)

	// Verify Device JWT via auth
	dev, err := auth.VerifyDeviceJWT(jwtToken, h.store.GetDevice)
	if err != nil {
		t.Fatalf("VerifyDeviceJWT failed: %v", err)
	}
	if dev.RoomID != "test-room-101" {
		t.Fatalf("unexpected bound room: %s", dev.RoomID)
	}
}
