package hub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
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

	// 0. Old /admin endpoints should return 404
	oldAdminReq := httptest.NewRequest(http.MethodGet, "/admin", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oldAdminReq)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected /admin to return 404, got %d", w.Code)
	}
	oldApiReq := httptest.NewRequest(http.MethodGet, "/api/admin/status", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, oldApiReq)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected /api/admin/status to return 404, got %d", w.Code)
	}

	// 1. Check status (initially uninitialized) on /qwe and /api/qwe/status
	qweUIReq := httptest.NewRequest(http.MethodGet, "/qwe", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, qweUIReq)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /qwe code: %d", w.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/qwe/status", nil)
	w = httptest.NewRecorder()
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
	setupChReq := httptest.NewRequest(http.MethodPost, "/api/qwe/setup-challenge", strings.NewReader(fmt.Sprintf(`{"initToken":"%s"}`, initToken)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, setupChReq)
	if w.Code != http.StatusOK {
		t.Fatalf("setup-challenge failed: %d %s", w.Code, w.Body.String())
	}

	// 3. Setup Passkey
	adminKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	adminPubDER, _ := x509.MarshalPKIXPublicKey(&adminKey.PublicKey)

	setupPasskeyReq := httptest.NewRequest(http.MethodPost, "/api/qwe/setup-passkey", strings.NewReader(fmt.Sprintf(`{"initToken":"%s","name":"Primary","credentialId":"cred-test-123","publicKeyDer":"%s"}`,
		initToken,
		base64.RawURLEncoding.EncodeToString(adminPubDER),
	)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, setupPasskeyReq)
	if w.Code != http.StatusOK {
		t.Fatalf("setup-passkey failed: %d %s", w.Code, w.Body.String())
	}

	// Capture session cookie
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected admin session cookie after setup-passkey")
	}
	adminCookie := cookies[0]

	// 3b. Generate temporary bind token and add a second Passkey
	bindTokReq := httptest.NewRequest(http.MethodPost, "/api/qwe/passkeys/bind-token", nil)
	bindTokReq.AddCookie(adminCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, bindTokReq)
	if w.Code != http.StatusOK {
		t.Fatalf("bind-token generation failed: %d %s", w.Code, w.Body.String())
	}
	var bindTokResp struct {
		BindToken string `json:"bindToken"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &bindTokResp)
	if bindTokResp.BindToken == "" {
		t.Fatal("expected non-empty bindToken")
	}

	adminKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	adminPubDER2, _ := x509.MarshalPKIXPublicKey(&adminKey2.PublicKey)
	bindReq := httptest.NewRequest(http.MethodPost, "/api/qwe/bind-passkey", strings.NewReader(fmt.Sprintf(`{"bindToken":"%s","name":"Phone","credentialId":"cred-test-456","publicKeyDer":"%s"}`,
		bindTokResp.BindToken,
		base64.RawURLEncoding.EncodeToString(adminPubDER2),
	)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, bindReq)
	if w.Code != http.StatusOK {
		t.Fatalf("bind-passkey failed: %d %s", w.Code, w.Body.String())
	}

	// Verify login-challenge returns both credentialIds
	loginChReq := httptest.NewRequest(http.MethodPost, "/api/qwe/login-challenge", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, loginChReq)
	if w.Code != http.StatusOK {
		t.Fatalf("login-challenge failed: %d %s", w.Code, w.Body.String())
	}
	var loginChResp struct {
		CredentialIDs []string `json:"credentialIds"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &loginChResp)
	if len(loginChResp.CredentialIDs) != 2 {
		t.Fatalf("expected 2 credentialIds, got %v", loginChResp.CredentialIDs)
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
