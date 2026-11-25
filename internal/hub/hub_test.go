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
	"github.com/deepseek-ai/dsh-webrtc-server/internal/ws"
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

	// Verify login-challenge returns discoverable challenge & rpId without leaking credentialIds
	loginChReq := httptest.NewRequest(http.MethodPost, "/api/qwe/login-challenge", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, loginChReq)
	if w.Code != http.StatusOK {
		t.Fatalf("login-challenge failed: %d %s", w.Code, w.Body.String())
	}
	var loginChResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginChResp)
	if ch, _ := loginChResp["challenge"].(string); ch == "" {
		t.Fatalf("expected non-empty challenge in login-challenge, got %v", loginChResp)
	}
	if _, exists := loginChResp["credentialIds"]; exists {
		t.Fatalf("did not expect credentialIds in discoverable-only login-challenge, got %v", loginChResp)
	}
	if _, exists := loginChResp["credentialId"]; exists {
		t.Fatalf("did not expect credentialId in discoverable-only login-challenge, got %v", loginChResp)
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

func TestSubdomainRoomRouting(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "starbase_subdomain_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	h := NewHub("", tmpDir, tmpDir)
	rm := h.getOrCreateRoom("room_A")
	rm.host = &ws.Conn{}
	rm.indexHTML = []byte("<html><head></head><body>room_A_shell</body></html>")
	rm.assetCache.Store("/assets/app.js", &CachedAsset{
		Status:      http.StatusOK,
		ContentType: "text/javascript",
		Body:        []byte("console.log('room_A')"),
	})

	// 1. Subdomain root entry (mixed case and lowercased DNS hostname)
	for _, host := range []string{"room_A.phenix.my:10001", "room_a.phenix.my:10001", "room_a.localhost:8080"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "room_A_shell") || !strings.Contains(w.Body.String(), `window.__STARBASE_ROOM__="room_A"`) {
			t.Fatalf("Host %s expected room_A shell with __STARBASE_ROOM__, got %d %s", host, w.Code, w.Body.String())
		}

		assetReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
		assetReq.Host = host
		w = httptest.NewRecorder()
		h.ServeHTTP(w, assetReq)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "console.log('room_A')") {
			t.Fatalf("Host %s expected room_A asset, got %d %s", host, w.Code, w.Body.String())
		}
	}

	// 2. Old URI-based room entry must NOT enter the room
	uriReq := httptest.NewRequest(http.MethodGet, "/room_A", nil)
	uriReq.Host = "c.phenix.my:10001"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, uriReq)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected URI /room_A on gateway host to return 404, got %d", w.Code)
	}

	// 3. Admin panel accessible on gateway host /qwe, blocked on room subdomain
	qweGateway := httptest.NewRequest(http.MethodGet, "/qwe", nil)
	qweGateway.Host = "c.phenix.my:10001"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, qweGateway)
	if w.Code != http.StatusOK {
		t.Fatalf("expected /qwe on gateway host to return 200, got %d", w.Code)
	}

	qweSub := httptest.NewRequest(http.MethodGet, "/qwe", nil)
	qweSub.Host = "room_A.phenix.my:10001"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, qweSub)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected /qwe on room subdomain to return 404, got %d", w.Code)
	}
}
