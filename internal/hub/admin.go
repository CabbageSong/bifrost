package hub

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/auth"
	"github.com/deepseek-ai/dsh-webrtc-server/internal/store"
	"github.com/deepseek-ai/dsh-webrtc-server/internal/web"
)

const (
	sessionCookieName = "starbase_admin_session"
	bindTokenTTL      = 10 * time.Minute
)

func (h *Hub) getAdminSession(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (h *Hub) setAdminSession(w http.ResponseWriter, sessionToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400, // 24 hours
	})
}

func (h *Hub) clearAdminSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (h *Hub) requireAdminAuth(w http.ResponseWriter, r *http.Request) bool {
	tok := h.getAdminSession(r)
	if !h.sessions.IsValidSession(tok) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func extractPasskeyPublicKey(publicKeyDER, attestationObject string) (string, error) {
	if publicKeyDER != "" {
		derBytes, err := base64.RawURLEncoding.DecodeString(publicKeyDER)
		if err != nil {
			derBytes, _ = base64.StdEncoding.DecodeString(publicKeyDER)
		}
		if len(derBytes) > 0 {
			if _, err := x509.ParsePKIXPublicKey(derBytes); err == nil {
				block := &pem.Block{Type: "PUBLIC KEY", Bytes: derBytes}
				return string(pem.EncodeToMemory(block)), nil
			}
			if ecPub, err := auth.ParseECPublicKey(string(derBytes)); err == nil {
				return auth.EncodeECPublicKeyPEM(ecPub)
			}
		}
		if ecPub, err := auth.ParseECPublicKey(publicKeyDER); err == nil {
			return auth.EncodeECPublicKeyPEM(ecPub)
		}
	}

	if attestationObject != "" {
		if pubPEM, err := extractPublicKeyFromAttestation(attestationObject); err == nil {
			return pubPEM, nil
		}
	}
	return "", errors.New("Failed to extract WebAuthn public key from browser response")
}

func (h *Hub) handleAdminRoute(w http.ResponseWriter, r *http.Request) {
	cleanPath := strings.TrimSuffix(r.URL.Path, "/")
	adminPath := h.adminRoutePath()
	apiPrefix := "/api" + adminPath

	// Serve HTML UI
	if cleanPath == adminPath {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(web.AdminHTML)
		return
	}

	if !strings.HasPrefix(cleanPath, apiPrefix+"/") && cleanPath != apiPrefix {
		http.NotFound(w, r)
		return
	}
	subPath := strings.TrimPrefix(cleanPath, apiPrefix)

	// API Status
	if subPath == "/status" {
		admin := h.store.GetAdminAuth()
		authed := h.sessions.IsValidSession(h.getAdminSession(r))
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"initialized":   admin.Initialized,
			"authenticated": authed,
			"passkeyCount":  len(admin.Credentials),
		})
		return
	}

	// 1. Setup challenge (initial root passkey)
	if subPath == "/setup-challenge" && r.Method == http.MethodPost {
		var req struct {
			InitToken string `json:"initToken"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}
		if !h.store.VerifyInitToken(req.InitToken) {
			writeError(w, http.StatusForbidden, "Invalid or expired INIT_TOKEN")
			return
		}

		challenge := h.sessions.CreateChallenge(req.InitToken)
		rpId := auth.ExtractRPID(r)
		writeJSON(w, http.StatusOK, map[string]string{
			"challenge": challenge,
			"rpId":      rpId,
			"userId":    base64.RawURLEncoding.EncodeToString([]byte("admin")),
		})
		return
	}

	// 2. Setup initial Passkey
	if subPath == "/setup-passkey" && r.Method == http.MethodPost {
		var req struct {
			InitToken         string   `json:"initToken"`
			Name              string   `json:"name"`
			CredentialID      string   `json:"credentialId"`
			PublicKeyDER      string   `json:"publicKeyDer"`
			AuthenticatorData string   `json:"authenticatorData"`
			AttestationObject string   `json:"attestationObject"`
			ClientDataJSON    string   `json:"clientDataJSON"`
			Attachment        string   `json:"attachment"`
			Transports        []string `json:"transports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}

		if !h.store.VerifyInitToken(req.InitToken) {
			writeError(w, http.StatusForbidden, "Invalid or expired INIT_TOKEN")
			return
		}

		pubKeyPEM, err := extractPasskeyPublicKey(req.PublicKeyDER, req.AttestationObject)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		meta := auth.ExtractPasskeyMetadata(req.AuthenticatorData, req.AttestationObject, req.Attachment, req.Transports)
		if err := h.store.SetupAdminPasskey(req.InitToken, req.CredentialID, pubKeyPEM, req.Name, meta); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

		// Establish session
		sessionTok := h.sessions.CreateSession()
		h.setAdminSession(w, sessionTok)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 2b. Bind challenge (temporary token for adding extra Passkey to root)
	if subPath == "/bind-challenge" && r.Method == http.MethodPost {
		var req struct {
			BindToken string `json:"bindToken"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}
		if !h.store.VerifyBindToken(req.BindToken) {
			writeError(w, http.StatusForbidden, "Invalid or expired temporary bind token")
			return
		}

		creds := h.store.ListPasskeys()
		excludeIds := make([]string, 0, len(creds))
		for _, c := range creds {
			excludeIds = append(excludeIds, c.ID)
		}

		challenge := h.sessions.CreateChallenge(req.BindToken)
		rpId := auth.ExtractRPID(r)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"challenge":            challenge,
			"rpId":                 rpId,
			"userId":               base64.RawURLEncoding.EncodeToString([]byte("admin")),
			"excludeCredentialIds": excludeIds,
		})
		return
	}

	// 2c. Bind additional Passkey using temporary token
	if subPath == "/bind-passkey" && r.Method == http.MethodPost {
		var req struct {
			BindToken         string   `json:"bindToken"`
			Name              string   `json:"name"`
			CredentialID      string   `json:"credentialId"`
			PublicKeyDER      string   `json:"publicKeyDer"`
			AuthenticatorData string   `json:"authenticatorData"`
			AttestationObject string   `json:"attestationObject"`
			ClientDataJSON    string   `json:"clientDataJSON"`
			Attachment        string   `json:"attachment"`
			Transports        []string `json:"transports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}

		if !h.store.VerifyBindToken(req.BindToken) {
			writeError(w, http.StatusForbidden, "Invalid or expired temporary bind token")
			return
		}

		pubKeyPEM, err := extractPasskeyPublicKey(req.PublicKeyDER, req.AttestationObject)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		meta := auth.ExtractPasskeyMetadata(req.AuthenticatorData, req.AttestationObject, req.Attachment, req.Transports)
		if err := h.store.AddAdminPasskey(req.BindToken, req.CredentialID, pubKeyPEM, req.Name, meta); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrInvalidBindToken) || errors.Is(err, store.ErrCredentialExists) {
				status = http.StatusBadRequest
			}
			writeError(w, status, err.Error())
			return
		}

		// Establish session for the newly bound authenticator's browser
		sessionTok := h.sessions.CreateSession()
		h.setAdminSession(w, sessionTok)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 3. Login challenge (supports any bound passkey credential)
	if subPath == "/login-challenge" && r.Method == http.MethodPost {
		admin := h.store.GetAdminAuth()
		if !admin.Initialized || len(admin.Credentials) == 0 {
			writeError(w, http.StatusBadRequest, "Platform not yet initialized")
			return
		}
		credIDs := make([]string, 0, len(admin.Credentials))
		for _, c := range admin.Credentials {
			credIDs = append(credIDs, c.ID)
		}
		challenge := h.sessions.CreateChallenge("")
		rpId := auth.ExtractRPID(r)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"challenge":     challenge,
			"rpId":          rpId,
			"credentialIds": credIDs,
			"credentialId":  credIDs[0],
		})
		return
	}

	// 4. Login verify
	if subPath == "/login-verify" && r.Method == http.MethodPost {
		var req struct {
			CredentialID      string `json:"credentialId"`
			AuthenticatorData string `json:"authenticatorData"`
			ClientDataJSON    string `json:"clientDataJSON"`
			Signature         string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}

		cd, _, err := auth.ParseClientDataJSON(req.ClientDataJSON)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Invalid clientDataJSON: "+err.Error())
			return
		}

		cData, ok := h.sessions.ConsumeChallenge(cd.Challenge)
		if !ok {
			writeError(w, http.StatusBadRequest, "Expired or invalid challenge")
			return
		}

		cred, found := h.store.GetPasskey(req.CredentialID)
		if !found {
			writeError(w, http.StatusUnauthorized, "Unknown passkey credential")
			return
		}

		rpId := auth.ExtractRPID(r)
		if err := auth.VerifyWebAuthnAssertion(
			req.AuthenticatorData,
			req.ClientDataJSON,
			req.Signature,
			cred.ID,
			cred.PublicKeyPEM,
			cData.Challenge,
			rpId,
			h.store,
		); err != nil {
			writeError(w, http.StatusUnauthorized, "Assertion verification failed: "+err.Error())
			return
		}

		sessionTok := h.sessions.CreateSession()
		h.setAdminSession(w, sessionTok)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 5. Logout
	if subPath == "/logout" && r.Method == http.MethodPost {
		tok := h.getAdminSession(r)
		h.sessions.DestroySession(tok)
		h.clearAdminSession(w)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// All endpoints below require active admin authentication
	if !h.requireAdminAuth(w, r) {
		return
	}

	// 5a. List Passkeys & active temporary bind token state
	if subPath == "/passkeys" && r.Method == http.MethodGet {
		admin := h.store.GetAdminAuth()
		type passkeyItem struct {
			CredentialID string     `json:"credential_id"`
			Name         string     `json:"name"`
			Provider     string     `json:"provider,omitempty"`
			AAGUID       string     `json:"aaguid,omitempty"`
			Attachment   string     `json:"attachment,omitempty"`
			BackedUp     bool       `json:"backed_up,omitempty"`
			Transports   []string   `json:"transports,omitempty"`
			SignCount    uint32     `json:"sign_count"`
			CreatedAt    time.Time  `json:"created_at"`
			LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
		}
		items := make([]passkeyItem, 0, len(admin.Credentials))
		for _, c := range admin.Credentials {
			var lastUsed *time.Time
			if !c.LastUsedAt.IsZero() {
				lu := c.LastUsedAt
				lastUsed = &lu
			}
			provider := c.Provider
			if provider == "" {
				provider = auth.ResolvePasskeyProvider(c.AAGUID, c.Attachment, c.BackedUp)
			}
			items = append(items, passkeyItem{
				CredentialID: c.ID,
				Name:         c.Name,
				Provider:     provider,
				AAGUID:       c.AAGUID,
				Attachment:   c.Attachment,
				BackedUp:     c.BackedUp,
				Transports:   c.Transports,
				SignCount:    c.SignCount,
				CreatedAt:    c.CreatedAt,
				LastUsedAt:   lastUsed,
			})
		}

		activeBind := admin.BindToken != "" && time.Now().Before(admin.BindTokenExpiresAt)
		resp := map[string]interface{}{
			"passkeys":        items,
			"bindTokenActive": activeBind,
		}
		if activeBind {
			resp["bindToken"] = admin.BindToken
			resp["bindTokenExpiresAt"] = admin.BindTokenExpiresAt
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// 5b. Generate temporary bind token for adding a new Passkey
	if subPath == "/passkeys/bind-token" && r.Method == http.MethodPost {
		tok, exp, err := h.store.GenerateBindToken(bindTokenTTL)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"bindToken": tok,
			"expiresAt": exp,
		})
		return
	}

	// 5c. Revoke active temporary bind token
	if subPath == "/passkeys/revoke-token" && r.Method == http.MethodPost {
		if err := h.store.RevokeBindToken(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 5d. Delete a specific Passkey (cannot delete the last remaining one)
	if subPath == "/passkeys/delete" && r.Method == http.MethodPost {
		var req struct {
			CredentialID string `json:"credentialId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}
		if err := h.store.DeletePasskey(req.CredentialID); err != nil {
			status := http.StatusNotFound
			if errors.Is(err, store.ErrCannotDeleteLastPasskey) {
				status = http.StatusBadRequest
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 6. Devices List
	if subPath == "/devices" && r.Method == http.MethodGet {
		devices := h.store.ListDevices()
		writeJSON(w, http.StatusOK, devices)
		return
	}

	// 7. Add / Update Device
	if subPath == "/devices" && r.Method == http.MethodPost {
		var dev store.Device
		if err := json.NewDecoder(r.Body).Decode(&dev); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid device payload")
			return
		}
		if dev.PublicKey == "" || dev.RoomID == "" {
			writeError(w, http.StatusBadRequest, "device_pubkey and room_id are required")
			return
		}
		if !validRoomRe.MatchString(dev.RoomID) {
			writeError(w, http.StatusBadRequest, "Invalid room_id format (alphanumeric, _, -)")
			return
		}
		// Validate EC public key
		if _, err := auth.ParseECPublicKey(dev.PublicKey); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid device EC public key: "+err.Error())
			return
		}

		dev.CreatedAt = time.Now()
		if err := h.store.UpsertDevice(&dev); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 8. Device status toggle
	if subPath == "/devices/status" && r.Method == http.MethodPost {
		var req struct {
			PublicKey string `json:"device_pubkey"`
			Status    string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}
		if req.Status != "active" && req.Status != "disabled" {
			writeError(w, http.StatusBadRequest, "status must be active or disabled")
			return
		}
		if err := h.store.SetDeviceStatus(req.PublicKey, req.Status); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 9. Delete Device
	if subPath == "/devices/delete" && r.Method == http.MethodPost {
		var req struct {
			PublicKey string `json:"device_pubkey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid request body")
			return
		}
		if err := h.store.DeleteDevice(req.PublicKey); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// 10. Live Rooms status
	if subPath == "/rooms" && r.Method == http.MethodGet {
		h.mu.RLock()
		defer h.mu.RUnlock()

		type roomStatus struct {
			RoomID      string `json:"roomId"`
			HostOnline  bool   `json:"hostOnline"`
			ClientCount int    `json:"clientCount"`
		}
		res := make([]roomStatus, 0, len(h.rooms))
		for id, rm := range h.rooms {
			rm.mu.RLock()
			hostOnline := rm.host != nil
			clientCount := len(rm.clients)
			rm.mu.RUnlock()
			res = append(res, roomStatus{
				RoomID:      id,
				HostOnline:  hostOnline,
				ClientCount: clientCount,
			})
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	http.NotFound(w, r)
}

// extractPublicKeyFromAttestation is a fallback parser for raw CBOR attestationObject
func extractPublicKeyFromAttestation(attestationB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(attestationB64)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(attestationB64)
		if err != nil {
			return "", err
		}
	}
	// Look for the authData bytes in attestationObject (or search for P-256 header / SPKI)
	idx := strings.Index(string(raw), "authData")
	if idx < 0 {
		return "", errors.New("authData not found in attestation")
	}
	// Look for P-256 coordinates pattern (0x20 bytes each of X and Y following curve 1)
	// In CBOR COSE key: 0x20 (32 bytes) for -2 and 0x20 for -3
	// We locate standard X, Y markers
	for i := idx; i < len(raw)-70; i++ {
		// COSE: -2 (0x21), bytes32 (0x58, 0x20)
		if raw[i] == 0x21 && raw[i+1] == 0x58 && raw[i+2] == 0x20 {
			xBytes := raw[i+3 : i+35]
			// Next should be -3 (0x22), bytes32 (0x58, 0x20)
			j := i + 35
			if j < len(raw)-35 && raw[j] == 0x22 && raw[j+1] == 0x58 && raw[j+2] == 0x20 {
				yBytes := raw[j+3 : j+35]
				sec1 := append([]byte{0x04}, append(xBytes, yBytes...)...)
				pub, err := auth.ParseECPublicKey(base64.StdEncoding.EncodeToString(sec1))
				if err == nil {
					return auth.EncodeECPublicKeyPEM(pub)
				}
			}
		}
	}
	return "", errors.New("unable to parse COSE key from attestation")
}
