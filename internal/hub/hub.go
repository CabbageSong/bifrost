package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CabbageSong/bifrost/internal/auth"
	"github.com/CabbageSong/bifrost/internal/store"
	"github.com/CabbageSong/bifrost/internal/web"
	"github.com/CabbageSong/bifrost/internal/ws"
)

var (
	validRoomRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	assetURLRe  = regexp.MustCompile(`(?:src|href)=["']([^"']+)["']`)
)

type singleflightCall struct {
	wg  sync.WaitGroup
	val *CachedAsset
	err error
}

type singleflightGroup struct {
	mu sync.Mutex
	m  map[string]*singleflightCall
}

func (g *singleflightGroup) Do(key string, fn func() (*CachedAsset, error)) (*CachedAsset, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*singleflightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := new(singleflightCall)
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()

	return c.val, c.err
}

type DiskMeta struct {
	Status      int    `json:"status"`
	ContentType string `json:"contentType"`
	Cache       string `json:"cache"`
}

type Hub struct {
	mu          sync.RWMutex
	rooms       map[string]*Room
	staticDir   string
	cacheDir    string
	dataDir     string
	adminPath   string
	baseDomain  string
	store       *store.Store
	sessions    *auth.SessionManager
	pendingReqs sync.Map // map[string]chan *StaticAssetResponse
	seq         atomic.Uint64
	sf          singleflightGroup
}

func NewHub(staticDir, cacheDir, dataDir string) *Hub {
	if dataDir == "" {
		dataDir = filepath.Join(cacheDir, "data")
	}
	st, err := store.NewStore(dataDir)
	if err != nil {
		log.Printf("[HUB ERROR] Failed to initialize store at %s: %v", dataDir, err)
	}

	h := &Hub{
		rooms:     make(map[string]*Room),
		staticDir: staticDir,
		cacheDir:  cacheDir,
		dataDir:   dataDir,
		adminPath: "/qwe",
		store:     st,
		sessions:  auth.NewSessionManager(),
	}
	if cacheDir != "" {
		_ = os.MkdirAll(cacheDir, 0755)
	}
	return h
}

// SetAdminPath overrides the hidden admin UI route path (default "/qwe").
func (h *Hub) SetAdminPath(p string) {
	p = strings.TrimSpace(p)
	if p == "" {
		return
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return
	}
	h.adminPath = p
}

func (h *Hub) adminRoutePath() string {
	if h.adminPath == "" {
		return "/qwe"
	}
	return h.adminPath
}

// SetBaseDomain configures an optional base domain (e.g. "example.com") for subdomain room extraction.
func (h *Hub) SetBaseDomain(domain string) {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	h.baseDomain = d
}

func stripHostPort(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		if parsed, _, err := net.SplitHostPort(h); err == nil {
			h = parsed
		}
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func isGatewaySubdomainPrefix(sub string) bool {
	switch strings.ToLower(sub) {
	case "c", "www", "admin", "qwe", "api", "ws", "signal", "sig", "bifrost":
		return true
	default:
		return false
	}
}

func (h *Hub) hasRoomOrDevice(id string) bool {
	if id == "" {
		return false
	}
	if h.resolveRoomByID(id) != nil {
		return true
	}
	if h.store != nil {
		for _, dev := range h.store.ListDevices() {
			if strings.EqualFold(dev.RoomID, id) {
				return true
			}
		}
	}
	return false
}

// extractRoomFromHost parses a room ID from subdomain hosts (e.g. "room_A.example.com:10001" -> "room_a").
func (h *Hub) extractRoomFromHost(host string) string {
	hostname := stripHostPort(host)
	if hostname == "" || hostname == "localhost" || net.ParseIP(hostname) != nil {
		return ""
	}

	if h.baseDomain != "" {
		if hostname == h.baseDomain || hostname == "c."+h.baseDomain {
			return ""
		}
		if strings.HasSuffix(hostname, "."+h.baseDomain) {
			sub := strings.TrimSuffix(hostname, "."+h.baseDomain)
			if !strings.Contains(sub, ".") && validRoomRe.MatchString(sub) {
				if isGatewaySubdomainPrefix(sub) && !h.hasRoomOrDevice(sub) {
					return ""
				}
				return sub
			}
		}
		return ""
	}

	labels := strings.Split(hostname, ".")
	if len(labels) == 2 && labels[1] == "localhost" {
		sub := labels[0]
		if validRoomRe.MatchString(sub) && (!isGatewaySubdomainPrefix(sub) || h.hasRoomOrDevice(sub)) {
			return sub
		}
		return ""
	}

	if len(labels) >= 3 {
		sub := labels[0]
		if validRoomRe.MatchString(sub) {
			if isGatewaySubdomainPrefix(sub) && !h.hasRoomOrDevice(sub) {
				return ""
			}
			return sub
		}
	}
	return ""
}

func ensureBaseHref(html []byte) []byte {
	if !bytes.Contains(html, []byte(`<base `)) {
		return bytes.Replace(html, []byte(`<head>`), []byte(`<head><base href="/">`), 1)
	}
	return html
}

func injectRoomContext(html []byte, roomID string) []byte {
	roomJSON, _ := json.Marshal(roomID)
	tag := []byte(fmt.Sprintf(`<script>window.__BIFROST_ROOM__=%s;</script>`, roomJSON))
	if bytes.Contains(html, []byte(`<head>`)) {
		return bytes.Replace(html, []byte(`<head>`), append([]byte(`<head>`), tag...), 1)
	}
	return append(tag, html...)
}

func (h *Hub) getOrCreateRoom(roomID string) *Room {
	h.mu.Lock()
	defer h.mu.Unlock()
	rm, ok := h.rooms[roomID]
	if !ok {
		rm = &Room{
			ID:      roomID,
			clients: make(map[string]*ws.Conn),
		}
		h.rooms[roomID] = rm
	}
	return rm
}

func (h *Hub) getRoom(roomID string) *Room {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.rooms[roomID]
}

func (h *Hub) resolveRoomByIDLocked(id string) *Room {
	if id == "" {
		return nil
	}
	if rm, ok := h.rooms[id]; ok {
		return rm
	}
	for k, rm := range h.rooms {
		if strings.EqualFold(k, id) {
			return rm
		}
	}
	return nil
}

func (h *Hub) resolveRoomByID(id string) *Room {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.resolveRoomByIDLocked(id)
}

func (h *Hub) removeRoomIfEmpty(roomID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rm, ok := h.rooms[roomID]
	if !ok {
		return
	}
	rm.mu.RLock()
	empty := rm.host == nil && len(rm.clients) == 0
	rm.mu.RUnlock()
	if empty {
		delete(h.rooms, roomID)
	}
}

func (h *Hub) diskPaths(roomID, requestURI string) (metaPath string, bodyPath string) {
	if h.cacheDir == "" {
		return "", ""
	}
	roomDir := filepath.Join(h.cacheDir, roomID)
	_ = os.MkdirAll(roomDir, 0755)
	hash := sha256.Sum256([]byte(requestURI))
	key := hex.EncodeToString(hash[:])
	return filepath.Join(roomDir, key+".meta"), filepath.Join(roomDir, key+".bin")
}

func (h *Hub) loadAssetFromDisk(roomID, requestURI string, rm *Room) *CachedAsset {
	metaPath, bodyPath := h.diskPaths(roomID, requestURI)
	if metaPath == "" {
		return nil
	}
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return nil
	}
	bodyBytes, err := os.ReadFile(bodyPath)
	if err != nil {
		return nil
	}
	var meta DiskMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil
	}
	if !isCacheableAsset(meta.Cache) {
		return nil
	}
	asset := &CachedAsset{
		Status:      meta.Status,
		ContentType: meta.ContentType,
		Cache:       meta.Cache,
		Body:        bodyBytes,
	}
	rm.assetCache.Store(requestURI, asset)
	return asset
}

func (h *Hub) saveAssetToDisk(roomID, requestURI string, asset *CachedAsset) {
	metaPath, bodyPath := h.diskPaths(roomID, requestURI)
	if metaPath == "" {
		return
	}
	meta := DiskMeta{
		Status:      asset.Status,
		ContentType: asset.ContentType,
		Cache:       asset.Cache,
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return
	}
	_ = os.WriteFile(metaPath, metaBytes, 0644)
	_ = os.WriteFile(bodyPath, asset.Body, 0644)
}

func (h *Hub) fetchPublicAssetFromHost(rm *Room, requestURI string) (*CachedAsset, error) {
	if cached, ok := rm.assetCache.Load(requestURI); ok {
		return cached.(*CachedAsset), nil
	}

	if diskAsset := h.loadAssetFromDisk(rm.ID, requestURI, rm); diskAsset != nil {
		return diskAsset, nil
	}

	sfKey := rm.ID + ":" + requestURI
	return h.sf.Do(sfKey, func() (*CachedAsset, error) {
		if cached, ok := rm.assetCache.Load(requestURI); ok {
			return cached.(*CachedAsset), nil
		}
		if diskAsset := h.loadAssetFromDisk(rm.ID, requestURI, rm); diskAsset != nil {
			return diskAsset, nil
		}

		rm.mu.RLock()
		hostWs := rm.host
		rm.mu.RUnlock()
		if hostWs == nil {
			return nil, fmt.Errorf("host for room %s is offline", rm.ID)
		}

		reqID := fmt.Sprintf("a_%d", h.seq.Add(1))
		ch := make(chan *StaticAssetResponse, 1)
		h.pendingReqs.Store(reqID, ch)
		defer h.pendingReqs.Delete(reqID)

		payload, _ := json.Marshal(map[string]string{"path": requestURI})
		if err := hostWs.WriteJSON(SignalEnvelope{
			Type:    "static:req",
			ReqID:   reqID,
			Payload: payload,
		}); err != nil {
			return nil, err
		}

		select {
		case res := <-ch:
			rawBytes, err := base64.StdEncoding.DecodeString(res.BodyBase64)
			if err != nil {
				return nil, err
			}
			asset := &CachedAsset{
				Status:      res.Status,
				ContentType: res.ContentType,
				Cache:       res.Cache,
				Body:        rawBytes,
			}
			if res.Status == http.StatusOK && isCacheableAsset(asset.Cache) {
				rm.assetCache.Store(requestURI, asset)
				h.saveAssetToDisk(rm.ID, requestURI, asset)
			}
			return asset, nil
		case <-time.After(60 * time.Second):
			return nil, fmt.Errorf("timeout fetching %s from host of room %s", requestURI, rm.ID)
		}
	})
}

// isCacheableAsset reports whether an asset response permits long-lived shared caching.
// Mutable or unvalidated responses (no-cache, no-store, must-revalidate, private, max-age=0,
// or missing Cache-Control) are never rewritten to immutable or persisted in RAM/disk.
func isCacheableAsset(cacheControl string) bool {
	cc := strings.ToLower(strings.TrimSpace(cacheControl))
	if cc == "" {
		return false
	}
	if strings.Contains(cc, "no-store") ||
		strings.Contains(cc, "no-cache") ||
		strings.Contains(cc, "must-revalidate") ||
		strings.Contains(cc, "private") {
		return false
	}
	if strings.Contains(cc, "immutable") {
		return true
	}
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-age=") {
			var maxAge int
			if _, err := fmt.Sscanf(strings.TrimPrefix(part, "max-age="), "%d", &maxAge); err == nil && maxAge > 0 {
				return true
			}
			return false
		}
	}
	return false
}

func (h *Hub) prewarmAssetsFromHTML(roomID string, hostWs *ws.Conn, htmlContent string) {
	rm := h.getRoom(roomID)
	if rm == nil {
		return
	}

	matches := assetURLRe.FindAllStringSubmatch(htmlContent, -1)
	if len(matches) == 0 {
		return
	}

	seen := make(map[string]bool)
	var uris []string

	for _, m := range matches {
		raw := strings.TrimSpace(m[1])
		raw = strings.ReplaceAll(raw, "&amp;", "&")
		if strings.HasPrefix(raw, "./") {
			raw = "/" + strings.TrimPrefix(raw, "./")
		} else if !strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "//") {
			raw = "/" + raw
		}
		if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "//") {
			continue
		}
		if !seen[raw] {
			seen[raw] = true
			uris = append(uris, raw)
		}
	}

	log.Printf("[PRE-WARM] Room %s: starting pre-warm of %d static assets from Host", roomID, len(uris))
	for _, u := range uris {
		if _, ok := rm.assetCache.Load(u); ok {
			continue
		}
		if h.loadAssetFromDisk(roomID, u, rm) != nil {
			log.Printf("[PRE-WARM DISK] Room %s loaded from disk cache: %s", roomID, u)
			continue
		}
		log.Printf("[PRE-WARM PULL] Room %s pulling asset from host: %s", roomID, u)
		_, err := h.fetchPublicAssetFromHost(rm, u)
		if err != nil {
			log.Printf("[PRE-WARM ERROR] Room %s failed to prewarm %s: %v", roomID, u, err)
		} else {
			log.Printf("[PRE-WARM OK] Room %s cached asset: %s", roomID, u)
		}
	}
	log.Printf("[PRE-WARM] Room %s completed pre-warm", roomID)
}

func (h *Hub) handleSignal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	role := q.Get("role")
	roomID := q.Get("room")
	deviceToken := q.Get("token")

	// 1. Device (Host) connection via P-256 ES256 JWT
	if deviceToken != "" {
		dev, err := auth.VerifyDeviceJWT(deviceToken, h.store.GetDevice)
		if err != nil {
			log.Printf("[DEVICE AUTH FAILED] %v (remote=%s)", err, r.RemoteAddr)
			http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}

		conn, err := ws.Upgrade(w, r)
		if err != nil {
			return
		}

		log.Printf("[DEVICE AUTH OK] Device %s bound to Room %s", dev.PublicKey[:min(len(dev.PublicKey), 24)]+"...", dev.RoomID)

		done := make(chan struct{})
		go func() {
			ticker := time.NewTicker(ws.PingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					if err := conn.WriteFrame(ws.OpPing, []byte("ping")); err != nil {
						_ = conn.Close()
						return
					}
				}
			}
		}()
		defer close(done)

		h.serveHost(dev.RoomID, conn)
		return
	}

	// 2. Client or unauthenticated signaling
	if roomID == "" && role == "client" {
		roomID = h.extractRoomFromHost(r.Host)
	}
	if !validRoomRe.MatchString(roomID) || roomID == "plugins" || roomID == "assets" || roomID == "static" || roomID == "admin" || roomID == "qwe" || "/"+roomID == h.adminRoutePath() {
		http.Error(w, "Invalid room ID (1-64 alphanumeric, _, -; reserved keywords excluded)", http.StatusBadRequest)
		return
	}
	if role != "host" && role != "client" {
		http.Error(w, "Invalid role (expected host or client)", http.StatusBadRequest)
		return
	}
	if role == "client" {
		if rm := h.resolveRoomByID(roomID); rm != nil {
			roomID = rm.ID
		}
	}

	// If host connects without device token, reject if system has registered devices or initialized admin
	if role == "host" {
		admin := h.store.GetAdminAuth()
		devices := h.store.ListDevices()
		if admin.Initialized || len(devices) > 0 {
			log.Printf("[HOST REJECTED] Unauthenticated host attempted connection to room=%s without device token", roomID)
			http.Error(w, "Unauthorized: Host must provide a valid device JWT token", http.StatusUnauthorized)
			return
		}
	}

	conn, err := ws.Upgrade(w, r)
	if err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(ws.PingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := conn.WriteFrame(ws.OpPing, []byte("ping")); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer close(done)

	if role == "host" {
		h.serveHost(roomID, conn)
	} else {
		h.serveClient(roomID, conn)
	}
}

func (h *Hub) serveHost(roomID string, conn *ws.Conn) {
	rm := h.getOrCreateRoom(roomID)
	rm.mu.Lock()
	oldHost := rm.host
	rm.host = conn
	rm.mu.Unlock()

	if oldHost != nil && oldHost != conn {
		_ = oldHost.WriteJSON(SignalEnvelope{
			Type:    "error",
			Code:    "HOST_REPLACED",
			Message: "New host connection took over this room",
		})
		_ = oldHost.Close()
	}

	log.Printf("[HOST REGISTERED] room=%s", roomID)
	_ = conn.WriteJSON(SignalEnvelope{
		Type:   "registered",
		RoomID: roomID,
	})

	defer func() {
		rm.mu.Lock()
		if rm.host == conn {
			rm.host = nil
			for cid, cws := range rm.clients {
				_ = cws.WriteJSON(SignalEnvelope{
					Type:   "host_disconnected",
					RoomID: roomID,
				})
				_ = cws.Close()
				delete(rm.clients, cid)
			}
		}
		rm.mu.Unlock()
		_ = conn.Close()
		h.removeRoomIfEmpty(roomID)
		log.Printf("[HOST UNREGISTERED] room=%s", roomID)
	}()

	for {
		raw, err := conn.ReadTextMessage()
		if err != nil {
			return
		}
		var env SignalEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}

		// 1. Host 上报入口 HTML (支持直接携带静态文件包或触发后台按需预热)
		if env.Type == "static:index" && len(env.Payload) > 0 {
			var body struct {
				HTML  string `json:"html"`
				Files []struct {
					Path        string `json:"path"`
					ContentType string `json:"contentType"`
					Cache       string `json:"cache"`
					BodyBase64  string `json:"bodyBase64"`
				} `json:"files,omitempty"`
			}
			if json.Unmarshal(env.Payload, &body) == nil && body.HTML != "" {
				sanitized := ensureBaseHref([]byte(body.HTML))
				rm.mu.Lock()
				rm.indexHTML = sanitized
				rm.mu.Unlock()

				// 若 Host 在注册时直接全量推送静态文件
				for _, f := range body.Files {
					if f.Path == "" || f.BodyBase64 == "" {
						continue
					}
					rawBytes, err := base64.StdEncoding.DecodeString(f.BodyBase64)
					if err == nil {
						asset := &CachedAsset{
							Status:      http.StatusOK,
							ContentType: f.ContentType,
							Cache:       "public, max-age=31536000, immutable",
							Body:        rawBytes,
						}
						rm.assetCache.Store(f.Path, asset)
						h.saveAssetToDisk(roomID, f.Path, asset)
					}
				}

				// 触发后台静态资源主动预热 (Pre-warm)，从该房间 Host 依次拉取
				go h.prewarmAssetsFromHTML(roomID, conn, body.HTML)
			}
			continue
		}

		// 2. Host 批量推送静态文件
		if env.Type == "static:files" && len(env.Payload) > 0 {
			var body struct {
				Files []struct {
					Path        string `json:"path"`
					ContentType string `json:"contentType"`
					Cache       string `json:"cache"`
					BodyBase64  string `json:"bodyBase64"`
				} `json:"files"`
			}
			if json.Unmarshal(env.Payload, &body) == nil {
				for _, f := range body.Files {
					if f.Path == "" || f.BodyBase64 == "" {
						continue
					}
					rawBytes, err := base64.StdEncoding.DecodeString(f.BodyBase64)
					if err == nil {
						asset := &CachedAsset{
							Status:      http.StatusOK,
							ContentType: f.ContentType,
							Cache:       "public, max-age=31536000, immutable",
							Body:        rawBytes,
						}
						rm.assetCache.Store(f.Path, asset)
						h.saveAssetToDisk(roomID, f.Path, asset)
					}
				}
			}
			continue
		}

		// 3. Host 响应静态资源按需拉取请求
		if env.Type == "static:res" && env.ReqID != "" {
			if chAny, ok := h.pendingReqs.Load(env.ReqID); ok {
				var res StaticAssetResponse
				if json.Unmarshal(env.Payload, &res) == nil {
					chAny.(chan *StaticAssetResponse) <- &res
				}
			}
			continue
		}

		// 4. 向房间内的目标 Client 转发 WebRTC 信令 (webrtc:answer / webrtc:ice / webrtc:reject 等)
		if env.TargetClientID != "" {
			rm.mu.RLock()
			target := rm.clients[env.TargetClientID]
			rm.mu.RUnlock()
			if target != nil {
				env.RoomID = roomID
				_ = target.WriteJSON(env)
			}
		}
	}
}

func (h *Hub) serveClient(roomID string, conn *ws.Conn) {
	rm := h.getRoom(roomID)
	if rm == nil {
		_ = conn.WriteJSON(SignalEnvelope{
			Type:    "error",
			RoomID:  roomID,
			Code:    "ROOM_NOT_FOUND",
			Message: "Target room has no registered Host",
		})
		_ = conn.Close()
		return
	}

	rm.mu.Lock()
	if rm.host == nil {
		rm.mu.Unlock()
		_ = conn.WriteJSON(SignalEnvelope{
			Type:    "error",
			RoomID:  roomID,
			Code:    "HOST_OFFLINE",
			Message: "Host for this room is offline",
		})
		_ = conn.Close()
		return
	}
	clientID := fmt.Sprintf("c_%d", h.seq.Add(1))
	rm.clients[clientID] = conn
	rm.mu.Unlock()

	_ = conn.WriteJSON(SignalEnvelope{
		Type:     "welcome",
		RoomID:   roomID,
		ClientID: clientID,
	})

	defer func() {
		rm.mu.Lock()
		delete(rm.clients, clientID)
		hostWs := rm.host
		rm.mu.Unlock()
		if hostWs != nil {
			_ = hostWs.WriteJSON(SignalEnvelope{
				Type:         "client_left",
				RoomID:       roomID,
				FromClientID: clientID,
			})
		}
		_ = conn.Close()
		h.removeRoomIfEmpty(roomID)
	}()

	for {
		raw, err := conn.ReadTextMessage()
		if err != nil {
			return
		}
		var env SignalEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}
		env.RoomID = roomID
		env.FromClientID = clientID

		rm.mu.RLock()
		hostWs := rm.host
		rm.mu.RUnlock()
		if hostWs == nil {
			_ = conn.WriteJSON(SignalEnvelope{
				Type:    "error",
				RoomID:  roomID,
				Code:    "HOST_OFFLINE",
				Message: "Host disconnected during signaling",
			})
			return
		}
		_ = hostWs.WriteJSON(env)
	}
}

// resolveRoom determines which room an incoming asset request belongs to via subdomain (e.g. room_A.example.com:10001)
// or explicit ?room= query parameter. URI path-based room routing is intentionally disabled.
func (h *Hub) resolveRoom(r *http.Request) (*Room, string) {
	rawURI := r.URL.RequestURI()

	// 1. Subdomain routing: e.g. room_A.example.com:10001
	if sub := h.extractRoomFromHost(r.Host); sub != "" {
		if rm := h.resolveRoomByID(sub); rm != nil {
			return rm, rawURI
		}
	}

	// 2. Explicit query param: ?room=room_A
	if qRoom := r.URL.Query().Get("room"); qRoom != "" && validRoomRe.MatchString(qRoom) {
		if rm := h.resolveRoomByID(qRoom); rm != nil {
			return rm, rawURI
		}
	}

	return nil, rawURI
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := filepath.Clean(r.URL.Path)
	roomSub := h.extractRoomFromHost(r.Host)

	// Admin Console and Admin API endpoints (only served on gateway root host, not on room subdomains)
	adminPath := h.adminRoutePath()
	apiAdminPrefix := "/api" + adminPath
	if cleanPath == adminPath || strings.HasPrefix(cleanPath, adminPath+"/") || cleanPath == apiAdminPrefix || strings.HasPrefix(cleanPath, apiAdminPrefix+"/") {
		if roomSub != "" {
			http.NotFound(w, r)
			return
		}
		h.handleAdminRoute(w, r)
		return
	}

	// Signaling endpoints (support /_signal, /ws, /ws/connect)
	if cleanPath == "/_signal" || cleanPath == "/ws" || cleanPath == "/ws/connect" {
		h.handleSignal(w, r)
		return
	}
	if cleanPath == "/_healthz" {
		h.mu.RLock()
		roomCount := len(h.rooms)
		h.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = fmt.Fprintf(w, `{"ok":true,"server":"bifrost","activeRooms":%d}`, roomCount)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// Room entry page on subdomain root: e.g. https://room_A.example.com:10001/
	if cleanPath == "/" {
		if roomSub != "" {
			rm := h.resolveRoomByID(roomSub)
			var htmlBytes []byte
			var hostOnline bool
			if rm != nil {
				rm.mu.RLock()
				htmlBytes = rm.indexHTML
				hostOnline = rm.host != nil
				rm.mu.RUnlock()
			}

			if !hostOnline || len(htmlBytes) == 0 {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(web.FallbackHTML)
				return
			}

			htmlBytes = bytes.Replace(htmlBytes, []byte(`<base href="./">`), []byte(`<base href="/">`), 1)
			htmlBytes = injectRoomContext(htmlBytes, rm.ID)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(htmlBytes)
			}
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(web.FallbackHTML)
		return
	}

	// Remaining requests are static assets scoped to the subdomain's room (/assets/*, /plugins/*, etc.)
	rm, assetURI := h.resolveRoom(r)
	if rm == nil {
		log.Printf("[STATIC ASSET 404] No room associated for host=%s uri=%s", r.Host, r.URL.RequestURI())
		http.NotFound(w, r)
		return
	}

	// 1. 本地静态目录覆盖（若指定）
	if h.staticDir != "" {
		cleanLocalPath := filepath.Clean(strings.Split(assetURI, "?")[0])
		localFile := filepath.Join(h.staticDir, strings.TrimPrefix(cleanLocalPath, "/"))
		if st, err := os.Stat(localFile); err == nil && !st.IsDir() {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.ServeFile(w, r, localFile)
			return
		}
	}

	// 2. 从该房间专属缓存或在线 Host 拉取前端静态文件
	asset, err := h.fetchPublicAssetFromHost(rm, assetURI)
	if err != nil || asset.Status != http.StatusOK {
		st := 0
		if asset != nil {
			st = asset.Status
		}
		log.Printf("[STATIC ASSET 404] room=%s uri=%s err=%v status=%d", rm.ID, assetURI, err, st)
		http.NotFound(w, r)
		return
	}

	if asset.ContentType != "" {
		w.Header().Set("Content-Type", asset.ContentType)
	}
	if asset.Cache != "" {
		w.Header().Set("Cache-Control", asset.Cache)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(asset.Status)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.Body)
	}
}
