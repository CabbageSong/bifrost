package hub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/web"
	"github.com/deepseek-ai/dsh-webrtc-server/internal/ws"
)

var validRoomRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type Hub struct {
	mu          sync.RWMutex
	rooms       map[string]*Room
	staticDir   string
	assetCache  sync.Map // map[string]*CachedAsset (caches immutable /plugins/* and /assets/*)
	defaultHTML []byte   // cached sanitized index.html shell from the first registered Host
	pendingReqs sync.Map // map[string]chan *StaticAssetResponse
	seq         atomic.Uint64
}

func NewHub(staticDir string) *Hub {
	h := &Hub{
		rooms:     make(map[string]*Room),
		staticDir: staticDir,
	}
	if staticDir != "" {
		if raw, err := os.ReadFile(filepath.Join(staticDir, "index.html")); err == nil {
			h.defaultHTML = ensureBaseHref(raw)
		}
	}
	return h
}

func ensureBaseHref(html []byte) []byte {
	if !bytes.Contains(html, []byte(`<base `)) {
		return bytes.Replace(html, []byte(`<head>`), []byte(`<head><base href="/">`), 1)
	}
	return html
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

func (h *Hub) pickAnyOnlineHost() *ws.Conn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, rm := range h.rooms {
		rm.mu.RLock()
		host := rm.host
		rm.mu.RUnlock()
		if host != nil {
			return host
		}
	}
	return nil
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

func (h *Hub) handleSignal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	role := q.Get("role")
	roomID := q.Get("room")
	if !validRoomRe.MatchString(roomID) {
		http.Error(w, "Invalid room ID (1-64 alphanumeric, _, -)", http.StatusBadRequest)
		return
	}
	if role != "host" && role != "client" {
		http.Error(w, "Invalid role (expected host or client)", http.StatusBadRequest)
		return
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

		// 1. Host 主动上报或响应静态 UI 壳与公共脚本（免去 Server 端运行任何 Node.js 导出脚本）
		if env.Type == "static:index" && len(env.Payload) > 0 {
			var body struct {
				HTML string `json:"html"`
			}
			if json.Unmarshal(env.Payload, &body) == nil && body.HTML != "" {
				sanitized := ensureBaseHref([]byte(body.HTML))
				rm.mu.Lock()
				rm.indexHTML = sanitized
				rm.mu.Unlock()
				h.mu.Lock()
				if len(h.defaultHTML) == 0 {
					h.defaultHTML = sanitized
				}
				h.mu.Unlock()
			}
			continue
		}

		if env.Type == "static:res" && env.ReqID != "" {
			if chAny, ok := h.pendingReqs.Load(env.ReqID); ok {
				var res StaticAssetResponse
				if json.Unmarshal(env.Payload, &res) == nil {
					chAny.(chan *StaticAssetResponse) <- &res
				}
			}
			continue
		}

		// 2. 向房间内的目标 Client 盲转 WebRTC 信令 (webrtc:answer / webrtc:ice / webrtc:reject)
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

// fetchPublicAssetFromHost pulls an anonymous static asset (/plugins/* or /assets/*) from an online Host
// and caches immutable responses in Go memory so the Server requires zero Node.js build steps.
func (h *Hub) fetchPublicAssetFromHost(requestURI string) (*CachedAsset, error) {
	if cached, ok := h.assetCache.Load(requestURI); ok {
		return cached.(*CachedAsset), nil
	}

	hostWs := h.pickAnyOnlineHost()
	if hostWs == nil {
		return nil, errors.New("no online host available to serve static asset")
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
		if res.Status == http.StatusOK && strings.Contains(res.Cache, "immutable") {
			h.assetCache.Store(requestURI, asset)
		}
		return asset, nil
	case <-time.After(10 * time.Second):
		return nil, errors.New("timeout fetching static asset from host")
	}
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := filepath.Clean(r.URL.Path)
	if cleanPath == "/_signal" {
		h.handleSignal(w, r)
		return
	}
	if cleanPath == "/_healthz" {
		h.mu.RLock()
		roomCount := len(h.rooms)
		h.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = fmt.Fprintf(w, `{"ok":true,"activeRooms":%d}`, roomCount)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// 判断并规范化静态资源请求路径（支持直接请求或带房间前缀的子路径如 /room_A/assets/... 或 /room_A/plugins/...）
	rawURI := r.URL.RequestURI()
	reqPath := r.URL.Path

	isStaticAsset := strings.HasPrefix(reqPath, "/plugins") ||
		strings.HasPrefix(reqPath, "/assets") ||
		strings.Contains(reqPath, "/plugins/") ||
		strings.Contains(reqPath, "/assets/") ||
		filepath.Ext(reqPath) != ""

	if isStaticAsset {
		reqURI := rawURI
		if idx := strings.Index(reqURI, "/plugins/"); idx > 0 {
			reqURI = reqURI[idx:]
		} else if idx := strings.Index(reqURI, "/assets/"); idx > 0 {
			reqURI = reqURI[idx:]
		}

		// 1. 若指定了本地静态目录且文件存在，直接返回本地静态文件
		if h.staticDir != "" {
			cleanLocalPath := filepath.Clean(strings.Split(reqURI, "?")[0])
			localFile := filepath.Join(h.staticDir, strings.TrimPrefix(cleanLocalPath, "/"))
			if st, err := os.Stat(localFile); err == nil && !st.IsDir() {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				http.ServeFile(w, r, localFile)
				return
			}
		}

		// 2. 从内存缓存或在线 Host 拉取公共静态脚本 (/plugins/??... 或 /assets/*)
		asset, err := h.fetchPublicAssetFromHost(reqURI)
		if err != nil || asset.Status != http.StatusOK {
			st := 0
			if asset != nil {
				st = asset.Status
			}
			log.Printf("[STATIC ASSET 404] uri=%s hostErr=%v status=%d", reqURI, err, st)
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
		return
	}

	// 3. 房间入口路由：例如访问 https://xxx.com/room_A#token=123ABC
	roomSeg := strings.Trim(strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")[0], " ")
	if roomSeg == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(web.FallbackHTML)
		return
	}

	rm := h.getRoom(roomSeg)
	var htmlBytes []byte
	var hostOnline bool
	if rm != nil {
		rm.mu.RLock()
		htmlBytes = rm.indexHTML
		hostOnline = rm.host != nil
		rm.mu.RUnlock()
	}

	if !hostOnline || len(htmlBytes) == 0 {
		// 该房间 Host 离线或尚未上报 index.html，展示等待界面
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(web.FallbackHTML)
		return
	}

	// 规范化 <base href="./"> 为 <base href="/">，避免子路径相对引用错位
	htmlBytes = bytes.Replace(htmlBytes, []byte(`<base href="./">`), []byte(`<base href="/">`), 1)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(htmlBytes)
	}
}
