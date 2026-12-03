package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/ws"
)

const (
	PathHealth       = "/_p2p/health"
	PathHostRegister = "/_p2p/host/register"
	PathHostBundle   = "/_p2p/host/bundle"
	PathClientSignal = "/_p2p/signal"
)

// Config configures the public signaling and static hosting server.
type Config struct {
	BaseDomain     string
	ICEServers     []protocol.ICEServer
	MaxAuthSkew    time.Duration
	AuthTimeout    time.Duration
	UploadTokenTTL time.Duration
	UploadTimeout  time.Duration
	PingInterval   time.Duration
	PongTimeout    time.Duration
	WriteTimeout   time.Duration
	Logger         *log.Logger
}

// Server handles wildcard-subdomain static hosting, host registration, and WebRTC signaling relay.
type Server struct {
	cfg     Config
	rooms   *room.Manager
	store   *bundle.Store
	replays *auth.ReplayCache
	log     *log.Logger
}

// New creates a configured Server instance.
func New(cfg Config, rooms *room.Manager, store *bundle.Store) *Server {
	cfg.BaseDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cfg.BaseDomain), "."))
	if cfg.MaxAuthSkew <= 0 {
		cfg.MaxAuthSkew = auth.DefaultMaxClockSkew
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 10 * time.Second
	}
	if cfg.UploadTokenTTL <= 0 {
		cfg.UploadTokenTTL = 5 * time.Minute
	}
	if cfg.UploadTimeout <= 0 {
		cfg.UploadTimeout = 60 * time.Second
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 20 * time.Second
	}
	if cfg.PongTimeout <= 0 {
		cfg.PongTimeout = 60 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 5 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "[server] ", log.LstdFlags)
	}
	return &Server{
		cfg:     cfg,
		rooms:   rooms,
		store:   store,
		replays: auth.NewReplayCache(0),
		log:     logger,
	}
}

// ServeHTTP dispatches system endpoints, client signaling, and subdomain static/SPA files.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := path.Clean("/" + r.URL.Path)

	switch cleanPath {
	case PathHealth:
		s.handleHealth(w, r)
		return
	case PathHostRegister:
		s.handleHostRegister(w, r)
		return
	case PathHostBundle:
		s.handleHostBundleUpload(w, r)
		return
	}

	roomID, ok := extractRoomID(r.Host, s.cfg.BaseDomain)
	if !ok {
		http.NotFound(w, r)
		return
	}

	if cleanPath == PathClientSignal {
		s.handleClientSignal(w, r, roomID)
		return
	}

	if cleanPath == "/_p2p" || strings.HasPrefix(cleanPath, "/_p2p/") {
		http.NotFound(w, r)
		return
	}

	s.handleStatic(w, r, roomID, cleanPath)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleHostRegister(w http.ResponseWriter, r *http.Request) {
	conn, err := ws.Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetWriteTimeout(s.cfg.WriteTimeout)

	// Enforce a strict wall-clock deadline for initial registration/authentication
	// that cannot be extended by Ping/Pong control frames.
	authTimer := time.AfterFunc(s.cfg.AuthTimeout, func() {
		_ = conn.Close()
	})

	var msg protocol.Message
	if err := conn.ReadJSON(&msg); err != nil {
		authTimer.Stop()
		return
	}
	if msg.Type != protocol.TypeRegister {
		authTimer.Stop()
		_ = sendWSError(conn, protocol.ErrCodeInvalidMessage, "expected register message")
		return
	}

	hostID := strings.ToLower(strings.TrimSpace(msg.HostID))
	bundleSHA := strings.ToLower(strings.TrimSpace(msg.BundleSHA256))
	if !bundle.IsValidSHA256(bundleSHA) {
		authTimer.Stop()
		_ = sendWSError(conn, protocol.ErrCodeInvalidMessage, "invalid bundle_sha256")
		return
	}

	roomID, err := s.rooms.LookupRoomByHostID(hostID)
	if err != nil {
		authTimer.Stop()
		_ = sendWSError(conn, protocol.ErrCodeHostNotBound, "host_id is not bound to any room")
		return
	}

	now := time.Now()
	if err := auth.VerifyRegistration(hostID, bundleSHA, msg.Timestamp, msg.Signature, now, s.cfg.MaxAuthSkew); err != nil {
		authTimer.Stop()
		code := protocol.ErrCodeInvalidSignature
		if errors.Is(err, auth.ErrTimestampExpired) {
			code = protocol.ErrCodeTimestampExpired
		}
		_ = sendWSError(conn, code, err.Error())
		return
	}
	if err := s.replays.CheckAndRecord(hostID, bundleSHA, msg.Timestamp, msg.Signature, now, s.cfg.MaxAuthSkew); err != nil {
		authTimer.Stop()
		_ = sendWSError(conn, protocol.ErrCodeReplayDetected, err.Error())
		return
	}
	if !authTimer.Stop() {
		return
	}

	stopKeepalive := s.startKeepalive(conn)
	defer stopKeepalive()

	s.rooms.ClaimRoom(roomID, conn)
	defer s.rooms.DeactivateRoom(roomID, conn)

	if s.store.Has(bundleSHA) {
		s.rooms.ActivateRoom(roomID, hostID, bundleSHA, conn)
		s.log.Printf("room %q online (cache hit, sha256=%s)", roomID, bundleSHA[:12])
		if err := conn.WriteJSON(protocol.Message{
			Type:         protocol.TypeRegistered,
			RoomID:       roomID,
			BundleSHA256: bundleSHA,
		}); err != nil {
			return
		}
	} else {
		token := s.rooms.IssueUploadToken(roomID, hostID, bundleSHA, conn, s.cfg.UploadTokenTTL)
		s.log.Printf("room %q cache miss (sha256=%s), requesting upload", roomID, bundleSHA[:12])
		if err := conn.WriteJSON(protocol.Message{
			Type:        protocol.TypeUploadRequired,
			UploadToken: token,
			UploadURL:   PathHostBundle,
		}); err != nil {
			return
		}
	}

	// Relay whitelisted signaling messages from active Host to targeted Client.
	for {
		var in protocol.Message
		if err := conn.ReadJSON(&in); err != nil {
			s.log.Printf("room %q host disconnected: %v", roomID, err)
			return
		}
		if in.ClientID == "" {
			continue
		}
		switch in.Type {
		case protocol.TypeAnswer:
			s.rooms.SendToClient(roomID, conn, in.ClientID, protocol.Message{
				Type:     protocol.TypeAnswer,
				ClientID: in.ClientID,
				SDP:      in.SDP,
			})
		case protocol.TypeICECandidate:
			s.rooms.SendToClient(roomID, conn, in.ClientID, protocol.Message{
				Type:      protocol.TypeICECandidate,
				ClientID:  in.ClientID,
				Candidate: in.Candidate,
			})
		}
	}
}

func (s *Server) handleHostBundleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.cfg.UploadTimeout))

	token := strings.TrimSpace(r.Header.Get("X-Upload-Token"))
	if token == "" {
		http.Error(w, "missing X-Upload-Token", http.StatusUnauthorized)
		return
	}

	pending, err := s.rooms.ConsumeUploadToken(token)
	if err != nil {
		http.Error(w, "invalid or expired upload token", http.StatusUnauthorized)
		return
	}

	if err := s.store.Put(pending.BundleSHA256, r.Body); err != nil {
		s.log.Printf("room %q bundle upload failed: %v", pending.RoomID, err)
		if pending.HostConn != nil {
			_ = sendWSError(pending.HostConn, protocol.ErrCodeUploadFailed, err.Error())
			_ = pending.HostConn.Close()
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := s.rooms.ActivateUploadedRoom(pending); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.log.Printf("room %q online (uploaded, sha256=%s)", pending.RoomID, pending.BundleSHA256[:12])

	if pending.HostConn != nil {
		_ = pending.HostConn.WriteJSON(protocol.Message{
			Type:         protocol.TypeRegistered,
			RoomID:       pending.RoomID,
			BundleSHA256: pending.BundleSHA256,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":        "registered",
		"room_id":       pending.RoomID,
		"bundle_sha256": pending.BundleSHA256,
	})
}

func (s *Server) handleClientSignal(w http.ResponseWriter, r *http.Request, roomID string) {
	if !isAllowedClientOrigin(r, roomID, s.cfg.BaseDomain) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	conn, err := ws.Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	stopKeepalive := s.startKeepalive(conn)
	defer stopKeepalive()

	sess, hostConn, err := s.rooms.RegisterClient(roomID, conn)
	if err != nil {
		code := protocol.ErrCodeRoomOffline
		switch {
		case errors.Is(err, room.ErrRoomNotFound):
			code = protocol.ErrCodeRoomNotFound
		case errors.Is(err, room.ErrRoomFull):
			code = protocol.ErrCodeRoomFull
		}
		_ = sendWSError(conn, code, err.Error())
		return
	}
	clientID := sess.ID

	defer func() {
		if hc := s.rooms.RemoveClient(roomID, clientID, conn); hc != nil {
			_ = hc.WriteJSON(protocol.Message{
				Type:     protocol.TypeClientDisconnected,
				ClientID: clientID,
			})
		}
	}()

	if err := conn.WriteJSON(protocol.Message{
		Type:       protocol.TypeReady,
		ClientID:   clientID,
		RoomID:     roomID,
		ICEServers: s.cfg.ICEServers,
	}); err != nil {
		return
	}

	writeStop := make(chan struct{})
	defer close(writeStop)
	go func() {
		for {
			select {
			case <-writeStop:
				return
			case outMsg := <-sess.SendCh:
				if err := conn.WriteJSON(outMsg); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	for {
		var in protocol.Message
		if err := conn.ReadJSON(&in); err != nil {
			return
		}
		var out protocol.Message
		switch in.Type {
		case protocol.TypeOffer:
			out = protocol.Message{
				Type:     protocol.TypeOffer,
				ClientID: clientID,
				SDP:      in.SDP,
			}
		case protocol.TypeICECandidate:
			out = protocol.Message{
				Type:      protocol.TypeICECandidate,
				ClientID:  clientID,
				Candidate: in.Candidate,
			}
		default:
			continue
		}
		if err := hostConn.WriteJSON(out); err != nil {
			_ = hostConn.Close()
			return
		}
	}
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request, roomID, cleanURLPath string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sha, err := s.rooms.GetBundleSHA(roomID)
	if err != nil {
		if errors.Is(err, room.ErrRoomNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "room is offline", http.StatusServiceUnavailable)
		return
	}

	bundleDir, err := s.store.Dir(sha)
	if err != nil {
		http.Error(w, "bundle unavailable", http.StatusServiceUnavailable)
		return
	}

	rel := strings.TrimPrefix(cleanURLPath, "/")

	// Serve index.html directly for root path.
	if rel == "" {
		serveIndexHTML(w, r, bundleDir, sha)
		return
	}

	targetPath := filepath.Join(bundleDir, filepath.FromSlash(rel))
	if !isSubPath(bundleDir, targetPath) {
		http.NotFound(w, r)
		return
	}

	st, err := os.Stat(targetPath)
	if err == nil && !st.IsDir() {
		serveStaticFile(w, r, targetPath, bundleETag(sha, rel), path.Base(cleanURLPath) == "index.html")
		return
	}

	// If it's a directory containing index.html, serve that directory's index.html.
	if err == nil && st.IsDir() {
		dirIdx := filepath.Join(targetPath, "index.html")
		if idxStat, idxErr := os.Stat(dirIdx); idxErr == nil && !idxStat.IsDir() {
			serveStaticFile(w, r, dirIdx, bundleETag(sha, rel+"/index.html"), true)
			return
		}
	}

	// Static asset extensions must return 404 instead of SPA fallback.
	if hasStaticAssetExtension(cleanURLPath) {
		http.NotFound(w, r)
		return
	}

	// SPA fallback to index.html without modifying HTML content.
	serveIndexHTML(w, r, bundleDir, sha)
}

func bundleETag(sha, relPath string) string {
	prefix := sha
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return fmt.Sprintf(`"%s:%s"`, prefix, relPath)
}

func serveIndexHTML(w http.ResponseWriter, r *http.Request, bundleDir, sha string) {
	serveStaticFile(w, r, filepath.Join(bundleDir, "index.html"), bundleETag(sha, "index.html"), true)
}

func serveStaticFile(w http.ResponseWriter, r *http.Request, filePath, etag string, noCache bool) {
	f, err := os.Open(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	if noCache {
		w.Header().Set("Cache-Control", "no-cache")
	}
	// Pass zero ModTime so conditional requests rely solely on content-addressed ETag,
	// preventing stale 304 responses during sub-second updates or bundle rollbacks.
	http.ServeContent(w, r, st.Name(), time.Time{}, f)
}

func isSubPath(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func extractRoomID(hostHeader, baseDomain string) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(hostHeader))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	suffix := "." + baseDomain
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	sub := strings.TrimSuffix(host, suffix)
	if sub == "" || strings.Contains(sub, ".") {
		return "", false
	}
	return sub, true
}

func isAllowedClientOrigin(r *http.Request, roomID, baseDomain string) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	expectedHost := roomID + "." + baseDomain
	return strings.EqualFold(u.Hostname(), expectedHost)
}

var staticAssetExts = map[string]struct{}{
	".js":    {},
	".mjs":   {},
	".css":   {},
	".png":   {},
	".jpg":   {},
	".jpeg":  {},
	".gif":   {},
	".webp":  {},
	".svg":   {},
	".ico":   {},
	".wasm":  {},
	".json":  {},
	".map":   {},
	".woff":  {},
	".woff2": {},
	".ttf":   {},
	".eot":   {},
	".txt":   {},
	".xml":   {},
	".mp4":   {},
	".webm":  {},
	".mp3":   {},
	".pdf":   {},
}

func hasStaticAssetExtension(cleanPath string) bool {
	ext := strings.ToLower(path.Ext(cleanPath))
	if ext == "" {
		return false
	}
	_, ok := staticAssetExts[ext]
	return ok
}

func sendWSError(conn *ws.Conn, code, msg string) error {
	return conn.WriteJSON(protocol.Message{
		Type:    protocol.TypeError,
		Code:    code,
		Message: msg,
	})
}

func (s *Server) startKeepalive(conn *ws.Conn) func() {
	conn.SetReadTimeout(s.cfg.PongTimeout)
	conn.SetWriteTimeout(s.cfg.WriteTimeout)

	stopCh := make(chan struct{})
	go func() {
		ticker := time.NewTicker(s.cfg.PingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if err := conn.WritePing(nil); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	return func() {
		close(stopCh)
	}
}
