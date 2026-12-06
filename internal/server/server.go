package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/ws"
)

const (
	PathHealth           = "/_p2p/health"
	PathAdminRooms       = "/_p2p/admin/rooms"
	PathAdminRoomsUnbind = "/_p2p/admin/rooms/unbind"
	PathAdminRoomsList   = "/_p2p/admin/rooms/list"
	PathHostRegister     = "/_p2p/host/register"
	PathHostBundle       = "/_p2p/host/bundle"
	PathClientSignal     = "/_p2p/signal"

	DefaultSignalRatePerSec = 20.0
	DefaultSignalBurst      = 60

	maxAdminRequestBodyBytes = 16 * 1024
)

// Config configures the public signaling and static hosting server.
type Config struct {
	BaseDomain        string
	AdminPubKey       string
	ICEServers        []protocol.ICEServer
	MaxAuthSkew       time.Duration
	AuthTimeout       time.Duration
	UploadTokenTTL    time.Duration
	UploadTimeout     time.Duration
	PingInterval      time.Duration
	PongTimeout       time.Duration
	WriteTimeout      time.Duration
	SignalRatePerSec  float64
	SignalBurst       int
	DisableRateLimit  bool
	TrustProxyHeaders bool
	TrustedProxyCIDRs []string
	CacheMaxBytes     int64
	Logger            *log.Logger
}

// Server handles wildcard-subdomain static hosting, admin room binding, host registration, and WebRTC signaling relay.
type Server struct {
	cfg            Config
	adminPubKeyHex string
	rooms          *room.Manager
	store          *bundle.Store
	replays        *auth.ReplayCache
	limiter        *IPRateLimiter
	trustedProxies []*net.IPNet
	pruneMu        sync.Mutex
	pruneRunning   bool
	prunePending   bool
	log            *log.Logger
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
	var limiter *IPRateLimiter
	if !cfg.DisableRateLimit {
		rate := cfg.SignalRatePerSec
		if rate <= 0 {
			rate = DefaultSignalRatePerSec
		}
		burst := cfg.SignalBurst
		if burst <= 0 {
			burst = DefaultSignalBurst
		}
		limiter = NewIPRateLimiter(rate, burst)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "[server] ", log.LstdFlags)
	}
	var adminPubKeyHex string
	if strings.TrimSpace(cfg.AdminPubKey) != "" {
		_, parsedHex, err := auth.ParsePublicKey(cfg.AdminPubKey)
		if err != nil {
			logger.Printf("warning: invalid AdminPubKey (%v); admin endpoints disabled", err)
		} else {
			adminPubKeyHex = parsedHex
		}
	}
	trusted := defaultTrustedProxies()
	if len(cfg.TrustedProxyCIDRs) > 0 {
		parsed, err := ParseTrustedProxies(cfg.TrustedProxyCIDRs)
		if err != nil {
			logger.Printf("warning: invalid TrustedProxyCIDRs (%v), using defaults", err)
		} else {
			trusted = parsed
		}
	}
	return &Server{
		cfg:            cfg,
		adminPubKeyHex: adminPubKeyHex,
		rooms:          rooms,
		store:          store,
		replays:        auth.NewReplayCache(0),
		limiter:        limiter,
		trustedProxies: trusted,
		log:            logger,
	}
}

// Close gracefully closes all hijacked Host and Client WebSocket sessions.
func (s *Server) Close() error {
	if s.rooms != nil {
		s.rooms.CloseAll()
	}
	return nil
}

// ServeHTTP dispatches system endpoints, admin room binding APIs, client signaling, and subdomain static/SPA files.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := path.Clean("/" + r.URL.Path)

	switch cleanPath {
	case PathHealth:
		s.handleHealth(w, r)
		return
	case PathAdminRooms:
		s.handleAdminRoomBind(w, r)
		return
	case PathAdminRoomsUnbind:
		s.handleAdminRoomUnbind(w, r)
		return
	case PathAdminRoomsList:
		s.handleAdminRoomList(w, r)
		return
	case PathHostRegister:
		if !s.allowRate(w, r) {
			return
		}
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
		if !s.allowRate(w, r) {
			return
		}
		s.handleClientSignal(w, r, roomID)
		return
	}

	if cleanPath == "/_p2p" || strings.HasPrefix(cleanPath, "/_p2p/") {
		http.NotFound(w, r)
		return
	}

	s.handleStatic(w, r, roomID, cleanPath)
}

func (s *Server) allowRate(w http.ResponseWriter, r *http.Request) bool {
	if s.limiter == nil {
		return true
	}
	ip := extractClientIP(r, s.cfg.TrustProxyHeaders, s.trustedProxies)
	if !s.limiter.Allow(ip, time.Now()) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return false
	}
	return true
}

func handleCORS(w http.ResponseWriter, r *http.Request, allowMethods, allowHeaders string) bool {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", allowMethods)
	if allowHeaders != "" {
		w.Header().Set("Access-Control-Allow-Headers", allowHeaders)
	}
	w.Header().Set("Access-Control-Max-Age", "600")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAdminError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.AdminErrorResponse{
		Code:    code,
		Message: msg,
	})
}

func (s *Server) prepareAdminRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	if handleCORS(w, r, "POST, OPTIONS", "Content-Type") {
		return false
	}
	if r.Method != http.MethodPost {
		writeAdminError(w, http.StatusMethodNotAllowed, protocol.ErrCodeInvalidMessage, "method not allowed")
		return false
	}
	if !s.allowRate(w, r) {
		return false
	}
	if s.adminPubKeyHex == "" || s.rooms == nil {
		writeAdminError(w, http.StatusServiceUnavailable, protocol.ErrCodeInvalidMessage, "admin public key is not configured")
		return false
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "failed to read request body")
		return false
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "invalid JSON payload")
		return false
	}
	return true
}

func (s *Server) verifyAndRecordAdminSignature(w http.ResponseWriter, domain, payload string, timestamp int64, signature string, verifyFn func(now time.Time) error) bool {
	now := time.Now()
	if err := verifyFn(now); err != nil {
		code := protocol.ErrCodeInvalidSignature
		if errors.Is(err, auth.ErrTimestampExpired) {
			code = protocol.ErrCodeTimestampExpired
		}
		writeAdminError(w, http.StatusUnauthorized, code, err.Error())
		return false
	}
	if err := s.replays.CheckAndRecordPayload(s.adminPubKeyHex, domain, payload, timestamp, signature, now, s.cfg.MaxAuthSkew); err != nil {
		writeAdminError(w, http.StatusUnauthorized, protocol.ErrCodeReplayDetected, err.Error())
		return false
	}
	return true
}

func (s *Server) handleAdminRoomBind(w http.ResponseWriter, r *http.Request) {
	var req protocol.AdminBindRequest
	if !s.prepareAdminRequest(w, r, &req) {
		return
	}

	roomID := room.NormalizeRoomID(req.RoomID)
	if !room.IsValidRoomID(roomID) {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "invalid room_id")
		return
	}
	hostID := strings.ToLower(strings.TrimSpace(req.HostID))
	if _, err := auth.DecodeHostID(hostID); err != nil {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "invalid host_id")
		return
	}
	mode := room.NormalizeMode(req.Mode)
	if !room.IsValidMode(mode) {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "invalid mode (must be empty, p2p, or static)")
		return
	}

	payload := auth.AdminBindPayload(roomID, hostID, mode, req.Timestamp)
	if !s.verifyAndRecordAdminSignature(w, "admin-bind", payload, req.Timestamp, req.Signature, func(now time.Time) error {
		return auth.VerifyAdminBind(s.adminPubKeyHex, roomID, hostID, mode, req.Timestamp, req.Signature, now, s.cfg.MaxAuthSkew)
	}) {
		return
	}

	if err := s.rooms.BindRoom(roomID, hostID, mode); err != nil {
		if errors.Is(err, room.ErrHostConflict) {
			writeAdminError(w, http.StatusConflict, protocol.ErrCodeHostConflict, err.Error())
			return
		}
		writeAdminError(w, http.StatusInternalServerError, protocol.ErrCodeInvalidMessage, err.Error())
		return
	}

	s.log.Printf("admin bound room %q to host %s... (mode=%q)", roomID, hostID[:12], mode)
	writeJSON(w, http.StatusOK, protocol.AdminRoomResponse{
		Status: "bound",
		RoomID: roomID,
		HostID: hostID,
		Mode:   mode,
	})
}

func (s *Server) handleAdminRoomUnbind(w http.ResponseWriter, r *http.Request) {
	var req protocol.AdminUnbindRequest
	if !s.prepareAdminRequest(w, r, &req) {
		return
	}

	roomID := room.NormalizeRoomID(req.RoomID)
	if !room.IsValidRoomID(roomID) {
		writeAdminError(w, http.StatusBadRequest, protocol.ErrCodeInvalidMessage, "invalid room_id")
		return
	}

	payload := auth.AdminUnbindPayload(roomID, req.Timestamp)
	if !s.verifyAndRecordAdminSignature(w, "admin-unbind", payload, req.Timestamp, req.Signature, func(now time.Time) error {
		return auth.VerifyAdminUnbind(s.adminPubKeyHex, roomID, req.Timestamp, req.Signature, now, s.cfg.MaxAuthSkew)
	}) {
		return
	}

	if err := s.rooms.UnbindRoom(roomID); err != nil {
		if errors.Is(err, room.ErrRoomNotFound) {
			writeAdminError(w, http.StatusNotFound, protocol.ErrCodeRoomNotFound, err.Error())
			return
		}
		writeAdminError(w, http.StatusInternalServerError, protocol.ErrCodeInvalidMessage, err.Error())
		return
	}

	s.log.Printf("admin unbound room %q", roomID)
	writeJSON(w, http.StatusOK, protocol.AdminRoomResponse{
		Status: "unbound",
		RoomID: roomID,
	})
}

func (s *Server) handleAdminRoomList(w http.ResponseWriter, r *http.Request) {
	var req protocol.AdminListRequest
	if !s.prepareAdminRequest(w, r, &req) {
		return
	}

	payload := auth.AdminListPayload(req.Timestamp)
	if !s.verifyAndRecordAdminSignature(w, "admin-list", payload, req.Timestamp, req.Signature, func(now time.Time) error {
		return auth.VerifyAdminList(s.adminPubKeyHex, req.Timestamp, req.Signature, now, s.cfg.MaxAuthSkew)
	}) {
		return
	}

	writeJSON(w, http.StatusOK, protocol.AdminListResponse{
		Rooms: s.rooms.ListRooms(),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r, "GET, HEAD, OPTIONS", "Content-Type") {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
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

	mode := room.NormalizeMode(msg.Mode)
	if mode == "" {
		mode = protocol.RoomModeP2P
	}
	if mode != protocol.RoomModeP2P && mode != protocol.RoomModeStatic {
		authTimer.Stop()
		_ = sendWSError(conn, protocol.ErrCodeInvalidMessage, "invalid room mode")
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

	if !s.rooms.CanRegisterMode(roomID, mode) {
		_ = sendWSError(conn, protocol.ErrCodeModeNotAllowed, "requested registration mode is not allowed for this room")
		return
	}

	s.rooms.ClaimRoomWithBundle(roomID, bundleSHA, conn)
	defer s.rooms.DeactivateRoom(roomID, conn)

	if s.store.Has(bundleSHA) {
		s.store.Touch(bundleSHA)
		if mode == protocol.RoomModeStatic {
			if err := s.rooms.PublishStaticRoomForSession(roomID, hostID, bundleSHA, conn); err != nil {
				errCode := protocol.ErrCodeUploadFailed
				if errors.Is(err, room.ErrModeNotAllowed) {
					errCode = protocol.ErrCodeModeNotAllowed
				} else if errors.Is(err, room.ErrHostNotBound) {
					errCode = protocol.ErrCodeHostNotBound
				}
				_ = sendWSError(conn, errCode, err.Error())
				return
			}
			s.log.Printf("room %q published in static mode (cache hit, sha256=%s)", roomID, bundleSHA[:12])
			_ = conn.WriteJSON(protocol.Message{
				Type:         protocol.TypeRegistered,
				RoomID:       roomID,
				BundleSHA256: bundleSHA,
				Mode:         protocol.RoomModeStatic,
			})
			return
		}

		stopKeepalive := s.startKeepalive(conn)
		defer stopKeepalive()

		if err := s.rooms.ActivateRoom(roomID, hostID, bundleSHA, conn); err != nil {
			errCode := protocol.ErrCodeHostNotBound
			if errors.Is(err, room.ErrModeNotAllowed) {
				errCode = protocol.ErrCodeModeNotAllowed
			}
			_ = sendWSError(conn, errCode, err.Error())
			return
		}
		s.log.Printf("room %q online (cache hit, sha256=%s)", roomID, bundleSHA[:12])
		if err := conn.WriteJSON(protocol.Message{
			Type:         protocol.TypeRegistered,
			RoomID:       roomID,
			BundleSHA256: bundleSHA,
			Mode:         protocol.RoomModeP2P,
		}); err != nil {
			return
		}
	} else {
		stopKeepalive := s.startKeepalive(conn)
		defer stopKeepalive()

		token := s.rooms.IssueUploadTokenForMode(roomID, hostID, bundleSHA, mode, conn, s.cfg.UploadTokenTTL)
		s.log.Printf("room %q cache miss (mode=%s, sha256=%s), requesting upload", roomID, mode, bundleSHA[:12])
		if err := conn.WriteJSON(protocol.Message{
			Type:        protocol.TypeUploadRequired,
			UploadToken: token,
			UploadURL:   PathHostBundle,
		}); err != nil {
			return
		}
	}

	// Relay whitelisted signaling messages from active P2P Host to targeted Client.
	for {
		var in protocol.Message
		if err := conn.ReadJSON(&in); err != nil {
			if mode == protocol.RoomModeP2P {
				s.log.Printf("room %q host disconnected: %v", roomID, err)
			}
			return
		}
		if mode != protocol.RoomModeP2P || in.ClientID == "" {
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
	if handleCORS(w, r, "POST, OPTIONS", "Content-Type, X-Upload-Token") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowRate(w, r) {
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
	s.maybePruneBundleCache()
	if pending.Mode == protocol.RoomModeStatic {
		s.log.Printf("room %q published in static mode (uploaded, sha256=%s)", pending.RoomID, pending.BundleSHA256[:12])
	} else {
		s.log.Printf("room %q online (uploaded, sha256=%s)", pending.RoomID, pending.BundleSHA256[:12])
	}

	if pending.HostConn != nil {
		_ = pending.HostConn.WriteJSON(protocol.Message{
			Type:         protocol.TypeRegistered,
			RoomID:       pending.RoomID,
			BundleSHA256: pending.BundleSHA256,
			Mode:         pending.Mode,
		})
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":        "registered",
		"room_id":       pending.RoomID,
		"bundle_sha256": pending.BundleSHA256,
		"mode":          pending.Mode,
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
		case errors.Is(err, room.ErrP2PDisabled):
			code = protocol.ErrCodeP2PDisabled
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

	sha, _, err := s.rooms.ResolveStaticTarget(roomID)
	if err != nil {
		if errors.Is(err, room.ErrRoomNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "room is offline", http.StatusServiceUnavailable)
		return
	}

	rootDir, err := s.store.Dir(sha)
	if err != nil {
		http.Error(w, "bundle unavailable", http.StatusServiceUnavailable)
		return
	}

	rel := strings.TrimPrefix(cleanURLPath, "/")
	if rel != "" {
		targetPath := filepath.Join(rootDir, filepath.FromSlash(rel))
		if !isSubPath(rootDir, targetPath) {
			http.NotFound(w, r)
			return
		}
		if st, err := os.Stat(targetPath); err == nil {
			if st.Mode().IsRegular() {
				serveStaticFile(w, r, targetPath, bundleETag(sha, rel), path.Base(cleanURLPath) == "index.html")
				return
			}
			if st.IsDir() {
				dirIdx := filepath.Join(targetPath, "index.html")
				if idxStat, err := os.Stat(dirIdx); err == nil && idxStat.Mode().IsRegular() {
					serveStaticFile(w, r, dirIdx, bundleETag(sha, rel+"/index.html"), true)
					return
				}
			} else {
				http.NotFound(w, r)
				return
			}
		}

		// Static asset extensions must return 404 instead of SPA fallback.
		if hasStaticAssetExtension(cleanURLPath) {
			http.NotFound(w, r)
			return
		}
	}

	// SPA fallback to index.html without modifying HTML content.
	idxPath := filepath.Join(rootDir, "index.html")
	idxStat, err := os.Stat(idxPath)
	if err != nil || !idxStat.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	serveStaticFile(w, r, idxPath, bundleETag(sha, "index.html"), true)
}

func bundleETag(sha, relPath string) string {
	prefix := sha
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return fmt.Sprintf(`"%s:%s"`, prefix, relPath)
}

func serveStaticFile(w http.ResponseWriter, r *http.Request, filePath, etag string, noCache bool) {
	f, err := os.Open(filePath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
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

func (s *Server) maybePruneBundleCache() {
	if s.cfg.CacheMaxBytes <= 0 || s.store == nil || s.rooms == nil {
		return
	}
	s.pruneMu.Lock()
	if s.pruneRunning {
		s.prunePending = true
		s.pruneMu.Unlock()
		return
	}
	s.pruneRunning = true
	s.pruneMu.Unlock()

	go func() {
		for {
			if removed, freed, err := s.store.PruneWithPinCheck(s.cfg.CacheMaxBytes, s.rooms.IsBundleActive); err == nil && removed > 0 {
				s.log.Printf("bundle cache LRU GC removed %d bundle(s), freed %d bytes", removed, freed)
			}

			s.pruneMu.Lock()
			if !s.prunePending {
				s.pruneRunning = false
				s.pruneMu.Unlock()
				return
			}
			s.prunePending = false
			s.pruneMu.Unlock()
		}
	}()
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
