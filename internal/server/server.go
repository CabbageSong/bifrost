package server

import (
	"crypto/sha256"
	"crypto/subtle"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/ws"
)

const (
	PathHealth       = "/_p2p/health"
	PathMetrics      = "/_p2p/metrics"
	PathHostRegister = "/_p2p/host/register"
	PathHostBundle   = "/_p2p/host/bundle"
	PathClientSignal = "/_p2p/signal"

	DefaultSignalRatePerSec = 20.0
	DefaultSignalBurst      = 60
)

// Config configures the public signaling and static hosting server.
type Config struct {
	BaseDomain        string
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
	MetricsToken      string
	Logger            *log.Logger
}

type serverMetrics struct {
	staticRequestsTotal    atomic.Uint64
	hostRegistrationsTotal atomic.Uint64
	bundleUploadsTotal     atomic.Uint64
	clientSignalsTotal     atomic.Uint64
	rateLimitedTotal       atomic.Uint64
}

// Server handles wildcard-subdomain static hosting, host registration, and WebRTC signaling relay.
type Server struct {
	cfg            Config
	rooms          *room.Manager
	store          *bundle.Store
	replays        *auth.ReplayCache
	limiter        *IPRateLimiter
	metricsLimiter *IPRateLimiter
	trustedProxies []*net.IPNet
	pruneMu        sync.Mutex
	pruneRunning   bool
	prunePending   bool
	metrics        serverMetrics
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
	var limiter, metricsLimiter *IPRateLimiter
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
		metricsLimiter = NewIPRateLimiter(10, 20)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "[server] ", log.LstdFlags)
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
		rooms:          rooms,
		store:          store,
		replays:        auth.NewReplayCache(0),
		limiter:        limiter,
		metricsLimiter: metricsLimiter,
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

// ServeHTTP dispatches system endpoints, client signaling, and subdomain static/SPA files.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := path.Clean("/" + r.URL.Path)

	switch cleanPath {
	case PathHealth:
		s.handleHealth(w, r)
		return
	case PathMetrics:
		if !s.allowRateWith(s.metricsLimiter, w, r) {
			return
		}
		s.handleMetrics(w, r)
		return
	case PathHostRegister:
		if !s.allowRate(w, r) {
			return
		}
		s.handleHostRegister(w, r)
		return
	case PathHostBundle:
		if !s.allowRate(w, r) {
			return
		}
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
	return s.allowRateWith(s.limiter, w, r)
}

func (s *Server) allowRateWith(limiter *IPRateLimiter, w http.ResponseWriter, r *http.Request) bool {
	if limiter == nil {
		return true
	}
	ip := extractClientIP(r, s.cfg.TrustProxyHeaders, s.trustedProxies)
	if !limiter.Allow(ip, time.Now()) {
		s.metrics.rateLimitedTotal.Add(1)
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return false
	}
	return true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.MetricsToken != "" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authHdr, prefix) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="p2p-web-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotHash := sha256.Sum256([]byte(strings.TrimSpace(authHdr[len(prefix):])))
		wantHash := sha256.Sum256([]byte(s.cfg.MetricsToken))
		if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="p2p-web-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	} else {
		// When no -metrics-token is configured, restrict metrics exposure to loopback clients only.
		clientIP := net.ParseIP(extractClientIP(r, s.cfg.TrustProxyHeaders, s.trustedProxies))
		if clientIP == nil || !clientIP.IsLoopback() {
			http.Error(w, "metrics access restricted to loopback unless -metrics-token is set", http.StatusForbidden)
			return
		}
	}

	var boundRooms, onlineRooms, staticRooms, sigClients int
	if s.rooms != nil {
		boundRooms, onlineRooms, staticRooms, sigClients = s.rooms.Stats()
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	fmt.Fprintf(w, "# HELP p2pweb_bound_rooms Total configured room bindings.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_bound_rooms gauge\n")
	fmt.Fprintf(w, "p2pweb_bound_rooms %d\n", boundRooms)
	fmt.Fprintf(w, "# HELP p2pweb_online_rooms Currently registered and online P2P rooms.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_online_rooms gauge\n")
	fmt.Fprintf(w, "p2pweb_online_rooms %d\n", onlineRooms)
	fmt.Fprintf(w, "# HELP p2pweb_static_rooms Persisted or directory-backed non-P2P static rooms.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_static_rooms gauge\n")
	fmt.Fprintf(w, "p2pweb_static_rooms %d\n", staticRooms)
	fmt.Fprintf(w, "# HELP p2pweb_signaling_clients Active browser signaling WebSocket connections.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_signaling_clients gauge\n")
	fmt.Fprintf(w, "p2pweb_signaling_clients %d\n", sigClients)
	fmt.Fprintf(w, "# HELP p2pweb_http_static_requests_total Total static/SPA HTTP requests served.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_http_static_requests_total counter\n")
	fmt.Fprintf(w, "p2pweb_http_static_requests_total %d\n", s.metrics.staticRequestsTotal.Load())
	fmt.Fprintf(w, "# HELP p2pweb_host_registrations_total Total authenticated Host registrations.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_host_registrations_total counter\n")
	fmt.Fprintf(w, "p2pweb_host_registrations_total %d\n", s.metrics.hostRegistrationsTotal.Load())
	fmt.Fprintf(w, "# HELP p2pweb_bundle_uploads_total Total validated static bundle uploads.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_bundle_uploads_total counter\n")
	fmt.Fprintf(w, "p2pweb_bundle_uploads_total %d\n", s.metrics.bundleUploadsTotal.Load())
	fmt.Fprintf(w, "# HELP p2pweb_client_signals_total Total accepted Client signaling sessions.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_client_signals_total counter\n")
	fmt.Fprintf(w, "p2pweb_client_signals_total %d\n", s.metrics.clientSignalsTotal.Load())
	fmt.Fprintf(w, "# HELP p2pweb_rate_limited_total Total signaling/upload requests rejected by IP rate limiter.\n")
	fmt.Fprintf(w, "# TYPE p2pweb_rate_limited_total counter\n")
	fmt.Fprintf(w, "p2pweb_rate_limited_total %d\n", s.metrics.rateLimitedTotal.Load())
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

	mode := strings.ToLower(strings.TrimSpace(msg.Mode))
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

	s.metrics.hostRegistrationsTotal.Add(1)
	s.rooms.ClaimRoomWithBundle(roomID, bundleSHA, conn)
	defer s.rooms.DeactivateRoom(roomID, conn)

	if s.store.Has(bundleSHA) {
		s.store.Touch(bundleSHA)
		if mode == protocol.RoomModeStatic {
			if err := s.rooms.PublishStaticRoomForSession(roomID, hostID, bundleSHA, conn); err != nil {
				errCode := protocol.ErrCodeUploadFailed
				if errors.Is(err, room.ErrModeNotAllowed) {
					errCode = protocol.ErrCodeModeNotAllowed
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

		s.rooms.ActivateRoom(roomID, hostID, bundleSHA, conn)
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

	s.metrics.bundleUploadsTotal.Add(1)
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

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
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
	s.metrics.clientSignalsTotal.Add(1)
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
	s.metrics.staticRequestsTotal.Add(1)

	sha, staticDir, _, err := s.rooms.ResolveStaticTarget(roomID)
	if err != nil {
		if errors.Is(err, room.ErrRoomNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "room is offline", http.StatusServiceUnavailable)
		return
	}

	var rootDir string
	var checkSymlink bool
	if staticDir != "" {
		realRoot, err := filepath.EvalSymlinks(staticDir)
		if err != nil {
			http.Error(w, "static directory unavailable", http.StatusServiceUnavailable)
			return
		}
		rootDir = realRoot
		checkSymlink = true
	} else {
		bundleDir, err := s.store.Dir(sha)
		if err != nil {
			http.Error(w, "bundle unavailable", http.StatusServiceUnavailable)
			return
		}
		rootDir = bundleDir
	}

	etagFor := func(relPath string, st os.FileInfo) string {
		if sha != "" {
			return bundleETag(sha, relPath)
		}
		return fmt.Sprintf(`"dir-%x-%x"`, st.ModTime().UnixNano(), st.Size())
	}

	rel := strings.TrimPrefix(cleanURLPath, "/")
	if rel != "" {
		targetPath := filepath.Join(rootDir, filepath.FromSlash(rel))
		if !isSubPath(rootDir, targetPath) {
			http.NotFound(w, r)
			return
		}
		resolved, st, escaped, ok := statSafeStatic(rootDir, targetPath, checkSymlink)
		if escaped {
			http.NotFound(w, r)
			return
		}
		if ok {
			if st.Mode().IsRegular() {
				serveStaticFile(w, r, resolved, etagFor(rel, st), path.Base(cleanURLPath) == "index.html")
				return
			}
			if st.IsDir() {
				dirIdx := filepath.Join(resolved, "index.html")
				idxResolved, idxStat, idxEscaped, idxOK := statSafeStatic(rootDir, dirIdx, checkSymlink)
				if idxEscaped {
					http.NotFound(w, r)
					return
				}
				if idxOK && idxStat.Mode().IsRegular() {
					serveStaticFile(w, r, idxResolved, etagFor(rel+"/index.html", idxStat), true)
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
	idxResolved, idxStat, escaped, ok := statSafeStatic(rootDir, idxPath, checkSymlink)
	if escaped || !ok || !idxStat.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	serveStaticFile(w, r, idxResolved, etagFor("index.html", idxStat), true)
}

func statSafeStatic(rootDir, targetPath string, checkSymlink bool) (resolved string, st os.FileInfo, escaped, ok bool) {
	resolved = targetPath
	if checkSymlink {
		var err error
		resolved, err = filepath.EvalSymlinks(targetPath)
		if err != nil {
			return "", nil, false, false
		}
		if !isSubPath(rootDir, resolved) {
			return "", nil, true, false
		}
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", nil, false, false
	}
	return resolved, st, false, true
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
