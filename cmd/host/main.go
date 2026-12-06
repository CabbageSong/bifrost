package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/filesvc"
	"github.com/p2p-web/p2p-web/internal/p2p"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/rpc"
	"github.com/p2p-web/p2p-web/internal/server"
	"github.com/p2p-web/p2p-web/internal/ws"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "keygen":
		runKeygen(os.Args[2:])
	case "pubkey":
		runPubkey(os.Args[2:])
	case "bind":
		runBind(os.Args[2:])
	case "unbind":
		runUnbind(os.Args[2:])
	case "list":
		runList(os.Args[2:])
	case "run":
		runHost(os.Args[2:])
	case "publish":
		runPublish(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  host keygen -out ./host.key\n")
	fmt.Fprintf(os.Stderr, "  host pubkey -key ./host.key\n")
	fmt.Fprintf(os.Stderr, "  host bind -admin-key ./admin.key -server http://127.0.0.1:8080 -room demo -host-id <hex> [-mode p2p|static]\n")
	fmt.Fprintf(os.Stderr, "  host unbind -admin-key ./admin.key -server http://127.0.0.1:8080 -room demo\n")
	fmt.Fprintf(os.Stderr, "  host list -admin-key ./admin.key -server http://127.0.0.1:8080 [-json]\n")
	fmt.Fprintf(os.Stderr, "  host publish -key ./host.key -server http://127.0.0.1:8080 -web-dir ./examples/static-local\n")
	fmt.Fprintf(os.Stderr, "  host run -key ./host.key -server http://127.0.0.1:8080 -web-dir ./examples/file-browser -share-dir ./shared -password secret\n")
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPath := fs.String("out", "./host.key", "output path for P-256 private key PEM")
	_ = fs.Parse(args)

	key, err := auth.GenerateKey()
	if err != nil {
		log.Fatalf("generate P-256 key failed: %v", err)
	}
	if err := auth.SavePrivateKeyPEM(*outPath, key); err != nil {
		log.Fatalf("save private key failed: %v", err)
	}

	pubID := auth.EncodeHostID(&key.PublicKey)
	fmt.Printf("Private key saved to: %s\n", *outPath)
	fmt.Printf("Public Key / Host ID (pass to bifrost_server -admin-pubkey or host bind):\n%s\n", pubID)
}

func runPubkey(args []string) {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	keyPath := fs.String("key", "./host.key", "path to P-256 private key PEM")
	_ = fs.Parse(args)

	key, err := auth.LoadPrivateKeyPEM(*keyPath)
	if err != nil {
		log.Fatalf("load private key failed: %v", err)
	}
	fmt.Println(auth.EncodeHostID(&key.PublicKey))
}

func loadAdminContext(adminKeyPath string, timeout time.Duration) (*ecdsa.PrivateKey, context.Context, context.CancelFunc) {
	adminKey, err := auth.LoadPrivateKeyPEM(adminKeyPath)
	if err != nil {
		log.Fatalf("load admin key failed: %v", err)
	}
	if timeout > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		return adminKey, ctx, cancel
	}
	return adminKey, context.Background(), func() {}
}

func runBind(args []string) {
	fs := flag.NewFlagSet("bind", flag.ExitOnError)
	adminKeyPath := fs.String("admin-key", "./admin.key", "path to admin P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	roomID := fs.String("room", "", "room_id subdomain label to bind")
	hostID := fs.String("host-id", "", "host 66-char compressed P-256 public key hex (or PEM)")
	mode := fs.String("mode", "", "optional room mode constraint: \"\" (any), \"p2p\", or \"static\"")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")
	_ = fs.Parse(args)

	adminKey, ctx, cancel := loadAdminContext(*adminKeyPath, *timeout)
	defer cancel()

	resp, err := adminBindRoom(ctx, adminKey, *serverURL, *roomID, *hostID, *mode)
	if err != nil {
		log.Fatalf("bind room failed: %v", err)
	}
	fmt.Printf("Room %q bound to host %s (mode=%q)\n", resp.RoomID, resp.HostID, resp.Mode)
}

func runUnbind(args []string) {
	fs := flag.NewFlagSet("unbind", flag.ExitOnError)
	adminKeyPath := fs.String("admin-key", "./admin.key", "path to admin P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	roomID := fs.String("room", "", "room_id subdomain label to unbind")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")
	_ = fs.Parse(args)

	adminKey, ctx, cancel := loadAdminContext(*adminKeyPath, *timeout)
	defer cancel()

	resp, err := adminUnbindRoom(ctx, adminKey, *serverURL, *roomID)
	if err != nil {
		log.Fatalf("unbind room failed: %v", err)
	}
	fmt.Printf("Room %q unbound\n", resp.RoomID)
}

func runList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	adminKeyPath := fs.String("admin-key", "./admin.key", "path to admin P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	asJSON := fs.Bool("json", false, "output raw JSON")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")
	_ = fs.Parse(args)

	adminKey, ctx, cancel := loadAdminContext(*adminKeyPath, *timeout)
	defer cancel()

	resp, err := adminListRooms(ctx, adminKey, *serverURL)
	if err != nil {
		log.Fatalf("list rooms failed: %v", err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return
	}
	if len(resp.Rooms) == 0 {
		fmt.Println("No rooms bound.")
		return
	}
	for _, r := range resp.Rooms {
		mode := r.Mode
		if mode == "" {
			mode = "any"
		}
		extra := ""
		if r.Status == "online" {
			extra = fmt.Sprintf(" clients=%d", r.Clients)
		}
		if r.BundleSHA256 != "" {
			extra += fmt.Sprintf(" sha=%s", r.BundleSHA256[:12])
		}
		fmt.Printf("%-20s mode=%-6s status=%-7s host=%s%s\n", r.RoomID, mode, r.Status, r.HostID, extra)
	}
}

func adminBindRoom(ctx context.Context, adminKey *ecdsa.PrivateKey, serverURL, rawRoomID, rawHostID, rawMode string) (protocol.AdminRoomResponse, error) {
	roomID := room.NormalizeRoomID(rawRoomID)
	if !room.IsValidRoomID(roomID) {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid -room %q", rawRoomID)
	}
	_, hostID, err := auth.ParsePublicKey(rawHostID)
	if err != nil {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid -host-id: %w", err)
	}
	mode := room.NormalizeMode(rawMode)
	if !room.IsValidMode(mode) {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid -mode %q (must be empty, p2p, or static)", rawMode)
	}
	_, httpBase, err := deriveURLs(serverURL)
	if err != nil {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid server URL %q: %w", serverURL, err)
	}

	ts := time.Now().Unix()
	sig, err := auth.SignAdminBind(adminKey, roomID, hostID, mode, ts)
	if err != nil {
		return protocol.AdminRoomResponse{}, err
	}
	var out protocol.AdminRoomResponse
	err = postAdminJSON(ctx, httpBase+server.PathAdminRooms, protocol.AdminBindRequest{
		RoomID:    roomID,
		HostID:    hostID,
		Mode:      mode,
		Timestamp: ts,
		Signature: sig,
	}, &out)
	return out, err
}

func adminUnbindRoom(ctx context.Context, adminKey *ecdsa.PrivateKey, serverURL, rawRoomID string) (protocol.AdminRoomResponse, error) {
	roomID := room.NormalizeRoomID(rawRoomID)
	if !room.IsValidRoomID(roomID) {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid -room %q", rawRoomID)
	}
	_, httpBase, err := deriveURLs(serverURL)
	if err != nil {
		return protocol.AdminRoomResponse{}, fmt.Errorf("invalid server URL %q: %w", serverURL, err)
	}

	ts := time.Now().Unix()
	sig, err := auth.SignAdminUnbind(adminKey, roomID, ts)
	if err != nil {
		return protocol.AdminRoomResponse{}, err
	}
	var out protocol.AdminRoomResponse
	err = postAdminJSON(ctx, httpBase+server.PathAdminRoomsUnbind, protocol.AdminUnbindRequest{
		RoomID:    roomID,
		Timestamp: ts,
		Signature: sig,
	}, &out)
	return out, err
}

func adminListRooms(ctx context.Context, adminKey *ecdsa.PrivateKey, serverURL string) (protocol.AdminListResponse, error) {
	_, httpBase, err := deriveURLs(serverURL)
	if err != nil {
		return protocol.AdminListResponse{}, fmt.Errorf("invalid server URL %q: %w", serverURL, err)
	}

	ts := time.Now().Unix()
	sig, err := auth.SignAdminList(adminKey, ts)
	if err != nil {
		return protocol.AdminListResponse{}, err
	}
	var out protocol.AdminListResponse
	err = postAdminJSON(ctx, httpBase+server.PathAdminRoomsList, protocol.AdminListRequest{
		Timestamp: ts,
		Signature: sig,
	}, &out)
	return out, err
}

func postAdminJSON(ctx context.Context, endpoint string, payload, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	timeout := 15 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 {
			timeout = remaining
		}
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr protocol.AdminErrorResponse
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Code != "" {
			return fmt.Errorf("HTTP %d [%s]: %s", resp.StatusCode, apiErr.Code, apiErr.Message)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

type hostLoopConfig struct {
	privKey        *ecdsa.PrivateKey
	hostID         string
	wsBase         string
	httpBase       string
	zipBytes       []byte
	bundleSHA      string
	mode           string
	oneShot        bool
	p2pMgr         *p2p.Manager
	initialBackoff time.Duration
	maxBackoff     time.Duration
	readTimeout    time.Duration
	logger         *log.Logger
	onRegistered   func(roomID string)
}

type preparedHostBundle struct {
	privKey   *ecdsa.PrivateKey
	hostID    string
	zipBytes  []byte
	bundleSHA string
	wsBase    string
	httpBase  string
}

func prepareHostBundle(keyPath, serverURL, webDir string, logger *log.Logger) (preparedHostBundle, error) {
	privKey, err := auth.LoadPrivateKeyPEM(keyPath)
	if err != nil {
		return preparedHostBundle{}, fmt.Errorf("load private key failed: %w", err)
	}
	hostID := auth.EncodeHostID(&privKey.PublicKey)

	zipBytes, bundleSHA, err := bundle.PackDir(webDir)
	if err != nil {
		return preparedHostBundle{}, fmt.Errorf("pack web dir %q failed: %w", webDir, err)
	}
	logger.Printf("packed %q: %d bytes, sha256=%s", webDir, len(zipBytes), bundleSHA)

	wsBase, httpBase, err := deriveURLs(serverURL)
	if err != nil {
		return preparedHostBundle{}, fmt.Errorf("invalid server URL %q: %w", serverURL, err)
	}

	return preparedHostBundle{
		privKey:   privKey,
		hostID:    hostID,
		zipBytes:  zipBytes,
		bundleSHA: bundleSHA,
		wsBase:    wsBase,
		httpBase:  httpBase,
	}, nil
}

func runPublish(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	keyPath := fs.String("key", "./host.key", "path to P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	webDir := fs.String("web-dir", "./examples/static-local", "directory containing static frontend files (must include index.html)")
	timeout := fs.Duration("timeout", 60*time.Second, "maximum duration for static room publish")
	_ = fs.Parse(args)

	logger := log.New(os.Stdout, "[host] ", log.LstdFlags)
	prep, err := prepareHostBundle(*keyPath, *serverURL, *webDir, logger)
	if err != nil {
		logger.Fatalf("%v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	_, err = runSingleSession(ctx, hostLoopConfig{
		privKey:     prep.privKey,
		hostID:      prep.hostID,
		wsBase:      prep.wsBase,
		httpBase:    prep.httpBase,
		zipBytes:    prep.zipBytes,
		bundleSHA:   prep.bundleSHA,
		mode:        protocol.RoomModeStatic,
		oneShot:     true,
		readTimeout: 75 * time.Second,
		logger:      logger,
	})
	if err != nil {
		logger.Fatalf("publish static room failed: %v", err)
	}
}

func runHost(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	keyPath := fs.String("key", "./host.key", "path to P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	webDir := fs.String("web-dir", "./examples/hello-web", "directory containing static frontend files (must include index.html)")
	shareDir := fs.String("share-dir", "", "optional directory exposed read-only via fs.list / fs.preview / fs.download")
	stunList := fs.String("stun", "stun:stun.l.google.com:19302", "comma-separated STUN server URLs (TURN is forbidden)")
	authUser := fs.String("user", "admin", "username for auth.login when -password is set")
	authPass := fs.String("password", "", "optional password enabling Host-side RPC authentication middleware")
	_ = fs.Parse(args)

	logger := log.New(os.Stdout, "[host] ", log.LstdFlags)

	iceServers, err := p2p.ParseSTUNServers(strings.Split(*stunList, ","))
	if err != nil {
		logger.Fatalf("invalid -stun configuration: %v", err)
	}

	prep, err := prepareHostBundle(*keyPath, *serverURL, *webDir, logger)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	privKey := prep.privKey
	hostID := prep.hostID
	zipBytes := prep.zipBytes
	bundleSHA := prep.bundleSHA
	wsURL := prep.wsBase
	httpBase := prep.httpBase

	var fileService *filesvc.Service
	if strings.TrimSpace(*shareDir) != "" {
		fileService, err = filesvc.New(*shareDir)
		if err != nil {
			logger.Fatalf("init share-dir %q failed: %v", *shareDir, err)
		}
		if *authPass == "" {
			logger.Printf("WARNING: -share-dir %q enabled without -password; shared files are accessible without authentication!", *shareDir)
		}
	}

	router := buildHostRPCRouter(hostID, *authUser, *authPass, fileService)
	p2pMgr, err := p2p.NewManager(p2p.Config{
		ICEServers: iceServers,
		Router:     router,
		Logger:     logger,
	})
	if err != nil {
		logger.Fatalf("init WebRTC manager failed: %v", err)
	}
	defer p2pMgr.CloseAll()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = runHostLoop(ctx, hostLoopConfig{
		privKey:        privKey,
		hostID:         hostID,
		wsBase:         wsURL,
		httpBase:       httpBase,
		zipBytes:       zipBytes,
		bundleSHA:      bundleSHA,
		p2pMgr:         p2pMgr,
		initialBackoff: time.Second,
		maxBackoff:     30 * time.Second,
		logger:         logger,
	})
	if err != nil {
		logger.Fatalf("%v", err)
	}
}

func buildHostRPCRouter(hostID, username, password string, fileService *filesvc.Service) *rpc.Router {
	router := rpc.NewRouter()
	authRequired := password != ""

	if authRequired {
		const (
			maxAuthFailures = 5
			authLockoutDur  = 30 * time.Second
		)
		var authMu sync.Mutex
		failCount := 0
		lockedUntil := time.Time{}

		authMw := rpc.NewTokenAuthenticator(12*time.Hour, "auth.login", "auth.status", "sys.ping")
		router.Use(authMw.Middleware())
		router.Handle("auth.login", func(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
			now := time.Now()
			authMu.Lock()
			if now.Before(lockedUntil) {
				authMu.Unlock()
				return rpc.Response{}, rpc.NewError(rpc.ErrCodeTooManyRequests, "too many failed login attempts; retry later")
			}
			authMu.Unlock()

			var p struct {
				User string `json:"user"`
				Pass string `json:"pass"`
			}
			if err := req.DecodeParams(&p); err != nil {
				return rpc.Response{}, err
			}
			if !rpc.ConstantTimeEqual(p.User, username) || !rpc.ConstantTimeEqual(p.Pass, password) {
				authMu.Lock()
				failCount++
				if failCount >= maxAuthFailures {
					lockedUntil = time.Now().Add(authLockoutDur)
					failCount = 0
				}
				authMu.Unlock()
				return rpc.Response{}, rpc.NewError(rpc.ErrCodeUnauthorized, "invalid username or password")
			}

			authMu.Lock()
			failCount = 0
			lockedUntil = time.Time{}
			authMu.Unlock()

			token := authMw.IssueToken(sess, p.User)
			return rpc.JSONResponse(map[string]string{
				"token": token,
				"user":  p.User,
			}), nil
		})
	} else {
		router.Handle("auth.login", func(_ context.Context, _ *rpc.Session, req *rpc.Request) (rpc.Response, error) {
			var p struct {
				User string `json:"user"`
			}
			_ = req.DecodeParams(&p)
			if p.User == "" {
				p.User = "guest"
			}
			return rpc.JSONResponse(map[string]string{
				"token": "",
				"user":  p.User,
			}), nil
		})
	}

	router.Handle("auth.status", func(_ context.Context, _ *rpc.Session, _ *rpc.Request) (rpc.Response, error) {
		return rpc.JSONResponse(map[string]any{
			"auth_required": authRequired,
			"file_service":  fileService != nil,
		}), nil
	})

	router.Handle("sys.ping", func(_ context.Context, sess *rpc.Session, _ *rpc.Request) (rpc.Response, error) {
		return rpc.JSONResponse(map[string]any{
			"pong":      true,
			"host_id":   hostID,
			"peer_id":   sess.PeerID(),
			"server_ts": time.Now().UnixMilli(),
		}), nil
	})

	router.Handle("host.info", func(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
		user := req.Subject
		if user == "" {
			user = sess.Subject()
		}
		return rpc.JSONResponse(map[string]any{
			"host_id":      hostID,
			"user":         user,
			"file_service": fileService != nil,
		}), nil
	})

	if fileService != nil {
		fileService.Register(router)
	}

	return router
}

var errPermanentServerError = errors.New("permanent server error")

func runHostLoop(ctx context.Context, cfg hostLoopConfig) error {
	if cfg.initialBackoff <= 0 {
		cfg.initialBackoff = time.Second
	}
	if cfg.maxBackoff < cfg.initialBackoff {
		cfg.maxBackoff = 30 * time.Second
	}
	if cfg.readTimeout <= 0 {
		cfg.readTimeout = 75 * time.Second
	}
	if cfg.logger == nil {
		cfg.logger = log.New(io.Discard, "", 0)
	}

	backoff := cfg.initialBackoff
	for {
		registered, err := runSingleSession(ctx, cfg)
		if ctx.Err() != nil {
			cfg.logger.Println("host stopped")
			return nil
		}
		if errors.Is(err, errPermanentServerError) {
			return err
		}
		if registered {
			backoff = cfg.initialBackoff
		}

		cfg.logger.Printf("session ended (%v), reconnecting in %s...", err, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			cfg.logger.Println("host stopped")
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > cfg.maxBackoff {
			backoff = cfg.maxBackoff
		}
	}
}

func runSingleSession(ctx context.Context, cfg hostLoopConfig) (registered bool, err error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	conn, err := ws.Dial(dialCtx, cfg.wsBase+server.PathHostRegister, nil)
	cancelDial()
	if err != nil {
		return false, fmt.Errorf("connect to server: %w", err)
	}
	defer conn.Close()
	readTimeout := cfg.readTimeout
	if readTimeout <= 0 {
		readTimeout = 75 * time.Second
	}
	conn.SetReadTimeout(readTimeout)

	if cfg.p2pMgr != nil {
		cfg.p2pMgr.SetSignalSender(func(out protocol.Message) error {
			return conn.WriteJSON(out)
		})
		defer func() {
			cfg.p2pMgr.SetSignalSender(nil)
			cfg.p2pMgr.CleanupHalfOpenPeers()
		}()
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	ts := time.Now().Unix()
	sig, err := auth.SignRegistration(cfg.privKey, cfg.bundleSHA, ts)
	if err != nil {
		return false, fmt.Errorf("%w: sign registration: %v", errPermanentServerError, err)
	}

	if err := conn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       cfg.hostID,
		BundleSHA256: cfg.bundleSHA,
		Mode:         cfg.mode,
		Timestamp:    ts,
		Signature:    sig,
	}); err != nil {
		return false, fmt.Errorf("send register message: %w", err)
	}

	for {
		var msg protocol.Message
		if err := conn.ReadJSON(&msg); err != nil {
			return registered, fmt.Errorf("signaling connection closed: %w", err)
		}

		switch msg.Type {
		case protocol.TypeUploadRequired:
			targetURL, err := resolveUploadURL(cfg.httpBase, msg.UploadURL)
			if err != nil {
				return registered, fmt.Errorf("%w: unsafe upload_url: %v", errPermanentServerError, err)
			}
			cfg.logger.Printf("server cache miss, uploading bundle to %s...", msg.UploadURL)
			if err := uploadBundle(ctx, targetURL, msg.UploadToken, cfg.zipBytes); err != nil {
				return registered, fmt.Errorf("upload bundle: %w", err)
			}
			cfg.logger.Println("bundle uploaded, awaiting registration confirmation...")

		case protocol.TypeRegistered:
			registered = true
			if cfg.mode == protocol.RoomModeStatic {
				cfg.logger.Printf("room %q published in static mode (bundle sha256=%s, no keepalive needed)", msg.RoomID, msg.BundleSHA256)
			} else {
				cfg.logger.Printf("room %q is now ONLINE (bundle sha256=%s)", msg.RoomID, msg.BundleSHA256)
			}
			if cfg.onRegistered != nil {
				cfg.onRegistered(msg.RoomID)
			}
			if cfg.oneShot {
				return true, nil
			}

		case protocol.TypeOffer:
			if cfg.p2pMgr != nil {
				if err := cfg.p2pMgr.HandleOffer(msg.ClientID, msg.SDP); err != nil {
					cfg.logger.Printf("handle offer from %s failed: %v", msg.ClientID, err)
				}
			}

		case protocol.TypeICECandidate:
			if cfg.p2pMgr != nil {
				if err := cfg.p2pMgr.HandleICECandidate(msg.ClientID, msg.Candidate); err != nil {
					cfg.logger.Printf("handle ice_candidate from %s failed: %v", msg.ClientID, err)
				}
			}

		case protocol.TypeClientDisconnected:
			if cfg.p2pMgr != nil {
				cfg.p2pMgr.HandleClientSignalDisconnected(msg.ClientID)
			}

		case protocol.TypeError:
			if msg.Code == protocol.ErrCodeHostNotBound || msg.Code == protocol.ErrCodeModeNotAllowed {
				return registered, fmt.Errorf("%w [%s]: %s", errPermanentServerError, msg.Code, msg.Message)
			}
			return registered, fmt.Errorf("server returned error [%s]: %s", msg.Code, msg.Message)
		}
	}
}

func deriveURLs(rawServer string) (wsBase, httpBase string, err error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawServer), "/"))
	if err != nil {
		return "", "", err
	}
	if u.Host == "" {
		return "", "", errors.New("missing server host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("server URL must not contain userinfo, query, or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		u.Scheme = "http"
		httpBase = u.String()
		u.Scheme = "ws"
		wsBase = u.String()
	case "https", "wss":
		u.Scheme = "https"
		httpBase = u.String()
		u.Scheme = "wss"
		wsBase = u.String()
	default:
		return "", "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return wsBase, httpBase, nil
}

func resolveUploadURL(httpBase, uploadPath string) (string, error) {
	if !strings.HasPrefix(uploadPath, "/") || strings.HasPrefix(uploadPath, "//") {
		return "", fmt.Errorf("upload_url %q must be a root-relative path", uploadPath)
	}
	base, err := url.Parse(httpBase)
	if err != nil || base.Host == "" {
		return "", fmt.Errorf("invalid http base %q", httpBase)
	}
	rel, err := url.Parse(uploadPath)
	if err != nil {
		return "", fmt.Errorf("invalid upload_url %q: %w", uploadPath, err)
	}
	if rel.Scheme != "" || rel.Host != "" || rel.User != nil {
		return "", fmt.Errorf("upload_url %q must not override origin", uploadPath)
	}
	resolved := base.ResolveReference(rel)
	if resolved.Scheme != base.Scheme || resolved.Host != base.Host || resolved.User != nil {
		return "", fmt.Errorf("resolved upload_url %q escapes server origin", resolved.String())
	}
	return resolved.String(), nil
}

func uploadBundle(ctx context.Context, uploadURL, token string, zipBytes []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(zipBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("X-Upload-Token", token)

	timeout := 60 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 {
			timeout = remaining
		}
	}

	uploadClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := uploadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
