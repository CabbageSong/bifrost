package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/protocol"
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
	case "run":
		runHost(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  host keygen -out ./host.key\n")
	fmt.Fprintf(os.Stderr, "  host run -key ./host.key -server http://127.0.0.1:8080 -web-dir ./examples/hello-web\n")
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

	hostID := auth.EncodeHostID(&key.PublicKey)
	fmt.Printf("Private key saved to: %s\n", *outPath)
	fmt.Printf("Host ID (bind this to your room_id on Server):\n%s\n", hostID)
}

func runHost(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	keyPath := fs.String("key", "./host.key", "path to P-256 private key PEM")
	serverURL := fs.String("server", "http://127.0.0.1:8080", "base URL of signaling server (http:// or https://)")
	webDir := fs.String("web-dir", "./examples/hello-web", "directory containing static frontend files (must include index.html)")
	_ = fs.Parse(args)

	logger := log.New(os.Stdout, "[host] ", log.LstdFlags)

	privKey, err := auth.LoadPrivateKeyPEM(*keyPath)
	if err != nil {
		logger.Fatalf("load private key failed: %v", err)
	}
	hostID := auth.EncodeHostID(&privKey.PublicKey)

	zipBytes, bundleSHA, err := bundle.PackDir(*webDir)
	if err != nil {
		logger.Fatalf("pack web dir %q failed: %v", *webDir, err)
	}
	logger.Printf("packed %q: %d bytes, sha256=%s", *webDir, len(zipBytes), bundleSHA)

	wsURL, httpBase, err := deriveURLs(*serverURL)
	if err != nil {
		logger.Fatalf("invalid server URL %q: %v", *serverURL, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	conn, err := ws.Dial(ctx, wsURL+server.PathHostRegister, nil)
	if err != nil {
		logger.Fatalf("connect to server failed: %v", err)
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	ts := time.Now().Unix()
	sig, err := auth.SignRegistration(privKey, bundleSHA, ts)
	if err != nil {
		logger.Fatalf("sign registration failed: %v", err)
	}

	if err := conn.WriteJSON(protocol.Message{
		Type:         protocol.TypeRegister,
		HostID:       hostID,
		BundleSHA256: bundleSHA,
		Timestamp:    ts,
		Signature:    sig,
	}); err != nil {
		logger.Fatalf("send register message failed: %v", err)
	}

	for {
		var msg protocol.Message
		if err := conn.ReadJSON(&msg); err != nil {
			if ctx.Err() != nil {
				logger.Println("host stopped")
				return
			}
			logger.Fatalf("signaling connection closed: %v", err)
		}

		switch msg.Type {
		case protocol.TypeUploadRequired:
			logger.Printf("server cache miss, uploading bundle to %s...", msg.UploadURL)
			if err := uploadBundle(ctx, httpBase+msg.UploadURL, msg.UploadToken, zipBytes); err != nil {
				logger.Fatalf("upload bundle failed: %v", err)
			}
			logger.Println("bundle uploaded, awaiting registration confirmation...")

		case protocol.TypeRegistered:
			logger.Printf("room %q is now ONLINE (bundle sha256=%s)", msg.RoomID, msg.BundleSHA256)

		case protocol.TypeOffer, protocol.TypeICECandidate, protocol.TypeClientDisconnected:
			// Phase 2 will attach WebRTC PeerConnection handling here.
			logger.Printf("received signaling event type=%s client_id=%s", msg.Type, msg.ClientID)

		case protocol.TypeError:
			logger.Fatalf("server returned error [%s]: %s", msg.Code, msg.Message)
		}
	}
}

func deriveURLs(rawServer string) (wsBase, httpBase string, err error) {
	u, err := url.Parse(strings.TrimRight(rawServer, "/"))
	if err != nil {
		return "", "", err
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

func uploadBundle(ctx context.Context, uploadURL, token string, zipBytes []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(zipBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("X-Upload-Token", token)

	resp, err := http.DefaultClient.Do(req)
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
