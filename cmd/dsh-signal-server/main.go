package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/hub"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOrDefault("DSH_ADDR", ":8080"), "HTTP/HTTPS and WS/WSS listen address (e.g. :443 or :8080)")
	staticDir := flag.String("static", envOrDefault("DSH_STATIC_DIR", ""), "Optional local static directory override")
	cacheDir := flag.String("cache-dir", envOrDefault("DSH_CACHE_DIR", "/tmp/dsh_cache"), "Directory to persist immutable static assets across restarts")
	tlsCert := flag.String("tls-cert", envOrDefault("DSH_TLS_CERT", ""), "Path to TLS PEM certificate chain (fullchain.pem) for HTTPS + WSS")
	tlsKey := flag.String("tls-key", envOrDefault("DSH_TLS_KEY", ""), "Path to TLS PEM private key (privkey.pem) for HTTPS + WSS")
	flag.Parse()

	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatalf("[dsh-webrtc-server] Both -tls-cert and -tls-key must be provided together")
	}

	h := hub.NewHub(*staticDir, *cacheDir)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// 若指定了证书与私钥，则在同一个端口上同时启用 HTTPS 与 WSS (TLS 1.2+)
	if *tlsCert != "" && *tlsKey != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("[dsh-webrtc-server] Failed to load TLS key pair: %v", err)
		}
		srv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		log.Printf("[dsh-webrtc-server] Pure Go TLS Server (HTTPS + WSS) listening on %s", *addr)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("TLS server exited: %v", err)
		}
		return
	}

	log.Printf("[dsh-webrtc-server] Pure Go Plain Server (HTTP + WS) listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server exited: %v", err)
	}
}
