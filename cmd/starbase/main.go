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

func envOrDefault(keys []string, fallback string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOrDefault([]string{"STARBASE_ADDR", "DSH_ADDR"}, ":8080"), "HTTP/HTTPS and WS/WSS listen address (e.g. :443 or :8080)")
	staticDir := flag.String("static", envOrDefault([]string{"STARBASE_STATIC_DIR", "DSH_STATIC_DIR"}, ""), "Optional local static directory override")
	cacheDir := flag.String("cache-dir", envOrDefault([]string{"STARBASE_CACHE_DIR", "DSH_CACHE_DIR"}, "/tmp/starbase_cache"), "Directory to persist immutable static assets across restarts")
	dataDir := flag.String("data-dir", envOrDefault([]string{"STARBASE_DATA_DIR", "DSH_DATA_DIR"}, "/tmp/starbase_data"), "Directory to persist admin credentials and device registry")
	adminPath := flag.String("admin-path", envOrDefault([]string{"STARBASE_ADMIN_PATH", "DSH_ADMIN_PATH"}, "/qwe"), "Admin web panel URI path (default /qwe)")
	baseDomain := flag.String("base-domain", envOrDefault([]string{"STARBASE_BASE_DOMAIN", "DSH_BASE_DOMAIN"}, ""), "Optional base domain for subdomain room routing (e.g. phenix.my)")
	tlsCert := flag.String("tls-cert", envOrDefault([]string{"STARBASE_TLS_CERT", "DSH_TLS_CERT"}, ""), "Path to TLS PEM certificate chain (fullchain.pem) for HTTPS + WSS")
	tlsKey := flag.String("tls-key", envOrDefault([]string{"STARBASE_TLS_KEY", "DSH_TLS_KEY"}, ""), "Path to TLS PEM private key (privkey.pem) for HTTPS + WSS")
	flag.Parse()

	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatalf("[starbase] Both -tls-cert and -tls-key must be provided together")
	}

	h := hub.NewHub(*staticDir, *cacheDir, *dataDir)
	h.SetAdminPath(*adminPath)
	h.SetBaseDomain(*baseDomain)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// 若指定了证书与私钥，则在同一个端口上同时启用 HTTPS 与 WSS (TLS 1.2+)
	if *tlsCert != "" && *tlsKey != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("[starbase] Failed to load TLS key pair: %v", err)
		}
		srv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		log.Printf("[starbase] Pure Go TLS Gateway Server (HTTPS + WSS) listening on %s", *addr)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[starbase] TLS server exited: %v", err)
		}
		return
	}

	log.Printf("[starbase] Pure Go Plain Gateway Server (HTTP + WS) listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[starbase] Server exited: %v", err)
	}
}
