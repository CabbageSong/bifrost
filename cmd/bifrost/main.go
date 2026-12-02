package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/CabbageSong/bifrost/internal/hub"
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
	addr := flag.String("addr", envOrDefault([]string{"BIFROST_ADDR"}, ":10000"), "HTTP/HTTPS and WS/WSS listen address (e.g. :443 or :10000)")
	staticDir := flag.String("static", envOrDefault([]string{"BIFROST_STATIC_DIR"}, ""), "Optional local static directory override")
	cacheDir := flag.String("cache-dir", envOrDefault([]string{"BIFROST_CACHE_DIR"}, "/tmp/bifrost_cache"), "Directory to persist immutable static assets across restarts")
	dataDir := flag.String("data-dir", envOrDefault([]string{"BIFROST_DATA_DIR"}, "/tmp/bifrost_data"), "Directory to persist admin credentials and device registry")
	adminPath := flag.String("admin-path", envOrDefault([]string{"BIFROST_ADMIN_PATH"}, "/qwe"), "Admin web panel URI path (default /qwe)")
	baseDomain := flag.String("base-domain", envOrDefault([]string{"BIFROST_BASE_DOMAIN"}, ""), "Optional base domain for subdomain room routing (e.g. example.com)")
	tlsCert := flag.String("tls-cert", envOrDefault([]string{"BIFROST_TLS_CERT"}, ""), "Path to TLS PEM certificate chain (fullchain.pem) for HTTPS + WSS")
	tlsKey := flag.String("tls-key", envOrDefault([]string{"BIFROST_TLS_KEY"}, ""), "Path to TLS PEM private key (privkey.pem) for HTTPS + WSS")
	flag.Parse()

	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatalf("[bifrost] Both -tls-cert and -tls-key must be provided together")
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
			log.Fatalf("[bifrost] Failed to load TLS key pair: %v", err)
		}
		srv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		log.Printf("[bifrost] Pure Go TLS Gateway Server (HTTPS + WSS) listening on %s", *addr)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[bifrost] TLS server exited: %v", err)
		}
		return
	}

	log.Printf("[bifrost] Pure Go Plain Gateway Server (HTTP + WS) listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[bifrost] Server exited: %v", err)
	}
}
