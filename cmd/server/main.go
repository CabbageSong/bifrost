package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/p2p-web/p2p-web/internal/bundle"
	"github.com/p2p-web/p2p-web/internal/p2p"
	"github.com/p2p-web/p2p-web/internal/protocol"
	"github.com/p2p-web/p2p-web/internal/room"
	"github.com/p2p-web/p2p-web/internal/server"
)

func main() {
	var (
		listenAddr   = flag.String("listen", ":8080", "HTTP/HTTPS listen address")
		baseDomain   = flag.String("base-domain", "example.com", "base wildcard domain (without leading dot)")
		roomsFile    = flag.String("rooms", "./rooms.json", "path to JSON file mapping room_id -> host_id")
		cacheDir     = flag.String("cache-dir", "./data/bundles", "directory for SHA-256 static bundle cache")
		cacheMaxMB   = flag.Int64("cache-max-mb", 2048, "max bundle cache disk usage in MiB before LRU GC (0 to disable)")
		rateLimit    = flag.Float64("rate-limit", 20, "per-IP signaling/upload rate limit in requests/sec (<=0 to disable)")
		rateBurst    = flag.Int("rate-burst", 60, "per-IP signaling/upload burst size")
		trustProxy   = flag.Bool("trust-proxy", false, "trust X-Forwarded-For / X-Real-IP headers from reverse proxy")
		metricsToken = flag.String("metrics-token", "", "optional Bearer token required for GET /_p2p/metrics")
		stunList     = flag.String("stun", "stun:stun.l.google.com:19302", "comma-separated STUN server URLs")
		tlsCert      = flag.String("tls-cert", "", "optional TLS certificate PEM path (wildcard cert)")
		tlsKey       = flag.String("tls-key", "", "optional TLS private key PEM path")
	)
	flag.Parse()

	logger := log.New(os.Stdout, "[server] ", log.LstdFlags)

	rooms, err := room.LoadManagerFromFile(*roomsFile)
	if err != nil {
		logger.Fatalf("failed to load rooms config %q: %v", *roomsFile, err)
	}

	store, err := bundle.NewStore(*cacheDir)
	if err != nil {
		logger.Fatalf("failed to initialize bundle cache %q: %v", *cacheDir, err)
	}

	var iceServers []protocol.ICEServer
	for _, raw := range strings.Split(*stunList, ",") {
		u := strings.TrimSpace(raw)
		if u != "" {
			if err := p2p.ValidateICEURL(u); err != nil {
				logger.Fatalf("invalid -stun URL %q: %v", u, err)
			}
			iceServers = append(iceServers, protocol.ICEServer{URLs: []string{u}})
		}
	}

	var cacheMaxBytes int64
	if *cacheMaxMB > 0 {
		cacheMaxBytes = *cacheMaxMB << 20
	}

	handler := server.New(server.Config{
		BaseDomain:        *baseDomain,
		ICEServers:        iceServers,
		SignalRatePerSec:  *rateLimit,
		SignalBurst:       *rateBurst,
		DisableRateLimit:  *rateLimit <= 0,
		TrustProxyHeaders: *trustProxy,
		CacheMaxBytes:     cacheMaxBytes,
		MetricsToken:      *metricsToken,
		Logger:            logger,
	}, rooms, store)

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		logger.Println("shutting down server...")
		_ = handler.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if (*tlsCert == "") != (*tlsKey == "") {
		logger.Fatalf("both -tls-cert and -tls-key must be provided together")
	}

	logger.Printf("listening on %s (base-domain=%s, cache=%s)", *listenAddr, *baseDomain, *cacheDir)
	if *tlsCert != "" && *tlsKey != "" {
		err = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = httpSrv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		logger.Fatalf("server error: %v", err)
	}
}
