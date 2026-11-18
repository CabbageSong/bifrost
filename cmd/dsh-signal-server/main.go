package main

import (
	"errors"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/hub"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP and WebSocket listen address")
	staticDir := flag.String("static", "", "Optional local static directory override")
	flag.Parse()

	h := hub.NewHub(*staticDir)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("[dsh-webrtc-server] Pure Go Server listening on %s", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server exited: %v", err)
	}
}
