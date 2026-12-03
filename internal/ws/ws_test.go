package ws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebSocketRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r)
		if err != nil {
			t.Errorf("Upgrade failed: %v", err)
			return
		}
		defer conn.Close()

		var in map[string]string
		if err := conn.ReadJSON(&in); err != nil {
			t.Errorf("server ReadJSON failed: %v", err)
			return
		}
		if err := conn.WriteJSON(map[string]string{"echo": in["msg"]}); err != nil {
			t.Errorf("server WriteJSON failed: %v", err)
			return
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, err := Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	largeMsg := strings.Repeat("hello-p2p-web-", 200)
	if err := conn.WriteJSON(map[string]string{"msg": largeMsg}); err != nil {
		t.Fatalf("client WriteJSON failed: %v", err)
	}

	var out map[string]string
	if err := conn.ReadJSON(&out); err != nil {
		t.Fatalf("client ReadJSON failed: %v", err)
	}
	if out["echo"] != largeMsg {
		t.Fatalf("echo mismatch: got len %d, want len %d", len(out["echo"]), len(largeMsg))
	}
}
