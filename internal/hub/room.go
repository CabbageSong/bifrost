package hub

import (
	"encoding/json"
	"sync"

	"github.com/deepseek-ai/dsh-webrtc-server/internal/ws"
)

// SignalEnvelope represents a signaling or static-asset proxy message between Client, Server, and Host.
// The Server never inspects or stores user authentication tokens (#token=xxx stays in the browser).
type SignalEnvelope struct {
	Type           string          `json:"type"`
	RoomID         string          `json:"roomId,omitempty"`
	ClientID       string          `json:"clientId,omitempty"`
	FromClientID   string          `json:"fromClientId,omitempty"`
	TargetClientID string          `json:"targetClientId,omitempty"`
	ReqID          string          `json:"reqId,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	Code           string          `json:"code,omitempty"`
	Message        string          `json:"message,omitempty"`
}

// StaticAssetResponse is returned by a Host when the Go Server pulls an uncached public UI file.
type StaticAssetResponse struct {
	Status      int    `json:"status"`
	ContentType string `json:"contentType"`
	Cache       string `json:"cache"`
	BodyBase64  string `json:"bodyBase64"`
}

// CachedAsset holds an immutable UI bundle or index shell in memory on the Go Server.
type CachedAsset struct {
	Status      int
	ContentType string
	Cache       string
	Body        []byte
}

// Room tracks one registered Host, its N signaling Clients, its entry indexHTML, and its room-scoped asset cache.
type Room struct {
	ID         string
	mu         sync.RWMutex
	host       *ws.Conn
	clients    map[string]*ws.Conn
	indexHTML  []byte
	assetCache sync.Map // map[string]*CachedAsset (room-scoped asset cache)
}
