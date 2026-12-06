package protocol

import "encoding/json"

const (
	TypeRegister           = "register"
	TypeUploadRequired     = "upload_required"
	TypeRegistered         = "registered"
	TypeReady              = "ready"
	TypeOffer              = "offer"
	TypeAnswer             = "answer"
	TypeICECandidate       = "ice_candidate"
	TypeClientDisconnected = "client_disconnected"
	TypeError              = "error"
)

const (
	RoomModeP2P    = "p2p"
	RoomModeStatic = "static"
)

const (
	ErrCodeInvalidMessage   = "INVALID_MESSAGE"
	ErrCodeInvalidSignature = "INVALID_SIGNATURE"
	ErrCodeTimestampExpired = "TIMESTAMP_EXPIRED"
	ErrCodeReplayDetected   = "REPLAY_DETECTED"
	ErrCodeHostNotBound     = "HOST_NOT_BOUND"
	ErrCodeHostConflict     = "HOST_CONFLICT"
	ErrCodeModeNotAllowed   = "MODE_NOT_ALLOWED"
	ErrCodeRoomOffline      = "ROOM_OFFLINE"
	ErrCodeRoomNotFound     = "ROOM_NOT_FOUND"
	ErrCodeRoomFull         = "ROOM_FULL"
	ErrCodeP2PDisabled      = "P2P_DISABLED"
	ErrCodeUploadFailed     = "UPLOAD_FAILED"
)

// ICEServer matches the browser RTCIceServer JSON shape.
type ICEServer struct {
	URLs []string `json:"urls"`
}

// Message is the JSON envelope exchanged over WebSocket for registration and signaling.
type Message struct {
	Type string `json:"type"`

	// Host registration fields
	HostID       string `json:"host_id,omitempty"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
	Timestamp    int64  `json:"timestamp,omitempty"`
	Signature    string `json:"signature,omitempty"`
	Mode         string `json:"mode,omitempty"`

	// Server upload / registered responses
	UploadToken string `json:"upload_token,omitempty"`
	UploadURL   string `json:"upload_url,omitempty"`
	RoomID      string `json:"room_id,omitempty"`

	// Client ready & signaling relay fields
	ClientID   string          `json:"client_id,omitempty"`
	ICEServers []ICEServer     `json:"ice_servers,omitempty"`
	SDP        string          `json:"sdp,omitempty"`
	Candidate  json.RawMessage `json:"candidate,omitempty"`

	// Error fields
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// AdminBindRequest is the admin-signed HTTP payload to dynamically bind or update a room.
type AdminBindRequest struct {
	RoomID    string `json:"room_id"`
	HostID    string `json:"host_id"`
	Mode      string `json:"mode,omitempty"`
	Timestamp int64  `json:"timestamp"`
	Signature string `json:"signature"`
}

// AdminUnbindRequest is the admin-signed HTTP payload to remove a room binding.
type AdminUnbindRequest struct {
	RoomID    string `json:"room_id"`
	Timestamp int64  `json:"timestamp"`
	Signature string `json:"signature"`
}

// AdminListRequest is the admin-signed HTTP payload to list dynamically bound rooms.
type AdminListRequest struct {
	Timestamp int64  `json:"timestamp"`
	Signature string `json:"signature"`
}

// AdminRoomInfo describes a bound room returned to an authenticated admin.
type AdminRoomInfo struct {
	RoomID       string `json:"room_id"`
	HostID       string `json:"host_id"`
	Mode         string `json:"mode,omitempty"`
	Status       string `json:"status"` // "online", "static", or "offline"
	Clients      int    `json:"clients,omitempty"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
	UpdatedAt    int64  `json:"updated_at,omitempty"`
}

// AdminListResponse is returned by POST /_p2p/admin/rooms/list.
type AdminListResponse struct {
	Rooms []AdminRoomInfo `json:"rooms"`
}

// AdminRoomResponse is returned after a successful admin room mutation.
type AdminRoomResponse struct {
	Status string `json:"status"`
	RoomID string `json:"room_id"`
	HostID string `json:"host_id,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

// AdminErrorResponse is returned when an admin HTTP endpoint rejects a request.
type AdminErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
