package protocol

import (
	"encoding/json"
	"testing"
)

func TestMessageJSONRoundTrip(t *testing.T) {
	orig := Message{
		Type:       TypeICECandidate,
		ClientID:   "c_12345678",
		Mode:       RoomModeStatic,
		ICEServers: []ICEServer{{URLs: []string{"stun:stun.l.google.com:19302"}}},
		Candidate:  json.RawMessage(`{"candidate":"candidate:1 1 UDP 2122252543 192.0.2.1 54321 typ host"}`),
	}

	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	var decoded Message
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if decoded.Type != orig.Type || decoded.ClientID != orig.ClientID || decoded.Mode != orig.Mode {
		t.Fatalf("decoded mismatch: %+v vs %+v", decoded, orig)
	}
	if len(decoded.ICEServers) != 1 || decoded.ICEServers[0].URLs[0] != "stun:stun.l.google.com:19302" {
		t.Fatalf("unexpected ice_servers: %+v", decoded.ICEServers)
	}
	if string(decoded.Candidate) != string(orig.Candidate) {
		t.Fatalf("candidate raw json mismatch: %s", string(decoded.Candidate))
	}

	bindReq := AdminBindRequest{
		RoomID:    "demo",
		HostID:    "02" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Mode:      RoomModeStatic,
		Timestamp: 1733200000,
		Signature: "sig123",
	}
	bindRaw, err := json.Marshal(bindReq)
	if err != nil {
		t.Fatalf("Marshal AdminBindRequest failed: %v", err)
	}
	var bindDecoded AdminBindRequest
	if err := json.Unmarshal(bindRaw, &bindDecoded); err != nil {
		t.Fatalf("Unmarshal AdminBindRequest failed: %v", err)
	}
	if bindDecoded != bindReq {
		t.Fatalf("AdminBindRequest round-trip mismatch: %+v vs %+v", bindDecoded, bindReq)
	}
}
