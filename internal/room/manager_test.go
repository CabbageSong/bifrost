package room

import (
	"errors"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
)

func TestManagerBindingsAndTokens(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&key.PublicKey)

	mgr, err := NewManager(map[string]string{
		"demo": hostID,
	})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	roomID, err := mgr.LookupRoomByHostID(hostID)
	if err != nil || roomID != "demo" {
		t.Fatalf("LookupRoomByHostID got (%q, %v), want (demo, nil)", roomID, err)
	}

	if _, err := mgr.GetBundleSHA("demo"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected ErrRoomOffline, got %v", err)
	}
	if _, err := mgr.GetBundleSHA("unknown"); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("expected ErrRoomNotFound, got %v", err)
	}

	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	tok := mgr.IssueUploadToken("demo", hostID, sha, nil, time.Minute)
	pending, err := mgr.ConsumeUploadToken(tok)
	if err != nil {
		t.Fatalf("ConsumeUploadToken failed: %v", err)
	}
	if pending.RoomID != "demo" || pending.BundleSHA256 != sha {
		t.Fatalf("unexpected pending upload: %+v", pending)
	}

	// Second consume must fail (one-time token).
	if _, err := mgr.ConsumeUploadToken(tok); !errors.Is(err, ErrInvalidUploadToken) {
		t.Fatalf("expected ErrInvalidUploadToken on replay, got %v", err)
	}
}
