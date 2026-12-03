package room

import (
	"errors"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/ws"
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
	mgr.ClaimRoom("demo", nil)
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

func TestRemoveClientDoesNotLeakAcrossReplacedRoomSession(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&key.PublicKey)

	mgr, err := NewManager(map[string]string{"demo": hostID})
	if err != nil {
		t.Fatal(err)
	}

	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	mgr.ActivateRoom("demo", hostID, sha, nil)

	sess, _, err := mgr.RegisterClient("demo", nil)
	if err != nil {
		t.Fatalf("RegisterClient failed: %v", err)
	}

	// Re-activate room (simulating host reconnect) which replaces the room session.
	newHostConn := &ws.Conn{}
	mgr.ActivateRoom("demo", hostID, sha, newHostConn)

	if hc := mgr.RemoveClient("demo", sess.ID, nil); hc != nil {
		t.Fatalf("expected nil hostConn when removing client from replaced session, got %v", hc)
	}
}

func TestDisconnectRevokesUploadTokenAndPreventsZombieActivation(t *testing.T) {
	key, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostID := auth.EncodeHostID(&key.PublicKey)

	mgr, err := NewManager(map[string]string{"demo": hostID})
	if err != nil {
		t.Fatal(err)
	}
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// Case 1: Host disconnects BEFORE upload token is consumed -> token must be revoked.
	hostConn1 := &ws.Conn{}
	mgr.ClaimRoom("demo", hostConn1)
	tok1 := mgr.IssueUploadToken("demo", hostID, sha, hostConn1, time.Minute)
	mgr.DeactivateRoom("demo", hostConn1)

	if _, err := mgr.ConsumeUploadToken(tok1); !errors.Is(err, ErrInvalidUploadToken) {
		t.Fatalf("expected upload token to be revoked on disconnect, got %v", err)
	}

	// Case 2: Host disconnects AFTER token is consumed (mid-upload) -> ActivateUploadedRoom must fail.
	hostConn2 := &ws.Conn{}
	mgr.ClaimRoom("demo", hostConn2)
	tok2 := mgr.IssueUploadToken("demo", hostID, sha, hostConn2, time.Minute)
	pending, err := mgr.ConsumeUploadToken(tok2)
	if err != nil {
		t.Fatalf("ConsumeUploadToken failed: %v", err)
	}
	mgr.DeactivateRoom("demo", hostConn2)

	if err := mgr.ActivateUploadedRoom(pending); !errors.Is(err, ErrHostDisconnected) {
		t.Fatalf("expected ErrHostDisconnected, got %v", err)
	}
	if _, err := mgr.GetBundleSHA("demo"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("room must remain offline, got %v", err)
	}

	// Case 3: Older slow upload finishes AFTER a newer host session activates -> must NOT overwrite newer session.
	shaOld := "1111111111111111111111111111111111111111111111111111111111111111"
	shaNew := "2222222222222222222222222222222222222222222222222222222222222222"
	oldHost := &ws.Conn{}
	newHost := &ws.Conn{}

	mgr.ClaimRoom("demo", oldHost)
	tokOld := mgr.IssueUploadToken("demo", hostID, shaOld, oldHost, time.Minute)
	pendingOld, err := mgr.ConsumeUploadToken(tokOld)
	if err != nil {
		t.Fatalf("ConsumeUploadToken(old) failed: %v", err)
	}

	// Newer session activates while oldHost is still uploading.
	mgr.ActivateRoom("demo", hostID, shaNew, newHost)

	if err := mgr.ActivateUploadedRoom(pendingOld); !errors.Is(err, ErrHostDisconnected) {
		t.Fatalf("expected stale upload activation to fail with ErrHostDisconnected, got %v", err)
	}
	gotSHA, err := mgr.GetBundleSHA("demo")
	if err != nil || gotSHA != shaNew {
		t.Fatalf("expected active bundle %s, got (%q, %v)", shaNew, gotSHA, err)
	}
}
