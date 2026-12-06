package room

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/p2p-web/p2p-web/internal/auth"
	"github.com/p2p-web/p2p-web/internal/protocol"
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
	if err := mgr.ActivateRoom("demo", hostID, sha, nil); err != nil {
		t.Fatalf("ActivateRoom failed: %v", err)
	}

	sess, _, err := mgr.RegisterClient("demo", nil)
	if err != nil {
		t.Fatalf("RegisterClient failed: %v", err)
	}

	// Re-activate room (simulating host reconnect) which replaces the room session.
	newHostConn := &ws.Conn{}
	if err := mgr.ActivateRoom("demo", hostID, sha, newHostConn); err != nil {
		t.Fatalf("ActivateRoom reconnect failed: %v", err)
	}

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
	if err := mgr.ActivateRoom("demo", hostID, shaNew, newHost); err != nil {
		t.Fatalf("ActivateRoom(new) failed: %v", err)
	}

	if err := mgr.ActivateUploadedRoom(pendingOld); !errors.Is(err, ErrHostDisconnected) {
		t.Fatalf("expected stale upload activation to fail with ErrHostDisconnected, got %v", err)
	}
	gotSHA, err := mgr.GetBundleSHA("demo")
	if err != nil || gotSHA != shaNew {
		t.Fatalf("expected active bundle %s, got (%q, %v)", shaNew, gotSHA, err)
	}
}

func TestDynamicBindUnbindAndPersistence(t *testing.T) {
	kFlex, _ := auth.GenerateKey()
	kLocal, _ := auth.GenerateKey()
	kP2P, _ := auth.GenerateKey()
	kRotated, _ := auth.GenerateKey()

	idFlex := auth.EncodeHostID(&kFlex.PublicKey)
	idLocal := auth.EncodeHostID(&kLocal.PublicKey)
	idP2P := auth.EncodeHostID(&kP2P.PublicKey)
	idRotated := auth.EncodeHostID(&kRotated.PublicKey)

	tmpDir := t.TempDir()
	bindingsFile := filepath.Join(tmpDir, "rooms_bindings.json")
	stateFile := filepath.Join(tmpDir, "static_rooms.json")

	mgr, err := NewManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetBindingsFile(bindingsFile)
	mgr.SetStateFile(stateFile)

	// Empty manager starts with zero rooms.
	if loaded, err := mgr.LoadBindings(); err != nil || loaded != 0 {
		t.Fatalf("initial LoadBindings = (%d, %v), want (0, nil)", loaded, err)
	}

	// Invalid room_id, host_id, mode rejected.
	if err := mgr.BindRoom("-bad", idFlex, ""); !errors.Is(err, ErrInvalidRoomID) {
		t.Fatalf("expected ErrInvalidRoomID, got %v", err)
	}
	if err := mgr.BindRoom("ok", "badhex", ""); !errors.Is(err, auth.ErrInvalidHostID) {
		t.Fatalf("expected ErrInvalidHostID, got %v", err)
	}
	if err := mgr.BindRoom("ok", idFlex, "bogus"); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("expected ErrInvalidMode, got %v", err)
	}

	// Dynamically bind three rooms with distinct modes.
	if err := mgr.BindRoom("Legacy", idFlex, ""); err != nil {
		t.Fatalf("BindRoom legacy failed: %v", err)
	}
	if err := mgr.BindRoom("local", idLocal, protocol.RoomModeStatic); err != nil {
		t.Fatalf("BindRoom local failed: %v", err)
	}
	if err := mgr.BindRoom("p2p", idP2P, protocol.RoomModeP2P); err != nil {
		t.Fatalf("BindRoom p2p failed: %v", err)
	}

	// Host conflict across distinct rooms must fail.
	if err := mgr.BindRoom("other", idLocal, ""); !errors.Is(err, ErrHostConflict) {
		t.Fatalf("expected ErrHostConflict, got %v", err)
	}

	if !mgr.CanRegisterMode("legacy", protocol.RoomModeP2P) || !mgr.CanRegisterMode("legacy", protocol.RoomModeStatic) {
		t.Fatal("flexible room should allow both p2p and static")
	}
	if !mgr.CanRegisterMode("local", protocol.RoomModeStatic) || mgr.CanRegisterMode("local", protocol.RoomModeP2P) {
		t.Fatal("static room should allow only static mode")
	}
	if !mgr.CanRegisterMode("p2p", protocol.RoomModeP2P) || mgr.CanRegisterMode("p2p", protocol.RoomModeStatic) {
		t.Fatal("p2p room should allow only p2p mode")
	}

	shaLocal := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := mgr.PublishStaticRoom("local", idLocal, shaLocal); err != nil {
		t.Fatalf("PublishStaticRoom failed: %v", err)
	}
	if err := mgr.PublishStaticRoom("p2p", idP2P, shaLocal); !errors.Is(err, ErrModeNotAllowed) {
		t.Fatalf("expected ErrModeNotAllowed publishing static to p2p room, got %v", err)
	}

	gotSHA, isP2P, err := mgr.ResolveStaticTarget("local")
	if err != nil || gotSHA != shaLocal || isP2P {
		t.Fatalf("ResolveStaticTarget(local) = (%q, %v, %v)", gotSHA, isP2P, err)
	}
	if _, _, err := mgr.RegisterClient("local", nil); !errors.Is(err, ErrP2PDisabled) {
		t.Fatalf("expected ErrP2PDisabled for published static room, got %v", err)
	}
	if !mgr.IsBundleActive(shaLocal) {
		t.Fatal("expected static room bundle to be pinned against GC")
	}

	listed := mgr.ListRooms()
	if len(listed) != 3 || listed[0].RoomID != "legacy" || listed[1].RoomID != "local" || listed[2].RoomID != "p2p" {
		t.Fatalf("unexpected ListRooms order/count: %+v", listed)
	}
	if listed[1].Status != "static" || listed[1].BundleSHA256 != shaLocal || listed[0].Status != "offline" {
		t.Fatalf("unexpected ListRooms status details: %+v", listed)
	}

	// Reload both dynamic bindings and persisted static rooms into a fresh Manager.
	mgr2, err := NewManager(nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr2.SetBindingsFile(bindingsFile)
	mgr2.SetStateFile(stateFile)

	loaded, err := mgr2.LoadBindings()
	if err != nil || loaded != 3 {
		t.Fatalf("LoadBindings = (%d, %v), want (3, nil)", loaded, err)
	}
	restored, err := mgr2.LoadStaticState(func(sha string) bool { return sha == shaLocal })
	if err != nil || restored != 1 {
		t.Fatalf("LoadStaticState = (%d, %v), want (1, nil)", restored, err)
	}
	if sha2, _, err := mgr2.ResolveStaticTarget("local"); err != nil || sha2 != shaLocal {
		t.Fatalf("reloaded static target mismatch: (%q, %v)", sha2, err)
	}

	// Rotating host_id for "local" evicts old static state and frees old host_id.
	if err := mgr2.BindRoom("local", idRotated, protocol.RoomModeStatic); err != nil {
		t.Fatalf("BindRoom rotate failed: %v", err)
	}
	if _, err := mgr2.LookupRoomByHostID(idLocal); !errors.Is(err, ErrHostNotBound) {
		t.Fatalf("expected old host_id to be unbound after rotation, got %v", err)
	}
	if r, err := mgr2.LookupRoomByHostID(idRotated); err != nil || r != "local" {
		t.Fatalf("expected new host_id bound to local, got (%q, %v)", r, err)
	}
	if _, _, err := mgr2.ResolveStaticTarget("local"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected old static bundle evicted after host rotation, got %v", err)
	}

	// Unbind removes room and frees its host_id.
	if err := mgr2.UnbindRoom("local"); err != nil {
		t.Fatalf("UnbindRoom failed: %v", err)
	}
	if _, _, err := mgr2.ResolveStaticTarget("local"); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("expected ErrRoomNotFound after unbind, got %v", err)
	}
	if _, err := mgr2.LookupRoomByHostID(idRotated); !errors.Is(err, ErrHostNotBound) {
		t.Fatalf("expected host unbound after UnbindRoom, got %v", err)
	}
	if err := mgr2.UnbindRoom("local"); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("expected ErrRoomNotFound on second unbind, got %v", err)
	}

	// If a flexible room publishes static and later switches to live P2P, host disconnect takes it offline cleanly.
	if err := mgr2.PublishStaticRoom("legacy", idFlex, shaLocal); err != nil {
		t.Fatal(err)
	}
	p2pConn := &ws.Conn{}
	if err := mgr2.ActivateRoom("legacy", idFlex, shaLocal, p2pConn); err != nil {
		t.Fatal(err)
	}
	mgr2.DeactivateRoom("legacy", p2pConn)
	if _, err := mgr2.GetBundleSHA("legacy"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected legacy room offline after P2P disconnect, got %v", err)
	}

	// State file containing missing host_id for a host-bound room must NOT be restored.
	corruptStateFile := filepath.Join(t.TempDir(), "corrupt_state.json")
	_ = os.WriteFile(corruptStateFile, []byte(`{"legacy":{"room_id":"legacy","host_id":"","bundle_sha256":"`+shaLocal+`"}}`), 0o644)
	mgr3, _ := NewManager(nil)
	mgr3.SetBindingsFile(bindingsFile)
	_, _ = mgr3.LoadBindings()
	mgr3.SetStateFile(corruptStateFile)
	if n, err := mgr3.LoadStaticState(func(string) bool { return true }); err != nil || n != 0 {
		t.Fatalf("expected 0 restored rooms when host_id is empty, got (%d, %v)", n, err)
	}

	// If persisting bindings fails (e.g. parent path is a file), BindRoom and UnbindRoom must roll back cleanly.
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o644)
	mgr3.SetBindingsFile(filepath.Join(blockingFile, "bindings.json"))
	if err := mgr3.BindRoom("rollback-test", idLocal, protocol.RoomModeStatic); err == nil {
		t.Fatal("expected error when persisting bindings into file path")
	}
	if mgr3.IsBoundRoom("rollback-test") {
		t.Fatal("expected BindRoom rollback to remove rollback-test")
	}
	if err := mgr3.UnbindRoom("legacy"); err == nil {
		t.Fatal("expected error when persisting UnbindRoom into file path")
	}
	if !mgr3.IsBoundRoom("legacy") {
		t.Fatal("expected UnbindRoom rollback to keep legacy bound")
	}
}
