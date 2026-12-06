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

func TestStaticRoomModePersistenceAndStaticDir(t *testing.T) {
	kLegacy, _ := auth.GenerateKey()
	kLocal, _ := auth.GenerateKey()
	kP2P, _ := auth.GenerateKey()

	idLegacy := auth.EncodeHostID(&kLegacy.PublicKey)
	idLocal := auth.EncodeHostID(&kLocal.PublicKey)
	idP2P := auth.EncodeHostID(&kP2P.PublicKey)

	docsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(docsDir, "index.html"), []byte("<h1>Docs</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}

	roomsFile := filepath.Join(t.TempDir(), "rooms.json")
	cfgJSON := `{
  "legacy": "` + idLegacy + `",
  "local": {"host_id": "` + idLocal + `", "mode": "static"},
  "p2p": {"host_id": "` + idP2P + `", "mode": "p2p"},
  "docs": {"static_dir": ` + func() string { return `"` + filepath.ToSlash(docsDir) + `"` }() + `}
}`
	if err := os.WriteFile(roomsFile, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr, err := LoadManagerFromFile(roomsFile)
	if err != nil {
		t.Fatalf("LoadManagerFromFile failed: %v", err)
	}

	if !mgr.CanRegisterMode("legacy", protocol.RoomModeP2P) || !mgr.CanRegisterMode("legacy", protocol.RoomModeStatic) {
		t.Fatal("legacy room without mode constraint should allow both p2p and static")
	}
	if !mgr.CanRegisterMode("local", protocol.RoomModeStatic) || mgr.CanRegisterMode("local", protocol.RoomModeP2P) {
		t.Fatal("static room should allow only static mode")
	}
	if !mgr.CanRegisterMode("p2p", protocol.RoomModeP2P) || mgr.CanRegisterMode("p2p", protocol.RoomModeStatic) {
		t.Fatal("p2p room should allow only p2p mode")
	}
	if mgr.CanRegisterMode("docs", protocol.RoomModeStatic) || mgr.CanRegisterMode("docs", protocol.RoomModeP2P) {
		t.Fatal("static_dir room should disallow remote host registration")
	}

	stateFile := filepath.Join(t.TempDir(), "state", "static_rooms.json")
	mgr.SetStateFile(stateFile)

	shaLocal := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := mgr.PublishStaticRoom("local", idLocal, shaLocal); err != nil {
		t.Fatalf("PublishStaticRoom failed: %v", err)
	}
	if err := mgr.PublishStaticRoom("p2p", idP2P, shaLocal); !errors.Is(err, ErrModeNotAllowed) {
		t.Fatalf("expected ErrModeNotAllowed publishing static to p2p room, got %v", err)
	}

	gotSHA, gotDir, isP2P, err := mgr.ResolveStaticTarget("local")
	if err != nil || gotSHA != shaLocal || gotDir != "" || isP2P {
		t.Fatalf("ResolveStaticTarget(local) = (%q, %q, %v, %v)", gotSHA, gotDir, isP2P, err)
	}
	if _, _, err := mgr.RegisterClient("local", nil); !errors.Is(err, ErrP2PDisabled) {
		t.Fatalf("expected ErrP2PDisabled for published static room, got %v", err)
	}
	if !mgr.IsBundleActive(shaLocal) {
		t.Fatal("expected static room bundle to be pinned against GC")
	}

	gotSHA, gotDir, isP2P, err = mgr.ResolveStaticTarget("docs")
	if err != nil || gotSHA != "" || gotDir == "" || isP2P {
		t.Fatalf("ResolveStaticTarget(docs) = (%q, %q, %v, %v)", gotSHA, gotDir, isP2P, err)
	}
	if _, _, err := mgr.RegisterClient("docs", nil); !errors.Is(err, ErrP2PDisabled) {
		t.Fatalf("expected ErrP2PDisabled for static_dir room, got %v", err)
	}

	bound, online, staticCnt, clients := mgr.Stats()
	if bound != 4 || online != 0 || staticCnt != 2 || clients != 0 {
		t.Fatalf("Stats = (%d, %d, %d, %d), want (4, 0, 2, 0)", bound, online, staticCnt, clients)
	}

	// Reload persisted static room state into a fresh Manager.
	mgr2, err := LoadManagerFromFile(roomsFile)
	if err != nil {
		t.Fatal(err)
	}
	mgr2.SetStateFile(stateFile)
	restored, err := mgr2.LoadStaticState(func(sha string) bool { return sha == shaLocal })
	if err != nil || restored != 1 {
		t.Fatalf("LoadStaticState = (%d, %v), want (1, nil)", restored, err)
	}
	if sha2, _, _, err := mgr2.ResolveStaticTarget("local"); err != nil || sha2 != shaLocal {
		t.Fatalf("reloaded static target mismatch: (%q, %v)", sha2, err)
	}

	// If a flexible room publishes static and later switches to live P2P, host disconnect takes it offline cleanly.
	if err := mgr2.PublishStaticRoom("legacy", idLegacy, shaLocal); err != nil {
		t.Fatal(err)
	}
	p2pConn := &ws.Conn{}
	mgr2.ActivateRoom("legacy", idLegacy, shaLocal, p2pConn)
	mgr2.DeactivateRoom("legacy", p2pConn)
	if _, err := mgr2.GetBundleSHA("legacy"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected legacy room offline after P2P disconnect, got %v", err)
	}

	// State file containing missing host_id for a host-bound room must NOT be restored.
	corruptStateFile := filepath.Join(t.TempDir(), "corrupt_state.json")
	_ = os.WriteFile(corruptStateFile, []byte(`{"local":{"room_id":"local","host_id":"","bundle_sha256":"`+shaLocal+`"}}`), 0o644)
	mgr3, _ := LoadManagerFromFile(roomsFile)
	mgr3.SetStateFile(corruptStateFile)
	if n, err := mgr3.LoadStaticState(func(string) bool { return true }); err != nil || n != 0 {
		t.Fatalf("expected 0 restored rooms when host_id is empty, got (%d, %v)", n, err)
	}

	// If persisting state fails (e.g. parent path is an existing file), staticRooms must roll back cleanly.
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o644)
	mgr3.SetStateFile(filepath.Join(blockingFile, "state.json"))
	if err := mgr3.PublishStaticRoom("local", idLocal, shaLocal); err == nil {
		t.Fatal("expected error when persisting state into file path")
	}
	if _, _, _, err := mgr3.ResolveStaticTarget("local"); !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected rollback leaving local offline after persist error, got %v", err)
	}
}
