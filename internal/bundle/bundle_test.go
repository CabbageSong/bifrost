package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPackDirAndStorePut(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<h1>Hello</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "assets", "app.js"), []byte("console.log(1);"), 0o644); err != nil {
		t.Fatal(err)
	}

	raw1, sha1, err := PackDir(webDir)
	if err != nil {
		t.Fatalf("PackDir failed: %v", err)
	}
	raw2, sha2, err := PackDir(webDir)
	if err != nil {
		t.Fatalf("PackDir second call failed: %v", err)
	}
	if sha1 != sha2 || !bytes.Equal(raw1, raw2) {
		t.Fatalf("PackDir is not deterministic")
	}

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if store.Has(sha1) {
		t.Fatalf("expected cache miss before Put")
	}

	if err := store.Put(sha1, bytes.NewReader(raw1)); err != nil {
		t.Fatalf("Store.Put failed: %v", err)
	}
	if !store.Has(sha1) {
		t.Fatalf("expected cache hit after Put")
	}

	dir, err := store.Dir(sha1)
	if err != nil {
		t.Fatalf("Store.Dir failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "assets", "app.js"))
	if err != nil {
		t.Fatalf("read extracted file: %v", err)
	}
	if string(got) != "console.log(1);" {
		t.Fatalf("unexpected file content: %q", string(got))
	}
}

func TestStoreRejectsZipSlipAndMismatch(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Build a malicious zip with "../evil.txt".
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../evil.txt")
	_, _ = w.Write([]byte("pwned"))
	w2, _ := zw.Create("index.html")
	_, _ = w2.Write([]byte("ok"))
	_ = zw.Close()

	sum := sha256.Sum256(buf.Bytes())
	sha := hex.EncodeToString(sum[:])

	if err := store.Put(sha, bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath, got %v", err)
	}

	wrongSHA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.Put(wrongSHA, bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrSHA256Mismatch) {
		t.Fatalf("expected ErrSHA256Mismatch, got %v", err)
	}
}
