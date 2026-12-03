package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestStoreLimitsCachedVerifyReservedPathAndConcurrency(t *testing.T) {
	// 1. Missing index.html rejected in PackDir.
	noIdxDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(noIdxDir, "only.txt"), []byte("x"), 0o644)
	if _, _, err := PackDir(noIdxDir); !errors.Is(err, ErrMissingIndexHTML) {
		t.Fatalf("expected ErrMissingIndexHTML, got %v", err)
	}

	// 2. Reserved _p2p directory rejected in PackDir.
	reservedDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(reservedDir, "index.html"), []byte("ok"), 0o644)
	_ = os.MkdirAll(filepath.Join(reservedDir, "_p2p"), 0o755)
	_ = os.WriteFile(filepath.Join(reservedDir, "_p2p", "evil.js"), []byte("x"), 0o644)
	if _, _, err := PackDir(reservedDir); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for _p2p dir, got %v", err)
	}

	// 3. Zip bomb exceeding MaxUncompressedBytes rejected.
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.MaxUncompressedBytes = 1024
	store.MaxFiles = 4

	var bombBuf bytes.Buffer
	zw := zip.NewWriter(&bombBuf)
	w, _ := zw.Create("index.html")
	_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
	_ = zw.Close()
	bombSum := sha256.Sum256(bombBuf.Bytes())
	bombSHA := hex.EncodeToString(bombSum[:])
	if err := store.Put(bombSHA, bytes.NewReader(bombBuf.Bytes())); !errors.Is(err, ErrBundleTooLarge) {
		t.Fatalf("expected ErrBundleTooLarge on zip bomb, got %v", err)
	}

	// 4. Too many files rejected.
	var manyBuf bytes.Buffer
	zwMany := zip.NewWriter(&manyBuf)
	for _, name := range []string{"index.html", "a.js", "b.js", "c.js", "d.js"} {
		fw, _ := zwMany.Create(name)
		_, _ = fw.Write([]byte("1"))
	}
	_ = zwMany.Close()
	manySum := sha256.Sum256(manyBuf.Bytes())
	manySHA := hex.EncodeToString(manySum[:])
	if err := store.Put(manySHA, bytes.NewReader(manyBuf.Bytes())); !errors.Is(err, ErrTooManyFiles) {
		t.Fatalf("expected ErrTooManyFiles, got %v", err)
	}

	// 5. Concurrent Store.Put + SHA-256 verification even when already cached.
	validDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(validDir, "index.html"), []byte("valid"), 0o644)
	validRaw, validSHA, err := PackDir(validDir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.Put(validSHA, bytes.NewReader(validRaw)); err != nil {
				t.Errorf("concurrent Store.Put failed: %v", err)
			}
		}()
	}
	wg.Wait()

	// Cached SHA must still reject corrupted/forged upload body!
	if err := store.Put(validSHA, bytes.NewReader([]byte("forged-bytes"))); !errors.Is(err, ErrSHA256Mismatch) {
		t.Fatalf("expected ErrSHA256Mismatch on cached SHA with bad payload, got %v", err)
	}
}
