package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxCompressedBytes   int64 = 50 << 20  // 50 MiB
	DefaultMaxUncompressedBytes int64 = 200 << 20 // 200 MiB
	DefaultMaxFiles                   = 4096
)

var (
	ErrInvalidSHA256     = errors.New("invalid sha256 hex")
	ErrSHA256Mismatch    = errors.New("bundle sha256 mismatch")
	ErrBundleTooLarge    = errors.New("bundle exceeds maximum allowed size")
	ErrTooManyFiles      = errors.New("bundle exceeds maximum file count")
	ErrUnsafePath        = errors.New("bundle contains unsafe file path")
	ErrMissingIndexHTML  = errors.New("bundle does not contain index.html")
	ErrBundleNotFound    = errors.New("bundle not found in cache")
)

// IsValidSHA256 returns true if s is a 64-char lowercase hex string.
func IsValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// PackDir deterministically packs a static web directory into a zip archive
// and returns the zip bytes along with its lowercase hex SHA-256 digest.
func PackDir(dir string) ([]byte, string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, "", fmt.Errorf("stat web dir: %w", err)
	}
	if !info.IsDir() {
		return nil, "", fmt.Errorf("%s is not a directory", dir)
	}

	var relPaths []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: non-regular file %s", ErrUnsafePath, p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if slashRel == "_p2p" || strings.HasPrefix(slashRel, "_p2p/") {
			return fmt.Errorf("%w: reserved _p2p path %s", ErrUnsafePath, slashRel)
		}
		relPaths = append(relPaths, slashRel)
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("walk web dir: %w", err)
	}

	if len(relPaths) > DefaultMaxFiles {
		return nil, "", ErrTooManyFiles
	}

	sort.Strings(relPaths)

	hasIndex := false
	for _, rp := range relPaths {
		if rp == "index.html" {
			hasIndex = true
			break
		}
	}
	if !hasIndex {
		return nil, "", ErrMissingIndexHTML
	}

	var totalUncompressed int64
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, rp := range relPaths {
		fullPath := filepath.Join(dir, filepath.FromSlash(rp))
		data, err := os.ReadFile(fullPath)
		if err != nil {
			_ = zw.Close()
			return nil, "", fmt.Errorf("read %s: %w", rp, err)
		}
		totalUncompressed += int64(len(data))
		if totalUncompressed > DefaultMaxUncompressedBytes {
			_ = zw.Close()
			return nil, "", ErrBundleTooLarge
		}
		hdr := &zip.FileHeader{
			Name:     rp,
			Method:   zip.Deflate,
			Modified: time.Unix(0, 0).UTC(),
		}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, "", fmt.Errorf("zip create %s: %w", rp, err)
		}
		if _, err := w.Write(data); err != nil {
			_ = zw.Close()
			return nil, "", fmt.Errorf("zip write %s: %w", rp, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", fmt.Errorf("close zip writer: %w", err)
	}

	raw := buf.Bytes()
	if int64(len(raw)) > DefaultMaxCompressedBytes {
		return nil, "", ErrBundleTooLarge
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// Store is a content-addressable filesystem cache keyed by bundle SHA-256.
type Store struct {
	baseDir              string
	mu                   sync.RWMutex
	pruneMu              sync.Mutex
	MaxCompressedBytes   int64
	MaxUncompressedBytes int64
	MaxFiles             int
}

// NewStore creates a bundle cache rooted at baseDir and cleans leftover crash temp entries.
func NewStore(baseDir string) (*Store, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	if entries, err := os.ReadDir(baseDir); err == nil {
		for _, de := range entries {
			name := de.Name()
			if strings.HasPrefix(name, ".trash-") || strings.HasPrefix(name, ".extract-") || strings.HasPrefix(name, ".upload-") {
				_ = os.RemoveAll(filepath.Join(baseDir, name))
			}
		}
	}
	return &Store{
		baseDir:              baseDir,
		MaxCompressedBytes:   DefaultMaxCompressedBytes,
		MaxUncompressedBytes: DefaultMaxUncompressedBytes,
		MaxFiles:             DefaultMaxFiles,
	}, nil
}

func (s *Store) hasLocked(sha256Hex string) bool {
	if !IsValidSHA256(sha256Hex) {
		return false
	}
	idx := filepath.Join(s.baseDir, sha256Hex, "index.html")
	st, err := os.Stat(idx)
	return err == nil && !st.IsDir()
}

// Has returns true if a validated bundle for sha256Hex is already extracted on disk.
func (s *Store) Has(sha256Hex string) bool {
	if !IsValidSHA256(sha256Hex) {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasLocked(sha256Hex)
}

// Dir returns the extracted directory path for a cached bundle and refreshes its LRU timestamp.
func (s *Store) Dir(sha256Hex string) (string, error) {
	if !IsValidSHA256(sha256Hex) {
		return "", ErrBundleNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.hasLocked(sha256Hex) {
		return "", ErrBundleNotFound
	}
	dir := filepath.Join(s.baseDir, sha256Hex)
	now := time.Now()
	_ = os.Chtimes(dir, now, now)
	return dir, nil
}

// Touch updates the last-used timestamp on a cached bundle directory for LRU eviction ordering.
func (s *Store) Touch(sha256Hex string) {
	if !IsValidSHA256(sha256Hex) {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	_ = os.Chtimes(filepath.Join(s.baseDir, sha256Hex), now, now)
}

type cachedEntry struct {
	sha     string
	dirPath string
	modTime time.Time
	bytes   int64
}

// Prune evicts least-recently-used cached bundles until total disk usage is <= maxTotalBytes.
// Any SHA-256 present in keepSHAs is preserved.
func (s *Store) Prune(maxTotalBytes int64, keepSHAs map[string]struct{}) (removed int, freedBytes int64, err error) {
	return s.PruneWithPinCheck(maxTotalBytes, func(sha string) bool {
		_, pinned := keepSHAs[sha]
		return pinned
	})
}

// PruneWithPinCheck evicts least-recently-used cached bundles until total disk usage is <= maxTotalBytes,
// calling isPinned under Store's write lock immediately prior to eviction so concurrently registered
// or touched bundles cannot be evicted due to stale snapshots.
func (s *Store) PruneWithPinCheck(maxTotalBytes int64, isPinned func(sha string) bool) (removed int, freedBytes int64, err error) {
	if maxTotalBytes <= 0 {
		return 0, 0, nil
	}

	s.pruneMu.Lock()
	defer s.pruneMu.Unlock()

	dirEntries, err := os.ReadDir(s.baseDir)
	if err != nil {
		return 0, 0, fmt.Errorf("read cache base dir: %w", err)
	}

	var entries []cachedEntry
	var totalBytes int64

	for _, de := range dirEntries {
		name := de.Name()
		if !de.IsDir() || !IsValidSHA256(name) {
			continue
		}
		dirPath := filepath.Join(s.baseDir, name)
		info, statErr := de.Info()
		if statErr != nil {
			continue
		}
		sz := computeDirBytes(dirPath)
		totalBytes += sz
		entries = append(entries, cachedEntry{
			sha:     name,
			dirPath: dirPath,
			modTime: info.ModTime(),
			bytes:   sz,
		})
	}

	if totalBytes <= maxTotalBytes {
		return 0, 0, nil
	}

	// Oldest ModTime first (LRU eviction).
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].modTime.Before(entries[j].modTime)
	})

	for _, e := range entries {
		if totalBytes <= maxTotalBytes {
			break
		}
		if isPinned != nil && isPinned(e.sha) {
			continue
		}

		trashDir := filepath.Join(s.baseDir, fmt.Sprintf(".trash-%s-%d", e.sha[:12], time.Now().UnixNano()))
		evicted := false

		s.mu.Lock()
		// Re-check pin status and directory mtime atomically under write lock before renaming.
		if isPinned == nil || !isPinned(e.sha) {
			if curInfo, statErr := os.Stat(e.dirPath); statErr == nil && !curInfo.ModTime().After(e.modTime) {
				if renameErr := os.Rename(e.dirPath, trashDir); renameErr == nil {
					evicted = true
				}
			}
		}
		s.mu.Unlock()

		if !evicted {
			continue
		}
		_ = os.RemoveAll(trashDir)
		totalBytes -= e.bytes
		freedBytes += e.bytes
		removed++
	}

	return removed, freedBytes, nil
}

func computeDirBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// Put validates a zip stream against expectedSHA256, checks archive safety limits,
// and atomically extracts it into the cache.
func (s *Store) Put(expectedSHA256 string, r io.Reader) error {
	if !IsValidSHA256(expectedSHA256) {
		return ErrInvalidSHA256
	}
	if s.Has(expectedSHA256) {
		hasher := sha256.New()
		written, err := io.Copy(hasher, io.LimitReader(r, s.MaxCompressedBytes+1))
		if err != nil {
			return fmt.Errorf("read bundle upload: %w", err)
		}
		if written > s.MaxCompressedBytes {
			return ErrBundleTooLarge
		}
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if actualSHA != expectedSHA256 {
			return fmt.Errorf("%w: expected %s, got %s", ErrSHA256Mismatch, expectedSHA256, actualSHA)
		}
		// Confirm the directory was not concurrently evicted by Prune; never report success if absent.
		s.mu.RLock()
		stillCached := s.hasLocked(expectedSHA256)
		if stillCached {
			now := time.Now()
			_ = os.Chtimes(filepath.Join(s.baseDir, expectedSHA256), now, now)
		}
		s.mu.RUnlock()
		if stillCached {
			return nil
		}
		return fmt.Errorf("%w: evicted concurrently during upload verification", ErrBundleNotFound)
	}

	tmpZip, err := os.CreateTemp(s.baseDir, ".upload-*.zip")
	if err != nil {
		return fmt.Errorf("create temp zip: %w", err)
	}
	tmpZipPath := tmpZip.Name()
	defer os.Remove(tmpZipPath)

	hasher := sha256.New()
	limited := io.LimitReader(r, s.MaxCompressedBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpZip, hasher), limited)
	closeErr := tmpZip.Close()
	if err != nil {
		return fmt.Errorf("read bundle upload: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close temp zip: %w", closeErr)
	}
	if written > s.MaxCompressedBytes {
		return ErrBundleTooLarge
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != expectedSHA256 {
		return fmt.Errorf("%w: expected %s, got %s", ErrSHA256Mismatch, expectedSHA256, actualSHA)
	}

	tmpExtractDir, err := os.MkdirTemp(s.baseDir, ".extract-*")
	if err != nil {
		return fmt.Errorf("create temp extract dir: %w", err)
	}
	cleanupTmpDir := true
	defer func() {
		if cleanupTmpDir {
			_ = os.RemoveAll(tmpExtractDir)
		}
	}()

	if err := s.extractZipSafely(tmpZipPath, tmpExtractDir); err != nil {
		return err
	}

	idxPath := filepath.Join(tmpExtractDir, "index.html")
	if st, err := os.Stat(idxPath); err != nil || st.IsDir() {
		return ErrMissingIndexHTML
	}

	finalDir := filepath.Join(s.baseDir, expectedSHA256)
	s.mu.Lock()
	renameErr := os.Rename(tmpExtractDir, finalDir)
	alreadyCached := renameErr != nil && s.hasLocked(expectedSHA256)
	if alreadyCached {
		now := time.Now()
		_ = os.Chtimes(finalDir, now, now)
	}
	s.mu.Unlock()
	if renameErr != nil {
		if alreadyCached {
			return nil
		}
		return fmt.Errorf("commit bundle dir: %w", renameErr)
	}
	cleanupTmpDir = false
	return nil
}

func (s *Store) extractZipSafely(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > s.MaxFiles {
		return ErrTooManyFiles
	}

	var totalUncompressed int64
	cleanDest := filepath.Clean(destDir)

	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %s", ErrUnsafePath, f.Name)
		}
		if strings.HasPrefix(f.Name, "/") || strings.HasPrefix(f.Name, "\\") {
			return fmt.Errorf("%w: %s", ErrUnsafePath, f.Name)
		}

		targetPath := filepath.Join(cleanDest, filepath.FromSlash(f.Name))
		rel, err := filepath.Rel(cleanDest, targetPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: %s", ErrUnsafePath, f.Name)
		}
		if rel == "_p2p" || strings.HasPrefix(rel, "_p2p"+string(filepath.Separator)) {
			return fmt.Errorf("%w: reserved _p2p path %s", ErrUnsafePath, f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return err
		}

		rc, err := f.Open()
		if err != nil {
			return err
		}

		remaining := s.MaxUncompressedBytes - totalUncompressed
		if remaining < 0 {
			_ = rc.Close()
			return ErrBundleTooLarge
		}

		outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}

		n, copyErr := io.Copy(outFile, io.LimitReader(rc, remaining+1))
		closeOutErr := outFile.Close()
		closeInErr := rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
		if closeInErr != nil {
			return closeInErr
		}

		totalUncompressed += n
		if totalUncompressed > s.MaxUncompressedBytes {
			return ErrBundleTooLarge
		}
	}

	return nil
}
