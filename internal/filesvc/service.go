package filesvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/p2p-web/p2p-web/internal/p2p"
	"github.com/p2p-web/p2p-web/internal/rpc"
)

const (
	ErrCodeNotFound     = "NOT_FOUND"
	ErrCodeForbidden    = "FORBIDDEN"
	ErrCodeTooLarge     = "FILE_TOO_LARGE"
	ErrCodeNotSupported = "UNSUPPORTED_MEDIA"

	DefaultMaxPreviewSourceBytes int64 = 10 << 20 // 10 MiB max source image decoded for thumbnail
	DefaultMaxRawPreviewBytes    int64 = 2 << 20  // 2 MiB max raw passthrough for webp
	DefaultThumbnailMaxDim             = 240
	DefaultMaxConcurrentPreviews       = 4
)

// Entry describes a single file or directory returned by fs.list.
type Entry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	IsDir       bool   `json:"is_dir"`
	Size        int64  `json:"size"`
	ModTimeUnix int64  `json:"mod_time"`
	Mime        string `json:"mime,omitempty"`
	Previewable bool   `json:"previewable,omitempty"`
}

// Service exposes sandboxed read-only directory listing, image thumbnail preview,
// and streaming file downloads rooted at a specific Host directory.
type Service struct {
	rootReal              string
	previewSem            chan struct{}
	MaxPreviewSourceBytes int64
	MaxRawPreviewBytes    int64
	ThumbnailMaxDim       int
}

// New creates a sandboxed file Service rooted at rootDir (resolving symlinks on rootDir).
func New(rootDir string) (*Service, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("empty share root directory")
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve share dir: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("eval share dir symlinks: %w", err)
	}
	st, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat share dir: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", rootDir)
	}

	return &Service{
		rootReal:              realRoot,
		previewSem:            make(chan struct{}, DefaultMaxConcurrentPreviews),
		MaxPreviewSourceBytes: DefaultMaxPreviewSourceBytes,
		MaxRawPreviewBytes:    DefaultMaxRawPreviewBytes,
		ThumbnailMaxDim:       DefaultThumbnailMaxDim,
	}, nil
}

// Register attaches fs.list, fs.preview, and fs.download handlers to router.
func (s *Service) Register(router *rpc.Router) {
	router.Handle("fs.list", s.handleList)
	router.Handle("fs.preview", s.handlePreview)
	router.Handle("fs.download", s.handleDownload)
}

// resolveSafe resolves a virtual slash-separated path inside rootReal, rejecting
// both lexical traversal ("..") and symlink escapes outside rootReal.
func (s *Service) resolveSafe(virtualPath string) (realPath string, cleanVirtual string, info os.FileInfo, err error) {
	if strings.ContainsRune(virtualPath, '\x00') {
		return "", "", nil, rpc.NewError(ErrCodeForbidden, "invalid path")
	}
	if virtualPath == "" {
		virtualPath = "/"
	}
	cleanVirtual = path.Clean("/" + virtualPath)
	rel := strings.TrimPrefix(cleanVirtual, "/")

	candidate := filepath.Join(s.rootReal, filepath.FromSlash(rel))
	if !isWithinRoot(s.rootReal, candidate) {
		return "", "", nil, rpc.NewError(ErrCodeForbidden, "path escapes share root")
	}

	resolved, evalErr := filepath.EvalSymlinks(candidate)
	if evalErr != nil {
		if errors.Is(evalErr, os.ErrNotExist) {
			return "", "", nil, rpc.NewError(ErrCodeNotFound, "file or directory not found")
		}
		return "", "", nil, rpc.NewError(ErrCodeForbidden, "inaccessible path")
	}
	if !isWithinRoot(s.rootReal, resolved) {
		return "", "", nil, rpc.NewError(ErrCodeForbidden, "symlink target escapes share root")
	}

	st, statErr := os.Stat(resolved)
	if statErr != nil {
		return "", "", nil, rpc.NewError(ErrCodeNotFound, "file or directory not found")
	}
	return resolved, cleanVirtual, st, nil
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *Service) handleList(_ context.Context, _ *rpc.Session, req *rpc.Request) (rpc.Response, error) {
	var p struct {
		Path string `json:"path"`
	}
	if err := req.DecodeParams(&p); err != nil {
		return rpc.Response{}, err
	}
	if p.Path == "" {
		p.Path = "/"
	}

	dirPath, cleanVirtual, st, err := s.resolveSafe(p.Path)
	if err != nil {
		return rpc.Response{}, err
	}
	if !st.IsDir() {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeBadRequest, "target path is not a directory")
	}

	dirEntries, readErr := os.ReadDir(dirPath)
	if readErr != nil {
		return rpc.Response{}, rpc.NewError(ErrCodeForbidden, "failed to read directory")
	}

	entries := make([]Entry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		entryVirtual := path.Join(cleanVirtual, name)
		childReal, _, childInfo, childErr := s.resolveSafe(entryVirtual)
		if childErr != nil {
			// Skip broken symlinks or entries escaping root.
			continue
		}
		_ = childReal

		isDir := childInfo.IsDir()
		if !isDir && !childInfo.Mode().IsRegular() {
			continue
		}

		var mimeType string
		var previewable bool
		var size int64
		if !isDir {
			size = childInfo.Size()
			mimeType = detectMime(name)
			previewable = isPreviewableExt(name) && size > 0 && size <= s.MaxPreviewSourceBytes
		}

		entries = append(entries, Entry{
			Name:        name,
			Path:        entryVirtual,
			IsDir:       isDir,
			Size:        size,
			ModTimeUnix: childInfo.ModTime().Unix(),
			Mime:        mimeType,
			Previewable: previewable,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	return rpc.JSONResponse(map[string]any{
		"path":    cleanVirtual,
		"entries": entries,
	}), nil
}

func (s *Service) handlePreview(ctx context.Context, _ *rpc.Session, req *rpc.Request) (rpc.Response, error) {
	var p struct {
		Path string `json:"path"`
	}
	if err := req.DecodeParams(&p); err != nil {
		return rpc.Response{}, err
	}

	filePath, cleanVirtual, _, err := s.resolveSafe(p.Path)
	if err != nil {
		return rpc.Response{}, err
	}

	virtualName := path.Base(cleanVirtual)
	if !isPreviewableExt(virtualName) {
		return rpc.Response{}, rpc.NewError(ErrCodeNotSupported, "file type does not support thumbnail preview")
	}

	f, openErr := os.Open(filePath)
	if openErr != nil {
		return rpc.Response{}, rpc.NewError(ErrCodeNotFound, "failed to open image")
	}
	defer f.Close()

	st, statErr := f.Stat()
	if statErr != nil || !st.Mode().IsRegular() {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeBadRequest, "not a regular file")
	}
	if st.Size() > s.MaxPreviewSourceBytes {
		return rpc.Response{}, rpc.NewError(ErrCodeTooLarge, "image exceeds preview size limit; use streaming download")
	}

	ext := strings.ToLower(path.Ext(virtualName))
	if ext == ".webp" {
		if st.Size() > s.MaxRawPreviewBytes {
			return rpc.Response{}, rpc.NewError(ErrCodeTooLarge, "webp exceeds inline preview size limit")
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, s.MaxRawPreviewBytes+1))
		if readErr != nil {
			return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "failed to read image")
		}
		if int64(len(raw)) > s.MaxRawPreviewBytes {
			return rpc.Response{}, rpc.NewError(ErrCodeTooLarge, "webp exceeds inline preview size limit")
		}
		return rpc.BinaryResponse(raw), nil
	}

	// Check image dimensions before full decode to guard against decompression bombs.
	cfg, _, cfgErr := image.DecodeConfig(io.LimitReader(f, s.MaxPreviewSourceBytes))
	if cfgErr != nil || cfg.Width <= 0 || cfg.Height <= 0 ||
		cfg.Width > 4096 || cfg.Height > 4096 ||
		int64(cfg.Width)*int64(cfg.Height) > 16_000_000 {
		return rpc.Response{}, rpc.NewError(ErrCodeNotSupported, "invalid or oversized image dimensions")
	}
	if _, seekErr := f.Seek(0, 0); seekErr != nil {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "seek failed")
	}

	if s.previewSem != nil {
		select {
		case s.previewSem <- struct{}{}:
			defer func() { <-s.previewSem }()
		case <-ctx.Done():
			return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "preview cancelled")
		}
	}

	srcImg, _, decErr := image.Decode(io.LimitReader(f, s.MaxPreviewSourceBytes))
	if decErr != nil {
		return rpc.Response{}, rpc.NewError(ErrCodeNotSupported, "failed to decode image")
	}

	thumb := resizeNearest(srcImg, s.ThumbnailMaxDim)
	var out bytes.Buffer
	if encErr := jpeg.Encode(&out, thumb, &jpeg.Options{Quality: 80}); encErr != nil {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "failed to encode thumbnail")
	}
	return rpc.BinaryResponse(out.Bytes()), nil
}

func (s *Service) handleDownload(_ context.Context, sess *rpc.Session, req *rpc.Request) (rpc.Response, error) {
	var p struct {
		Path string `json:"path"`
	}
	if err := req.DecodeParams(&p); err != nil {
		return rpc.Response{}, err
	}

	peer, ok := p2p.PeerFromSession(sess)
	if !ok {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeInternal, "active WebRTC peer context unavailable")
	}

	filePath, _, st, err := s.resolveSafe(p.Path)
	if err != nil {
		return rpc.Response{}, err
	}
	if !st.Mode().IsRegular() {
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeBadRequest, "target is not a regular file")
	}

	f, openErr := os.Open(filePath)
	if openErr != nil {
		return rpc.Response{}, rpc.NewError(ErrCodeNotFound, "failed to open file")
	}
	fst, statErr := f.Stat()
	if statErr != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeBadRequest, "target is not a regular file")
	}

	meta, regErr := peer.RegisterReadStream(fst.Name(), detectMime(fst.Name()), fst.Size(), f, true)
	if regErr != nil {
		_ = f.Close()
		return rpc.Response{}, rpc.NewError(rpc.ErrCodeTooManyRequests, regErr.Error())
	}
	return rpc.JSONResponse(meta), nil
}

func resizeNearest(src image.Image, maxDim int) image.Image {
	if maxDim <= 0 {
		maxDim = DefaultThumbnailMaxDim
	}
	b := src.Bounds()
	w := b.Dx()
	h := b.Dy()
	if w <= maxDim && h <= maxDim {
		return src
	}

	var dstW, dstH int
	if w >= h {
		dstW = maxDim
		dstH = (h * maxDim) / w
	} else {
		dstH = maxDim
		dstW = (w * maxDim) / h
	}
	if dstW < 1 {
		dstW = 1
	}
	if dstH < 1 {
		dstH = 1
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	for y := 0; y < dstH; y++ {
		sy := b.Min.Y + (y*h)/dstH
		for x := 0; x < dstW; x++ {
			sx := b.Min.X + (x*w)/dstW
			dst.Set(x, y, src.At(sx, sy))
		}
	}
	return dst
}

func isPreviewableExt(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp":
		return true
	default:
		return false
	}
}

func detectMime(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if ext != "" {
		if m := mime.TypeByExtension(ext); m != "" {
			return m
		}
	}
	return "application/octet-stream"
}
