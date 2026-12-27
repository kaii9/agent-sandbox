package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

const (
	// DefaultMaxFileBytes caps single file upload/download size at 10 MiB (Section 5.2).
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024
)

// ValidateRelativePath normalizes and validates a caller-provided workspace path.
// It rejects empty paths, absolute paths, NUL/control bytes, backslashes, and any
// ".." traversal segment before the path ever reaches a Sandbox Node.
func ValidateRelativePath(raw string) (string, error) {
	if raw == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, "workspace file path is required")
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("illegal character in workspace path %q", raw))
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", domain.NewError(domain.ErrPathTraversal, "control character rejected in workspace path")
		}
	}
	if strings.HasPrefix(raw, "/") {
		return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("absolute path %q is not allowed; path must be relative to /workspace", raw))
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("path traversal segment rejected in %q", raw))
		}
	}

	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("path escapes workspace root: %q", raw))
	}
	return cleaned, nil
}

// ResolveUnderRoot resolves relPath beneath rootDir on a local filesystem and
// verifies that no existing component (or final target) follows a symlink outside
// rootDir.
func ResolveUnderRoot(rootDir, relPath string) (string, error) {
	cleaned, err := ValidateRelativePath(relPath)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	realRoot = filepath.Clean(realRoot)
	candidate := filepath.Join(realRoot, filepath.FromSlash(cleaned))

	// Walk from candidate up to the nearest existing ancestor and resolve symlinks.
	cur := candidate
	var missing []string
	for {
		info, statErr := os.Lstat(cur)
		if statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				resolved, evalErr := filepath.EvalSymlinks(cur)
				if evalErr != nil {
					return "", domain.NewError(domain.ErrPathTraversal, "symlink target could not be verified inside workspace")
				}
				if !isWithinRoot(realRoot, resolved) {
					return "", domain.NewError(domain.ErrPathTraversal, "symlink escapes workspace root")
				}
				cur = resolved
			} else {
				resolved, evalErr := filepath.EvalSymlinks(cur)
				if evalErr != nil {
					return "", evalErr
				}
				if !isWithinRoot(realRoot, resolved) {
					return "", domain.NewError(domain.ErrPathTraversal, "resolved path escapes workspace root")
				}
				cur = resolved
			}
			break
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}

	for i := len(missing) - 1; i >= 0; i-- {
		cur = filepath.Join(cur, missing[i])
	}
	if !isWithinRoot(realRoot, cur) || cur == realRoot {
		return "", domain.NewError(domain.ErrPathTraversal, "final path escapes workspace root")
	}
	return cur, nil
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// SizeLimitedHashReader streams from r, computes SHA-256 on the fly, and fails
// with ErrInvalidArgument if the stream exceeds maxBytes.
type SizeLimitedHashReader struct {
	r        io.Reader
	maxBytes int64
	read     int64
	h        hash.Hash
}

// NewSizeLimitedHashReader creates a streaming reader capped at maxBytes.
func NewSizeLimitedHashReader(r io.Reader, maxBytes int64) *SizeLimitedHashReader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	return &SizeLimitedHashReader{
		r:        r,
		maxBytes: maxBytes,
		h:        sha256.New(),
	}
}

func (s *SizeLimitedHashReader) Read(p []byte) (int, error) {
	if s.read >= s.maxBytes {
		var probe [1]byte
		n, err := s.r.Read(probe[:])
		if n > 0 {
			return 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds maximum allowed size of %d bytes", s.maxBytes))
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	remaining := s.maxBytes - s.read
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := s.r.Read(p)
	if n > 0 {
		s.read += int64(n)
		_, _ = s.h.Write(p[:n])
	}
	return n, err
}

func (s *SizeLimitedHashReader) BytesRead() int64 { return s.read }

func (s *SizeLimitedHashReader) SHA256Hex() string { return hex.EncodeToString(s.h.Sum(nil)) }
