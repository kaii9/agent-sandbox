package workspace

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/klauspost/compress/zstd"
)

const (
	// DefaultMaxArchiveBytes limits compressed tar.zst snapshot size (256 MiB).
	DefaultMaxArchiveBytes int64 = 256 << 20
	// DefaultMaxExtractBytes limits decompressed total bytes on restore (512 MiB) to defeat tar bombs.
	DefaultMaxExtractBytes int64 = 512 << 20
	// DefaultMaxExtractFiles limits total entries on restore (10,000) to defeat inode bombs.
	DefaultMaxExtractFiles int64 = 10_000
)

// ArchiveStats summarizes a streaming tar -> tar.zst compression pass.
type ArchiveStats struct {
	ArchiveBytes int64
	FileCount    int64
	SHA256       string
}

// ExtractOptions bounds streaming tar.zst -> tar restoration against decompression bombs.
type ExtractOptions struct {
	ExpectedSHA256 string
	MaxTotalBytes  int64
	MaxFileCount   int64
}

// RestoreStats summarizes a streaming tar.zst -> sanitized tar restoration pass.
type RestoreStats struct {
	RestoredBytes int64
	FileCount     int64
	ArchiveSHA256 string
}

// CompressTarToZstd reads a tar archive stream, drops unsafe entries (symlinks,
// device nodes, traversal paths), and writes a zstd-compressed tar stream to dst
// while enforcing maxArchiveBytes and computing the compressed SHA-256 digest.
func CompressTarToZstd(ctx context.Context, tarSrc io.Reader, dst io.Writer, maxArchiveBytes int64) (ArchiveStats, error) {
	if maxArchiveBytes <= 0 {
		maxArchiveBytes = DefaultMaxArchiveBytes
	}

	cw := &limitedHashWriter{
		w:        dst,
		maxBytes: maxArchiveBytes,
		h:        sha256.New(),
	}
	zw, err := zstd.NewWriter(cw, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return ArchiveStats{}, fmt.Errorf("create zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)
	tr := tar.NewReader(tarSrc)

	var fileCount int64
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return ArchiveStats{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return ArchiveStats{}, fmt.Errorf("read workspace tar header: %w", err)
		}

		cleanName, skip, pathErr := sanitizeArchiveEntryName(hdr.Name)
		if pathErr != nil {
			_ = tw.Close()
			_ = zw.Close()
			return ArchiveStats{}, pathErr
		}
		if skip {
			continue
		}

		// Permit only regular files and directories in workspace snapshots.
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			continue
		}

		outHdr := &tar.Header{
			Typeflag: hdr.Typeflag,
			Name:     cleanName,
			Mode:     hdr.Mode & 0o777,
			Size:     hdr.Size,
			ModTime:  hdr.ModTime,
		}
		if hdr.Typeflag == tar.TypeDir {
			outHdr.Size = 0
		}
		if err := tw.WriteHeader(outHdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return ArchiveStats{}, err
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := io.CopyBuffer(tw, io.LimitReader(tr, hdr.Size), buf); err != nil {
				_ = tw.Close()
				_ = zw.Close()
				return ArchiveStats{}, err
			}
			fileCount++
		}
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return ArchiveStats{}, err
	}
	if err := zw.Close(); err != nil {
		return ArchiveStats{}, err
	}
	return ArchiveStats{
		ArchiveBytes: cw.written,
		FileCount:    fileCount,
		SHA256:       hex.EncodeToString(cw.h.Sum(nil)),
	}, nil
}

// DecompressZstdToSanitizedTar streams a zstd-compressed tar snapshot from zstdSrc,
// verifies its SHA-256 digest (when ExpectedSHA256 is set), strictly enforces
// decompressed byte and file-count caps (defeating Zip/Tar Bombs) plus path/symlink
// safety, and writes sanitized tar output to tarDst.
func DecompressZstdToSanitizedTar(ctx context.Context, zstdSrc io.Reader, tarDst io.Writer, opts ExtractOptions) (RestoreStats, error) {
	maxBytes := opts.MaxTotalBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxExtractBytes
	}
	maxFiles := opts.MaxFileCount
	if maxFiles <= 0 {
		maxFiles = DefaultMaxExtractFiles
	}

	hasher := sha256.New()
	teeSrc := io.TeeReader(zstdSrc, hasher)

	zr, err := zstd.NewReader(teeSrc, zstd.WithDecoderMaxWindow(32<<20))
	if err != nil {
		return RestoreStats{}, fmt.Errorf("create zstd reader: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	tw := tar.NewWriter(tarDst)

	var totalBytes int64
	var fileCount int64
	buf := make([]byte, 32*1024)

	for {
		if err := ctx.Err(); err != nil {
			_ = tw.Close()
			return RestoreStats{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = tw.Close()
			return RestoreStats{}, fmt.Errorf("read snapshot tar header: %w", err)
		}

		cleanName, skip, pathErr := sanitizeArchiveEntryName(hdr.Name)
		if pathErr != nil {
			_ = tw.Close()
			return RestoreStats{}, pathErr
		}
		if skip {
			continue
		}

		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			_ = tw.Close()
			return RestoreStats{}, domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("unsupported tar entry type %q for %q", hdr.Typeflag, hdr.Name))
		}

		if hdr.Typeflag == tar.TypeReg {
			fileCount++
			if fileCount > maxFiles {
				_ = tw.Close()
				return RestoreStats{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("snapshot exceeds max file count limit (%d)", maxFiles))
			}
			if hdr.Size < 0 || totalBytes+hdr.Size > maxBytes {
				_ = tw.Close()
				return RestoreStats{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("snapshot exceeds max decompressed size limit (%d bytes)", maxBytes))
			}
		}

		outHdr := &tar.Header{
			Typeflag: hdr.Typeflag,
			Name:     cleanName,
			Mode:     hdr.Mode & 0o777,
			Size:     hdr.Size,
			ModTime:  hdr.ModTime,
		}
		if hdr.Typeflag == tar.TypeDir {
			outHdr.Size = 0
		}
		if err := tw.WriteHeader(outHdr); err != nil {
			_ = tw.Close()
			return RestoreStats{}, err
		}
		if hdr.Typeflag == tar.TypeReg {
			remaining := maxBytes - totalBytes
			copied, copyErr := io.CopyBuffer(tw, io.LimitReader(tr, remaining+1), buf)
			if copyErr != nil {
				_ = tw.Close()
				return RestoreStats{}, copyErr
			}
			totalBytes += copied
			if totalBytes > maxBytes {
				_ = tw.Close()
				return RestoreStats{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("snapshot exceeded max decompressed size limit (%d bytes)", maxBytes))
			}
		}
	}

	if err := tw.Close(); err != nil {
		return RestoreStats{}, err
	}

	// Drain any trailing zstd frame bytes so the SHA-256 covers the full input stream.
	_, _ = io.Copy(io.Discard, teeSrc)
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(opts.ExpectedSHA256)) {
		return RestoreStats{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("snapshot sha256 mismatch: got %s, want %s", actualSHA, opts.ExpectedSHA256))
	}
	return RestoreStats{
		RestoredBytes: totalBytes,
		FileCount:     fileCount,
		ArchiveSHA256: actualSHA,
	}, nil
}

func sanitizeArchiveEntryName(raw string) (cleaned string, skip bool, err error) {
	trimmed := strings.TrimPrefix(raw, "./")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		return "", true, nil
	}
	clean, err := ValidateRelativePath(trimmed)
	if err != nil {
		return "", false, err
	}
	return clean, false, nil
}

type limitedHashWriter struct {
	w        io.Writer
	maxBytes int64
	written  int64
	h        hash.Hash
}

func (l *limitedHashWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.maxBytes {
		return 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("compressed snapshot exceeds max size %d bytes", l.maxBytes))
	}
	n, err := l.w.Write(p)
	if n > 0 {
		l.written += int64(n)
		_, _ = l.h.Write(p[:n])
	}
	return n, err
}
