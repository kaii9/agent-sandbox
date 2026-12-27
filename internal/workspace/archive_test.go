package workspace_test

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/workspace"
	"github.com/klauspost/compress/zstd"
)

func buildRawTar(t *testing.T, entries []struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Linkname: e.linkname,
			Mode:     0o644,
			Size:     int64(len(e.body)),
		}); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressRawTar(t *testing.T, rawTar []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(rawTar); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestArchiveTarZstdRoundTripAndBombGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Clean round-trip preserves content & verifies SHA-256.
	srcTar := buildRawTar(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{
		{name: "./", typeflag: tar.TypeDir},
		{name: "./app/main.py", body: []byte("print('hello zstd')\n")},
		{name: "data/metrics.csv", body: []byte("a,b\n1,2\n")},
	})

	var zstdBuf bytes.Buffer
	stats, err := workspace.CompressTarToZstd(ctx, bytes.NewReader(srcTar), &zstdBuf, 1<<20)
	if err != nil || stats.FileCount != 2 || len(stats.SHA256) != 64 || stats.ArchiveBytes == 0 {
		t.Fatalf("CompressTarToZstd = %+v, %v", stats, err)
	}

	var restoredTar bytes.Buffer
	restStats, err := workspace.DecompressZstdToSanitizedTar(ctx, bytes.NewReader(zstdBuf.Bytes()), &restoredTar, workspace.ExtractOptions{
		ExpectedSHA256: stats.SHA256,
		MaxTotalBytes:  1 << 20,
		MaxFileCount:   100,
	})
	if err != nil || restStats.FileCount != 2 || restStats.ArchiveSHA256 != stats.SHA256 {
		t.Fatalf("Decompress = %+v, %v", restStats, err)
	}

	// Read back extracted tar and verify exact file contents.
	tr := tar.NewReader(&restoredTar)
	files := map[string]string{}
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		data, _ := io.ReadAll(tr)
		files[hdr.Name] = string(data)
	}
	if files["app/main.py"] != "print('hello zstd')\n" || files["data/metrics.csv"] != "a,b\n1,2\n" {
		t.Fatalf("restored files mismatch: %+v", files)
	}

	// 2. Decompression bomb (highly compressible 2 MiB zeros vs 64 KiB cap) MUST be rejected.
	bombTar := buildRawTar(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bomb.bin", body: make([]byte, 2<<20)}})
	bombZstd := compressRawTar(t, bombTar)

	if _, err := workspace.DecompressZstdToSanitizedTar(ctx, bytes.NewReader(bombZstd), io.Discard, workspace.ExtractOptions{
		MaxTotalBytes: 64 * 1024,
		MaxFileCount:  10,
	}); err == nil {
		t.Fatal("expected tar decompression bomb to be rejected")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrInvalidArgument {
		t.Fatalf("bomb error code = %q, want INVALID_ARGUMENT", code)
	}

	// 3. File count bomb rejected.
	if _, err := workspace.DecompressZstdToSanitizedTar(ctx, bytes.NewReader(zstdBuf.Bytes()), io.Discard, workspace.ExtractOptions{
		MaxTotalBytes: 1 << 20,
		MaxFileCount:  1,
	}); err == nil {
		t.Fatal("expected max file count to be enforced")
	}

	// 4. Malicious symlink entry in snapshot archive rejected with PATH_TRAVERSAL.
	evilTar := buildRawTar(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "escape", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}})
	evilZstd := compressRawTar(t, evilTar)
	if _, err := workspace.DecompressZstdToSanitizedTar(ctx, bytes.NewReader(evilZstd), io.Discard, workspace.ExtractOptions{}); err == nil {
		t.Fatal("expected symlink in tar archive to be rejected")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
		t.Fatalf("symlink error code = %q, want PATH_TRAVERSAL", code)
	}

	// 5. SHA-256 mismatch rejected.
	if _, err := workspace.DecompressZstdToSanitizedTar(ctx, bytes.NewReader(zstdBuf.Bytes()), io.Discard, workspace.ExtractOptions{
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}); err == nil {
		t.Fatal("expected SHA-256 mismatch to fail")
	}
}
