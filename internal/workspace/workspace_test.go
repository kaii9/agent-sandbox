package workspace_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/workspace"
)

func TestValidateRelativePathRejectsTraversal(t *testing.T) {
	t.Parallel()

	valid := map[string]string{
		"main.py":         "main.py",
		"src/app/init.go": "src/app/init.go",
		"./data/out.csv":  "data/out.csv",
		"a//b/c.txt":      "a/b/c.txt",
	}
	for in, want := range valid {
		got, err := workspace.ValidateRelativePath(in)
		if err != nil || got != want {
			t.Errorf("ValidateRelativePath(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}

	invalid := []string{
		"../../etc/passwd",
		"foo/../../etc/passwd",
		"/etc/passwd",
		"..",
		".",
		"foo\\bar",
		"foo\x00bar",
		"a/b/..",
	}
	for _, bad := range invalid {
		if got, err := workspace.ValidateRelativePath(bad); err == nil {
			t.Errorf("ValidateRelativePath(%q) = %q, nil; want PATH_TRAVERSAL error", bad, got)
		} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
			t.Errorf("ValidateRelativePath(%q) code = %q, want PATH_TRAVERSAL", bad, code)
		}
	}
}

func TestResolveUnderRootBlocksSymlinkEscape(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	// Good nested path (non-existent yet)
	good, err := workspace.ResolveUnderRoot(root, "sub/file.txt")
	if err != nil || !strings.HasSuffix(good, filepath.Join("sub", "file.txt")) {
		t.Fatalf("ResolveUnderRoot(sub/file.txt) = %q, %v", good, err)
	}

	// Symlink file pointing outside root
	if err := os.Symlink(secretFile, filepath.Join(root, "escape-file")); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.ResolveUnderRoot(root, "escape-file"); err == nil {
		t.Fatal("file symlink escape allowed")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
		t.Fatalf("file symlink code = %q, want PATH_TRAVERSAL", code)
	}

	// Symlink directory pointing outside root
	if err := os.Symlink(outside, filepath.Join(root, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.ResolveUnderRoot(root, "escape-dir/new.txt"); err == nil {
		t.Fatal("directory symlink escape allowed")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
		t.Fatalf("dir symlink code = %q, want PATH_TRAVERSAL", code)
	}
}

func TestSizeLimitedHashReaderEnforcesLimit(t *testing.T) {
	t.Parallel()

	okReader := workspace.NewSizeLimitedHashReader(strings.NewReader("hello"), 10)
	data, err := io.ReadAll(okReader)
	if err != nil || string(data) != "hello" || okReader.BytesRead() != 5 || len(okReader.SHA256Hex()) != 64 {
		t.Fatalf("okReader = %q, err=%v, bytes=%d, sha=%q", data, err, okReader.BytesRead(), okReader.SHA256Hex())
	}

	overReader := workspace.NewSizeLimitedHashReader(strings.NewReader("0123456789X"), 10)
	if _, err := io.ReadAll(overReader); err == nil {
		t.Fatal("expected size limit error")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrInvalidArgument {
		t.Fatalf("over limit code = %q, want INVALID_ARGUMENT", code)
	}
}
