package objectstore_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/objectstore"
)

func TestMemoryStoreStreamingPutGetDeleteAndFaultInjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := objectstore.NewMemoryStore()

	st.FailNextPut(errors.New("transient s3 error"))
	if _, err := st.PutStream(ctx, "snap/1.tar.zst", strings.NewReader("payload"), -1, "application/zstd"); err == nil {
		t.Fatal("expected injected put error")
	}

	res, err := st.PutStream(ctx, "snap/1.tar.zst", strings.NewReader("compressed-bytes"), -1, "application/zstd")
	if err != nil || res.SizeBytes != 16 || res.ETag == "" {
		t.Fatalf("PutStream = %+v, %v", res, err)
	}

	rc, info, err := st.GetStream(ctx, "snap/1.tar.zst")
	if err != nil || info.SizeBytes != 16 {
		t.Fatalf("GetStream = %+v, %v", info, err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "compressed-bytes" {
		t.Fatalf("got %q, want compressed-bytes", string(got))
	}

	if err := st.Delete(ctx, "snap/1.tar.zst"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetStream(ctx, "snap/1.tar.zst"); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("post-delete GetStream err = %v, want ErrNotFound", err)
	}
}
