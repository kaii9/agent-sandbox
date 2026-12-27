//go:build integration

package objectstore_test

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/objectstore"
)

func TestMinIOStreamingPutGetDelete(t *testing.T) {
	endpoint := os.Getenv("TEST_MINIO_ENDPOINT")
	if endpoint == "" {
		t.Skip("TEST_MINIO_ENDPOINT is not set; skipping MinIO integration test")
	}
	accessKey := os.Getenv("TEST_MINIO_ACCESS_KEY")
	if accessKey == "" {
		accessKey = "minioadmin"
	}
	secretKey := os.Getenv("TEST_MINIO_SECRET_KEY")
	if secretKey == "" {
		secretKey = "minioadmin"
	}

	st, err := objectstore.NewMinIO(objectstore.MinIOConfig{
		Endpoint:  endpoint,
		AccessKey: accessKey,
		SecretKey: secretKey,
		Bucket:    "agent-sandbox-test-snapshots",
		UseSSL:    false,
	})
	if err != nil {
		t.Fatalf("NewMinIO: %v", err)
	}
	ctx := context.Background()
	if err := st.EnsureBucket(ctx); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	key := "it/snap-" + time.Now().Format("150405.000000") + ".tar.zst"
	payload := strings.Repeat("agent-sandbox-streaming-snapshot-data-", 4096)
	res, err := st.PutStream(ctx, key, strings.NewReader(payload), -1, "application/zstd")
	if err != nil || res.SizeBytes != int64(len(payload)) {
		t.Fatalf("PutStream = %+v, %v", res, err)
	}

	rc, info, err := st.GetStream(ctx, key)
	if err != nil || info.SizeBytes != int64(len(payload)) {
		t.Fatalf("GetStream = %+v, %v", info, err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || string(got) != payload {
		t.Fatalf("downloaded payload mismatch (len=%d err=%v)", len(got), err)
	}

	if err := st.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, _, err := st.GetStream(ctx, key); !errors.Is(err, objectstore.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
