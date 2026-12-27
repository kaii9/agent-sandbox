package objectstore

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrNotFound indicates the requested snapshot object does not exist.
	ErrNotFound = errors.New("object not found")
	// ErrDisabled indicates object storage is not configured on this node.
	ErrDisabled = errors.New("object store is disabled")
)

// PutResult describes a completed streaming upload.
type PutResult struct {
	Key       string
	SizeBytes int64
	ETag      string
}

// ObjectInfo holds metadata returned alongside a streaming download.
type ObjectInfo struct {
	Key         string
	SizeBytes   int64
	ContentType string
	ETag        string
}

// Store defines the strictly streaming object storage contract used for
// tar.zst workspace snapshots (avoiding full-snapshot []byte buffering).
type Store interface {
	EnsureBucket(ctx context.Context) error
	Ping(ctx context.Context) error
	PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) (PutResult, error)
	GetStream(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	Delete(ctx context.Context, key string) error
}
