package objectstore

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const defaultMultipartPartSize uint64 = 5 * 1024 * 1024

// MinIOConfig configures a MinIO / S3-compatible streaming object store.
type MinIOConfig struct {
	Endpoint  string
	AccessKey string
	SecretKey string
	Bucket    string
	UseSSL    bool
}

// MinIO implements Store using streaming PutObject / GetObject calls.
type MinIO struct {
	client *minio.Client
	bucket string
}

// NewMinIO builds a streaming MinIO client targeting cfg.Bucket.
func NewMinIO(cfg MinIOConfig) (*MinIO, error) {
	if cfg.Endpoint == "" || cfg.AccessKey == "" || cfg.SecretKey == "" || cfg.Bucket == "" {
		return nil, fmt.Errorf("MinIO endpoint, credentials, and bucket are required")
	}
	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure: cfg.UseSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("init minio client: %w", err)
	}
	return &MinIO{client: client, bucket: cfg.Bucket}, nil
}

func (s *MinIO) EnsureBucket(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("check minio bucket %q: %w", s.bucket, err)
	}
	if exists {
		return nil
	}
	if err := s.client.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{}); err != nil {
		return fmt.Errorf("create minio bucket %q: %w", s.bucket, err)
	}
	return nil
}

func (s *MinIO) Ping(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("minio bucket %q does not exist", s.bucket)
	}
	return nil
}

// PutStream streams r into MinIO. Pass size = -1 when the compressed stream size
// is unknown upfront so MinIO uses bounded 5 MiB multipart streaming uploads.
func (s *MinIO) PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) (PutResult, error) {
	if contentType == "" {
		contentType = "application/zstd"
	}
	opts := minio.PutObjectOptions{
		ContentType: contentType,
		PartSize:    defaultMultipartPartSize,
	}
	info, err := s.client.PutObject(ctx, s.bucket, key, r, size, opts)
	if err != nil {
		return PutResult{}, fmt.Errorf("minio PutStream %q: %w", key, err)
	}
	return PutResult{
		Key:       key,
		SizeBytes: info.Size,
		ETag:      info.ETag,
	}, nil
}

func (s *MinIO) GetStream(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	obj, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, ObjectInfo{}, fmt.Errorf("minio GetStream %q: %w", key, err)
	}
	stat, err := obj.Stat()
	if err != nil {
		_ = obj.Close()
		resp := minio.ToErrorResponse(err)
		if resp.StatusCode == http.StatusNotFound || resp.Code == "NoSuchKey" {
			return nil, ObjectInfo{}, ErrNotFound
		}
		return nil, ObjectInfo{}, fmt.Errorf("minio Stat %q: %w", key, err)
	}
	return obj, ObjectInfo{
		Key:         key,
		SizeBytes:   stat.Size,
		ContentType: stat.ContentType,
		ETag:        stat.ETag,
	}, nil
}

func (s *MinIO) Delete(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}
