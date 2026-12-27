package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
)

type memoryObject struct {
	data        []byte
	contentType string
	etag        string
}

// MemoryStore implements streaming Store in memory for unit tests and local dev.
type MemoryStore struct {
	mu      sync.RWMutex
	objects map[string]memoryObject
	putErr  error
	getErr  error
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		objects: make(map[string]memoryObject),
	}
}

// FailNextPut injects a one-shot error on the next PutStream call (for rollback tests).
func (m *MemoryStore) FailNextPut(err error) {
	m.mu.Lock()
	m.putErr = err
	m.mu.Unlock()
}

// FailNextGet injects a one-shot error on the next GetStream call.
func (m *MemoryStore) FailNextGet(err error) {
	m.mu.Lock()
	m.getErr = err
	m.mu.Unlock()
}

func (m *MemoryStore) EnsureBucket(context.Context) error { return nil }
func (m *MemoryStore) Ping(context.Context) error         { return nil }

func (m *MemoryStore) PutStream(ctx context.Context, key string, r io.Reader, _ int64, contentType string) (PutResult, error) {
	if err := ctx.Err(); err != nil {
		return PutResult{}, err
	}
	m.mu.Lock()
	if m.putErr != nil {
		err := m.putErr
		m.putErr = nil
		m.mu.Unlock()
		return PutResult{}, err
	}
	m.mu.Unlock()

	data, err := io.ReadAll(r)
	if err != nil {
		return PutResult{}, err
	}
	sum := sha256.Sum256(data)
	etag := hex.EncodeToString(sum[:])

	m.mu.Lock()
	m.objects[key] = memoryObject{
		data:        data,
		contentType: contentType,
		etag:        etag,
	}
	m.mu.Unlock()
	return PutResult{Key: key, SizeBytes: int64(len(data)), ETag: etag}, nil
}

func (m *MemoryStore) GetStream(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, ObjectInfo{}, err
	}
	m.mu.Lock()
	if m.getErr != nil {
		err := m.getErr
		m.getErr = nil
		m.mu.Unlock()
		return nil, ObjectInfo{}, err
	}
	obj, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		return nil, ObjectInfo{}, ErrNotFound
	}
	copied := append([]byte(nil), obj.data...)
	return io.NopCloser(bytes.NewReader(copied)), ObjectInfo{
		Key:         key,
		SizeBytes:   int64(len(copied)),
		ContentType: obj.contentType,
		ETag:        obj.etag,
	}, nil
}

func (m *MemoryStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	delete(m.objects, key)
	m.mu.Unlock()
	return nil
}
