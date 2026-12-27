//go:build integration

package ratelimit

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisTokenBucketAndActiveSessionQuota(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set; skipping Redis rate-limit integration test")
	}
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	tenantID := "it-tenant-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_ = client.Del(context.Background(), rateLimitKey(tenantID), sessionQuotaKey(tenantID)).Err()
	})

	limiter, err := NewRedisTokenBucket(client, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	for remaining := 2; remaining >= 0; remaining-- {
		dec, err := limiter.Allow(ctx, tenantID)
		if err != nil || !dec.Allowed || dec.Remaining != remaining {
			t.Fatalf("Allow = %+v, %v; want allowed remaining=%d", dec, err, remaining)
		}
	}
	if dec, err := limiter.Allow(ctx, tenantID); err != nil || dec.Allowed || dec.RetryAfter <= 0 {
		t.Fatalf("4th Allow = %+v, %v; want denied", dec, err)
	}

	quota, err := NewRedisSessionQuota(client, 2)
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := quota.AcquireSession(ctx, tenantID, "s1", 30*time.Second); err != nil || !dec.Allowed || dec.Active != 1 {
		t.Fatalf("s1 = %+v, %v", dec, err)
	}
	if dec, err := quota.AcquireSession(ctx, tenantID, "s2", 30*time.Second); err != nil || !dec.Allowed || dec.Active != 2 {
		t.Fatalf("s2 = %+v, %v", dec, err)
	}
	if dec, err := quota.AcquireSession(ctx, tenantID, "s3", 30*time.Second); err != nil || dec.Allowed || dec.Active != 2 {
		t.Fatalf("s3 = %+v, %v; want denied", dec, err)
	}
	if err := quota.ReleaseSession(ctx, tenantID, "s1"); err != nil {
		t.Fatal(err)
	}
	if dec, err := quota.AcquireSession(ctx, tenantID, "s3", 30*time.Second); err != nil || !dec.Allowed || dec.Active != 2 {
		t.Fatalf("s3 after release = %+v, %v", dec, err)
	}
}
