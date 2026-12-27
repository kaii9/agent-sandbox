package ratelimit_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/ratelimit"
)

func TestMemoryLimiterTokenBucketAndActiveSessionQuota(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	lim := ratelimit.NewMemoryLimiter(60, 2, 2).WithClock(clock)
	ctx := context.Background()

	// RPM burst of 2 succeeds, 3rd is rate-limited with positive RetryAfter.
	for i := range 2 {
		d, err := lim.Allow(ctx, "tenant-a")
		if err != nil || !d.Allowed {
			t.Fatalf("allow[%d] = %+v, %v", i, d, err)
		}
	}
	d, err := lim.Allow(ctx, "tenant-a")
	if err != nil || d.Allowed || d.RetryAfter <= 0 {
		t.Fatalf("3rd allow = %+v, %v; want denied with retryAfter", d, err)
	}
	// After 1s (60 rpm = 1 token/sec), next call is allowed.
	advance(time.Second)
	if d, err := lim.Allow(ctx, "tenant-a"); err != nil || !d.Allowed {
		t.Fatalf("post-refill allow = %+v, %v", d, err)
	}

	// Active session concurrency quota = 2 per tenant.
	q1, err := lim.AcquireSession(ctx, "tenant-a", "sess-1", 30*time.Second)
	if err != nil || !q1.Allowed || q1.Active != 1 {
		t.Fatalf("q1 = %+v, %v", q1, err)
	}
	// Idempotent re-acquire for sess-1 must not consume a second slot.
	q1Again, err := lim.AcquireSession(ctx, "tenant-a", "sess-1", 30*time.Second)
	if err != nil || !q1Again.Allowed || q1Again.Active != 1 {
		t.Fatalf("q1Again = %+v, %v", q1Again, err)
	}
	q2, err := lim.AcquireSession(ctx, "tenant-a", "sess-2", 30*time.Second)
	if err != nil || !q2.Allowed || q2.Active != 2 {
		t.Fatalf("q2 = %+v, %v", q2, err)
	}
	q3, err := lim.AcquireSession(ctx, "tenant-a", "sess-3", 30*time.Second)
	if err != nil || q3.Allowed || q3.Active != 2 {
		t.Fatalf("q3 = %+v, %v; want denied", q3, err)
	}
	// Independent tenant still has its own quota.
	qOther, err := lim.AcquireSession(ctx, "tenant-b", "sess-b1", 30*time.Second)
	if err != nil || !qOther.Allowed {
		t.Fatalf("tenant-b quota = %+v, %v", qOther, err)
	}

	// Release frees a slot.
	if err := lim.ReleaseSession(ctx, "tenant-a", "sess-1"); err != nil {
		t.Fatal(err)
	}
	q3After, err := lim.AcquireSession(ctx, "tenant-a", "sess-3", 30*time.Second)
	if err != nil || !q3After.Allowed || q3After.Active != 2 {
		t.Fatalf("q3After = %+v, %v", q3After, err)
	}

	// Expired slots are automatically pruned.
	advance(31 * time.Second)
	cnt, err := lim.ActiveCount(ctx, "tenant-a")
	if err != nil || cnt != 0 {
		t.Fatalf("active count after TTL expiry = %d, %v; want 0", cnt, err)
	}
}
