package ratelimit

import (
	"context"
	"time"
)

// Decision reports whether a tenant request passed the RPM token bucket.
type Decision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	RetryAfter time.Duration
}

// QuotaDecision reports whether a tenant may hold another concurrent active session.
type QuotaDecision struct {
	Allowed bool
	Limit   int
	Active  int
}

// RateLimiter governs per-tenant API request rates (RPM + burst).
type RateLimiter interface {
	Allow(ctx context.Context, tenantID string) (Decision, error)
}

// SessionQuota enforces a per-tenant maximum concurrent active session cap.
type SessionQuota interface {
	AcquireSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) (QuotaDecision, error)
	RenewSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	ReleaseSession(ctx context.Context, tenantID, sessionID string) error
	ActiveCount(ctx context.Context, tenantID string) (int, error)
}
