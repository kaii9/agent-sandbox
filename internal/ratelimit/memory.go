package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"
)

type memoryBucket struct {
	tokens  float64
	updated time.Time
}

// MemoryLimiter provides an in-memory RateLimiter + SessionQuota for unit tests
// and single-process local dev without Redis.
type MemoryLimiter struct {
	mu                sync.Mutex
	ratePerMinute     int
	burst             int
	maxActiveSessions int
	nowFn             func() time.Time
	buckets           map[string]memoryBucket
	sessions          map[string]map[string]time.Time
}

func NewMemoryLimiter(ratePerMinute, burst, maxActiveSessions int) *MemoryLimiter {
	if ratePerMinute < 1 {
		ratePerMinute = 60
	}
	if burst < 1 {
		burst = 10
	}
	if maxActiveSessions < 1 {
		maxActiveSessions = 10
	}
	return &MemoryLimiter{
		ratePerMinute:     ratePerMinute,
		burst:             burst,
		maxActiveSessions: maxActiveSessions,
		nowFn:             func() time.Time { return time.Now().UTC() },
		buckets:           make(map[string]memoryBucket),
		sessions:          make(map[string]map[string]time.Time),
	}
}

func (m *MemoryLimiter) WithClock(nowFn func() time.Time) *MemoryLimiter {
	if nowFn != nil {
		m.nowFn = nowFn
	}
	return m
}

func (m *MemoryLimiter) Allow(_ context.Context, tenantID string) (Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn()
	refillPerMS := float64(m.ratePerMinute) / 60000.0
	b, ok := m.buckets[tenantID]
	if !ok {
		b = memoryBucket{tokens: float64(m.burst), updated: now}
	}
	elapsedMS := float64(now.Sub(b.updated).Milliseconds())
	if elapsedMS < 0 {
		elapsedMS = 0
	}
	b.tokens = math.Min(float64(m.burst), b.tokens+elapsedMS*refillPerMS)
	b.updated = now

	if b.tokens >= 1 {
		b.tokens -= 1
		m.buckets[tenantID] = b
		return Decision{
			Allowed:   true,
			Limit:     m.ratePerMinute,
			Remaining: int(math.Floor(b.tokens)),
		}, nil
	}
	m.buckets[tenantID] = b
	retryMS := math.Ceil((1 - b.tokens) / refillPerMS)
	return Decision{
		Allowed:    false,
		Limit:      m.ratePerMinute,
		Remaining:  0,
		RetryAfter: time.Duration(retryMS) * time.Millisecond,
	}, nil
}

func (m *MemoryLimiter) AcquireSession(_ context.Context, tenantID, sessionID string, ttl time.Duration) (QuotaDecision, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn()
	active := m.pruneLocked(tenantID, now)
	if _, exists := active[sessionID]; exists {
		active[sessionID] = now.Add(ttl)
		return QuotaDecision{Allowed: true, Limit: m.maxActiveSessions, Active: len(active)}, nil
	}
	if len(active) >= m.maxActiveSessions {
		return QuotaDecision{Allowed: false, Limit: m.maxActiveSessions, Active: len(active)}, nil
	}
	active[sessionID] = now.Add(ttl)
	return QuotaDecision{Allowed: true, Limit: m.maxActiveSessions, Active: len(active)}, nil
}

func (m *MemoryLimiter) RenewSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	_, err := m.AcquireSession(ctx, tenantID, sessionID, ttl)
	return err
}

func (m *MemoryLimiter) ReleaseSession(_ context.Context, tenantID, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if set, ok := m.sessions[tenantID]; ok {
		delete(set, sessionID)
	}
	return nil
}

func (m *MemoryLimiter) ActiveCount(_ context.Context, tenantID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pruneLocked(tenantID, m.nowFn())), nil
}

func (m *MemoryLimiter) pruneLocked(tenantID string, now time.Time) map[string]time.Time {
	set := m.sessions[tenantID]
	if set == nil {
		set = make(map[string]time.Time)
		m.sessions[tenantID] = set
		return set
	}
	for sid, exp := range set {
		if !now.Before(exp) {
			delete(set, sid)
		}
	}
	return set
}
