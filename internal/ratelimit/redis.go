package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// tokenBucketScript implements an atomic Redis TIME-backed per-tenant token bucket.
var tokenBucketScript = redis.NewScript(`
local clock = redis.call('TIME')
local now_ms = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local rate_per_minute = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local refill_per_ms = rate_per_minute / 60000

local values = redis.call('HMGET', KEYS[1], 'tokens', 'updated_at_ms')
local tokens = tonumber(values[1])
local updated_at_ms = tonumber(values[2])
if tokens == nil or updated_at_ms == nil then
  tokens = capacity
  updated_at_ms = now_ms
end
if now_ms < updated_at_ms then
  now_ms = updated_at_ms
end

tokens = math.min(capacity, tokens + (now_ms - updated_at_ms) * refill_per_ms)
local allowed = 0
local retry_after_ms = 0
if tokens >= 1 then
  allowed = 1
  tokens = tokens - 1
else
  retry_after_ms = math.ceil((1 - tokens) / refill_per_ms)
end

redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'updated_at_ms', tostring(now_ms))
local ttl_ms = math.max(60000, math.ceil((capacity / refill_per_ms) * 2))
redis.call('PEXPIRE', KEYS[1], ttl_ms)
return {allowed, math.floor(tokens), retry_after_ms}
`)

// activeQuotaAcquireScript maintains a TTL-indexed ZSET of active session IDs per
// tenant so crashed sessions expire automatically and quota acquisition is idempotent.
var activeQuotaAcquireScript = redis.NewScript(`
local clock = redis.call('TIME')
local now_ms = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local limit = tonumber(ARGV[1])
local session_id = ARGV[2]
local ttl_ms = tonumber(ARGV[3])
local expires_at_ms = now_ms + ttl_ms

redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now_ms)

local existing = redis.call('ZSCORE', KEYS[1], session_id)
if existing ~= false then
  redis.call('ZADD', KEYS[1], expires_at_ms, session_id)
  redis.call('PEXPIRE', KEYS[1], math.max(ttl_ms * 2, 60000))
  local active = redis.call('ZCARD', KEYS[1])
  return {1, active}
end

local active = redis.call('ZCARD', KEYS[1])
if active >= limit then
  return {0, active}
end

redis.call('ZADD', KEYS[1], expires_at_ms, session_id)
redis.call('PEXPIRE', KEYS[1], math.max(ttl_ms * 2, 60000))
return {1, active + 1}
`)

var activeQuotaCountScript = redis.NewScript(`
local clock = redis.call('TIME')
local now_ms = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now_ms)
return redis.call('ZCARD', KEYS[1])
`)

// RedisTokenBucket implements an atomic per-tenant RPM token bucket in Redis.
type RedisTokenBucket struct {
	client        redis.Scripter
	ratePerMinute int
	burst         int
}

func NewRedisTokenBucket(client redis.Scripter, ratePerMinute, burst int) (*RedisTokenBucket, error) {
	if client == nil {
		return nil, fmt.Errorf("redis client is required")
	}
	if ratePerMinute < 1 || burst < 1 {
		return nil, fmt.Errorf("ratePerMinute and burst must be positive")
	}
	return &RedisTokenBucket{
		client:        client,
		ratePerMinute: ratePerMinute,
		burst:         burst,
	}, nil
}

func (l *RedisTokenBucket) Allow(ctx context.Context, tenantID string) (Decision, error) {
	values, err := tokenBucketScript.Run(
		ctx,
		l.client,
		[]string{rateLimitKey(tenantID)},
		l.ratePerMinute,
		l.burst,
	).Int64Slice()
	if err != nil {
		return Decision{}, err
	}
	if len(values) != 3 {
		return Decision{}, fmt.Errorf("unexpected token bucket response length %d", len(values))
	}
	return Decision{
		Allowed:    values[0] == 1,
		Limit:      l.ratePerMinute,
		Remaining:  int(values[1]),
		RetryAfter: time.Duration(values[2]) * time.Millisecond,
	}, nil
}

// RedisSessionQuota enforces per-tenant maximum concurrent active sessions via Redis Lua ZSET.
type RedisSessionQuota struct {
	client            redis.UniversalClient
	maxActiveSessions int
}

func NewRedisSessionQuota(client redis.UniversalClient, maxActiveSessions int) (*RedisSessionQuota, error) {
	if client == nil {
		return nil, fmt.Errorf("redis client is required")
	}
	if maxActiveSessions < 1 {
		return nil, fmt.Errorf("maxActiveSessions must be positive")
	}
	return &RedisSessionQuota{
		client:            client,
		maxActiveSessions: maxActiveSessions,
	}, nil
}

func (q *RedisSessionQuota) AcquireSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) (QuotaDecision, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	values, err := activeQuotaAcquireScript.Run(
		ctx,
		q.client,
		[]string{sessionQuotaKey(tenantID)},
		q.maxActiveSessions,
		sessionID,
		ttl.Milliseconds(),
	).Int64Slice()
	if err != nil {
		return QuotaDecision{}, err
	}
	if len(values) != 2 {
		return QuotaDecision{}, fmt.Errorf("unexpected session quota response length %d", len(values))
	}
	return QuotaDecision{
		Allowed: values[0] == 1,
		Limit:   q.maxActiveSessions,
		Active:  int(values[1]),
	}, nil
}

func (q *RedisSessionQuota) RenewSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	_, err := q.AcquireSession(ctx, tenantID, sessionID, ttl)
	return err
}

func (q *RedisSessionQuota) ReleaseSession(ctx context.Context, tenantID, sessionID string) error {
	return q.client.ZRem(ctx, sessionQuotaKey(tenantID), sessionID).Err()
}

func (q *RedisSessionQuota) ActiveCount(ctx context.Context, tenantID string) (int, error) {
	v, err := activeQuotaCountScript.Run(ctx, q.client, []string{sessionQuotaKey(tenantID)}).Int64()
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

func rateLimitKey(tenantID string) string {
	sum := sha256.Sum256([]byte(tenantID))
	return "agent-sandbox:rpm:" + hex.EncodeToString(sum[:])
}

func sessionQuotaKey(tenantID string) string {
	sum := sha256.Sum256([]byte(tenantID))
	return "agent-sandbox:active-sessions:" + hex.EncodeToString(sum[:])
}
