package controlapi

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
)

type tenantContextKey struct{}

// Authenticator resolves a caller's Bearer API key into an immutable tenant_id.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (tenantID string, ok bool)
}

// StaticKeyAuthenticator maps fixed API keys to tenant IDs using constant-time comparison.
type StaticKeyAuthenticator struct {
	entries []keyEntry
}

type keyEntry struct {
	apiKey   string
	tenantID string
}

// NewStaticKeyAuthenticator builds an authenticator from an apiKey -> tenantID map.
func NewStaticKeyAuthenticator(keys map[string]string) *StaticKeyAuthenticator {
	entries := make([]keyEntry, 0, len(keys))
	for k, v := range keys {
		if k != "" && v != "" {
			entries = append(entries, keyEntry{apiKey: k, tenantID: v})
		}
	}
	return &StaticKeyAuthenticator{entries: entries}
}

func (a *StaticKeyAuthenticator) Authenticate(_ context.Context, token string) (string, bool) {
	if token == "" {
		return "", false
	}
	var matchedTenant string
	found := false
	for _, entry := range a.entries {
		if subtle.ConstantTimeCompare([]byte(token), []byte(entry.apiKey)) == 1 {
			matchedTenant = entry.tenantID
			found = true
		}
	}
	return matchedTenant, found
}

// TenantIDFromContext retrieves the server-authenticated tenant ID from ctx.
func TenantIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(tenantContextKey{}).(string)
	return id, ok && id != ""
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(auth[7:])
}
