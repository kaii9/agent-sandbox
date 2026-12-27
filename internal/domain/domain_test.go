package domain_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"google.golang.org/grpc/codes"
)

func TestSessionStateMachineTransitions(t *testing.T) {
	t.Parallel()

	allowed := [][2]domain.SessionState{
		{domain.SessionStateCreating, domain.SessionStateActive},
		{domain.SessionStateCreating, domain.SessionStateDestroying},
		{domain.SessionStateCreating, domain.SessionStateFailed},
		{domain.SessionStateActive, domain.SessionStatePausing},
		{domain.SessionStateActive, domain.SessionStateDestroying},
		{domain.SessionStateActive, domain.SessionStateFailed},
		{domain.SessionStatePausing, domain.SessionStatePaused},
		{domain.SessionStatePausing, domain.SessionStateActive},
		{domain.SessionStatePausing, domain.SessionStateDestroying},
		{domain.SessionStatePausing, domain.SessionStateFailed},
		{domain.SessionStatePaused, domain.SessionStateResuming},
		{domain.SessionStatePaused, domain.SessionStateDestroying},
		{domain.SessionStatePaused, domain.SessionStateFailed},
		{domain.SessionStateResuming, domain.SessionStateActive},
		{domain.SessionStateResuming, domain.SessionStatePaused},
		{domain.SessionStateResuming, domain.SessionStateDestroying},
		{domain.SessionStateResuming, domain.SessionStateFailed},
		{domain.SessionStateDestroying, domain.SessionStateDestroyed},
		{domain.SessionStateDestroying, domain.SessionStateFailed},
		{domain.SessionStateFailed, domain.SessionStateDestroying},
	}
	for _, pair := range allowed {
		if !domain.CanTransitionSessionState(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be allowed", pair[0], pair[1])
		}
	}

	disallowed := [][2]domain.SessionState{
		{domain.SessionStateCreating, domain.SessionStatePaused},
		{domain.SessionStateActive, domain.SessionStatePaused},
		{domain.SessionStateActive, domain.SessionStateResuming},
		{domain.SessionStatePaused, domain.SessionStateActive},
		{domain.SessionStateDestroyed, domain.SessionStateActive},
		{domain.SessionStateDestroyed, domain.SessionStateDestroying},
		{domain.SessionStateFailed, domain.SessionStateActive},
	}
	for _, pair := range disallowed {
		if domain.CanTransitionSessionState(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be disallowed", pair[0], pair[1])
		}
	}

	if !domain.IsTerminalSessionState(domain.SessionStateDestroyed) || !domain.IsTerminalSessionState(domain.SessionStateFailed) {
		t.Fatal("DESTROYED and FAILED must be terminal states")
	}
	if domain.IsTerminalSessionState(domain.SessionStatePaused) || domain.IsTerminalSessionState(domain.SessionStateActive) {
		t.Fatal("ACTIVE and PAUSED must not be terminal states")
	}
}

func TestTemplatesValidation(t *testing.T) {
	t.Parallel()
	for _, tmpl := range domain.ValidTemplates() {
		if !domain.IsValidTemplate(tmpl) {
			t.Fatalf("template %q should be valid", tmpl)
		}
	}
	if domain.IsValidTemplate("custom-dockerfile") {
		t.Fatal("unsupported template accepted")
	}
}

func TestEgressPolicyNormalizeAndValidate(t *testing.T) {
	t.Parallel()

	def, err := (domain.EgressPolicy{}).NormalizeAndValidate()
	if err != nil || def.Mode != domain.EgressModeDenyAll {
		t.Fatalf("empty policy = %+v, %v; want deny_all", def, err)
	}

	if _, err := (domain.EgressPolicy{
		Mode:           domain.EgressModeDenyAll,
		AllowedDomains: []string{"pypi.org"},
	}).NormalizeAndValidate(); err == nil {
		t.Fatal("deny_all with domains should fail")
	}

	allow, err := (domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"PyPI.org.", "pypi.org", "registry.npmjs.org"},
	}).NormalizeAndValidate()
	if err != nil {
		t.Fatalf("valid allowlist failed: %v", err)
	}
	if len(allow.AllowedDomains) != 2 || allow.AllowedDomains[0] != "pypi.org" || allow.AllowedDomains[1] != "registry.npmjs.org" {
		t.Fatalf("unexpected normalized domains: %+v", allow.AllowedDomains)
	}
	if len(allow.AllowedPorts) != 2 || allow.AllowedPorts[0] != 80 || allow.AllowedPorts[1] != 443 {
		t.Fatalf("unexpected default ports: %+v", allow.AllowedPorts)
	}

	if _, err := (domain.EgressPolicy{
		Mode:           domain.EgressModeAllowlist,
		AllowedDomains: []string{"pypi.org"},
		AllowedPorts:   []int{22},
	}).NormalizeAndValidate(); err == nil {
		t.Fatal("non-80/443 egress port should fail")
	}
}

func TestLeaseTokenGenerationAndValidation(t *testing.T) {
	t.Parallel()

	first, err := domain.NewLeaseToken()
	if err != nil {
		t.Fatal(err)
	}
	second, err := domain.NewLeaseToken()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("generated identical lease tokens: %s", first)
	}
	if !domain.IsValidLeaseToken(first) || !domain.IsValidLeaseToken(second) {
		t.Fatalf("generated invalid lease tokens: %q, %q", first, second)
	}
	for _, bad := range []string{"", "short", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "ABCDEF0123456789abcdef0123456789"} {
		if domain.IsValidLeaseToken(bad) {
			t.Fatalf("expected invalid token %q to be rejected", bad)
		}
	}
}

func TestErrorCodesAndMappings(t *testing.T) {
	t.Parallel()
	all := domain.AllErrorCodes()
	if len(all) != 15 {
		t.Fatalf("got %d error codes, want 15", len(all))
	}
	for _, code := range all {
		if code.HTTPStatus() == http.StatusInternalServerError {
			t.Errorf("error code %s fell through to 500", code)
		}
		if code.GRPCCode() == codes.Internal {
			t.Errorf("error code %s fell through to Internal", code)
		}
	}
	if domain.ErrLeaseFenced.GRPCCode() != codes.FailedPrecondition {
		t.Fatalf("LEASE_FENCED gRPC code = %v, want FailedPrecondition", domain.ErrLeaseFenced.GRPCCode())
	}
	root := errors.New("boom")
	wrapped := domain.WrapError(domain.ErrLeaseFenced, "stale lease token", root)
	if !errors.Is(wrapped, root) {
		t.Fatal("AppError must unwrap underlying cause")
	}
	code, ok := domain.CodeOf(wrapped)
	if !ok || code != domain.ErrLeaseFenced {
		t.Fatalf("CodeOf = %q, %v; want LEASE_FENCED", code, ok)
	}
}
