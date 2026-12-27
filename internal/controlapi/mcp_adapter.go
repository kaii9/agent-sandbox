package controlapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
)

// CreateSessionForTenant implements mcpserver.Backend by delegating directly to
// the shared Control Plane orchestration layer (identical rate-limiting, quota,
// idempotency metrics, scheduling, and Lease CAS behavior as HTTP POST /v1/sessions).
func (s *Server) CreateSessionForTenant(ctx context.Context, tenantID string, in mcpserver.CreateInput) (mcpserver.CreateOutput, error) {
	policy := domain.DefaultEgressPolicy()
	if len(in.AllowDomains) > 0 {
		policy = domain.EgressPolicy{
			Mode:           domain.EgressModeAllowlist,
			AllowedDomains: in.AllowDomains,
		}
	}
	sess, _, _, err := s.createSession(ctx, tenantID, createSessionParams{
		Template:       domain.Template(in.Template),
		TTLSec:         in.TTLSec,
		IdleTimeoutSec: defaultIdleTimeoutSec,
		EgressPolicy:   policy,
		IdempotencyKey: in.IdempotencyKey,
	})
	if err != nil {
		return mcpserver.CreateOutput{}, err
	}
	return toMCPCreateOutput(sess), nil
}

// ExecForTenant implements mcpserver.Backend via the shared startExec + collectExecOutput path.
func (s *Server) ExecForTenant(ctx context.Context, tenantID string, in mcpserver.ExecInput) (mcpserver.ExecOutput, error) {
	h, _, _, err := s.startExec(ctx, tenantID, in.SessionID, execParams{
		Command:        in.Command,
		Cwd:            in.Cwd,
		TimeoutSec:     in.TimeoutSec,
		MaxOutputBytes: in.MaxOutputBytes,
	})
	if err != nil {
		return mcpserver.ExecOutput{}, err
	}
	res, err := s.collectExecOutput(h)
	if err != nil {
		return mcpserver.ExecOutput{}, err
	}
	return mcpserver.ExecOutput{
		ExecID:     res.ExecID,
		ExitCode:   res.ExitCode,
		Stdout:     res.Stdout,
		Stderr:     res.Stderr,
		Truncated:  res.Truncated,
		DurationMS: res.DurationMS,
		Status:     string(res.Status),
		ErrorCode:  string(res.ErrorCode),
	}, nil
}

// WriteFileForTenant implements mcpserver.Backend via the shared putFile path
// (including RPM rate limiting and lease/quota renewal).
func (s *Server) WriteFileForTenant(ctx context.Context, tenantID string, relPath string, data []byte) (mcpserver.WriteFileOutput, error) {
	sessionID := mcpserver.WriteSessionIDFromContext(ctx)
	res, _, _, err := s.putFile(ctx, tenantID, sessionID, relPath, bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return mcpserver.WriteFileOutput{}, err
	}
	return mcpserver.WriteFileOutput{
		Path:      res.Path,
		SizeBytes: res.SizeBytes,
		SHA256:    res.SHA256,
	}, nil
}

// ReadFileForTenant implements mcpserver.Backend via the shared openGetFile path
// (including RPM rate limiting and lease/quota renewal).
func (s *Server) ReadFileForTenant(ctx context.Context, tenantID string, sessionID, relPath string, maxBytes int64) ([]byte, string, error) {
	getStream, _, _, err := s.openGetFile(ctx, tenantID, sessionID, relPath, maxBytes)
	if err != nil {
		return nil, "", err
	}

	var buf bytes.Buffer
	var remoteSHA string
	for {
		chunk, recvErr := getStream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			return nil, "", fromGRPCError(recvErr)
		}
		if d := chunk.GetData(); len(d) > 0 {
			buf.Write(d)
		}
		if m := chunk.GetMeta(); m != nil && m.GetSha256() != "" {
			remoteSHA = m.GetSha256()
		}
	}
	if remoteSHA == "" {
		sum := sha256.Sum256(buf.Bytes())
		remoteSHA = hex.EncodeToString(sum[:])
	}
	return buf.Bytes(), remoteSHA, nil
}

// DestroySessionForTenant implements mcpserver.Backend via the shared destroySession path.
func (s *Server) DestroySessionForTenant(ctx context.Context, tenantID, sessionID string) (mcpserver.DestroyOutput, error) {
	destroyed, _, err := s.destroySession(ctx, tenantID, sessionID)
	if err != nil {
		return mcpserver.DestroyOutput{}, err
	}
	return mcpserver.DestroyOutput{
		SessionID: destroyed.SessionID,
		State:     string(destroyed.State),
		Destroyed: true,
	}, nil
}

func toMCPCreateOutput(s domain.Session) mcpserver.CreateOutput {
	out := mcpserver.CreateOutput{
		SessionID:   s.SessionID,
		State:       string(s.State),
		Source:      string(s.Source),
		ColdStartMS: s.ColdStartMS,
	}
	if s.LeaseExpiresAt != nil {
		out.ExpiresAt = s.LeaseExpiresAt.UTC().Format(time.RFC3339)
	}
	return out
}
