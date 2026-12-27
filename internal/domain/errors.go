package domain

import (
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/grpc/codes"
)

// ErrorCode is the unified structured error code shared across HTTP JSON, SSE,
// gRPC metadata, and MCP tool responses.
type ErrorCode string

const (
	ErrInvalidArgument     ErrorCode = "INVALID_ARGUMENT"
	ErrUnauthorized        ErrorCode = "UNAUTHORIZED"
	ErrIdempotencyConflict ErrorCode = "IDEMPOTENCY_CONFLICT"
	ErrRateLimited         ErrorCode = "RATE_LIMITED"
	ErrQuotaExceeded       ErrorCode = "QUOTA_EXCEEDED"
	ErrCapacityExhausted   ErrorCode = "CAPACITY_EXHAUSTED"
	ErrSessionNotActive    ErrorCode = "SESSION_NOT_ACTIVE"
	ErrLeaseFenced         ErrorCode = "LEASE_FENCED"
	ErrPathTraversal       ErrorCode = "PATH_TRAVERSAL"
	ErrTimeout             ErrorCode = "TIMEOUT"
	ErrOOMKilled           ErrorCode = "OOM_KILLED"
	ErrPidsExhausted       ErrorCode = "PIDS_EXHAUSTED"
	ErrEgressBlocked       ErrorCode = "EGRESS_BLOCKED"
	ErrOutputTruncated     ErrorCode = "OUTPUT_TRUNCATED"
	ErrNodeUnavailable     ErrorCode = "NODE_UNAVAILABLE"
)

// AllErrorCodes returns all 15 unified structured error codes defined in the spec.
func AllErrorCodes() []ErrorCode {
	return []ErrorCode{
		ErrInvalidArgument,
		ErrUnauthorized,
		ErrIdempotencyConflict,
		ErrRateLimited,
		ErrQuotaExceeded,
		ErrCapacityExhausted,
		ErrSessionNotActive,
		ErrLeaseFenced,
		ErrPathTraversal,
		ErrTimeout,
		ErrOOMKilled,
		ErrPidsExhausted,
		ErrEgressBlocked,
		ErrOutputTruncated,
		ErrNodeUnavailable,
	}
}

// AppError wraps a structured ErrorCode with a human-readable message and optional cause.
type AppError struct {
	Code    ErrorCode `json:"error_code"`
	Message string    `json:"message"`
	Cause   error     `json:"-"`
}

func NewError(code ErrorCode, message string) *AppError {
	return &AppError{Code: code, Message: message}
}

func WrapError(code ErrorCode, message string, cause error) *AppError {
	return &AppError{Code: code, Message: message, Cause: cause}
}

func (e *AppError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *AppError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// CodeOf extracts the structured ErrorCode from err if it wraps an *AppError.
func CodeOf(err error) (ErrorCode, bool) {
	var appErr *AppError
	if errors.As(err, &appErr) && appErr != nil && appErr.Code != "" {
		return appErr.Code, true
	}
	return "", false
}

// HTTPStatus maps a structured ErrorCode to its canonical HTTP status code.
func (c ErrorCode) HTTPStatus() int {
	switch c {
	case ErrInvalidArgument, ErrPathTraversal:
		return http.StatusBadRequest
	case ErrUnauthorized:
		return http.StatusUnauthorized
	case ErrEgressBlocked:
		return http.StatusForbidden
	case ErrIdempotencyConflict, ErrSessionNotActive, ErrLeaseFenced:
		return http.StatusConflict
	case ErrRateLimited, ErrQuotaExceeded:
		return http.StatusTooManyRequests
	case ErrOOMKilled, ErrPidsExhausted:
		return http.StatusUnprocessableEntity
	case ErrTimeout:
		return http.StatusGatewayTimeout
	case ErrCapacityExhausted, ErrNodeUnavailable:
		return http.StatusServiceUnavailable
	case ErrOutputTruncated:
		return http.StatusOK
	default:
		return http.StatusInternalServerError
	}
}

// GRPCCode maps a structured ErrorCode to its canonical gRPC status code.
func (c ErrorCode) GRPCCode() codes.Code {
	switch c {
	case ErrInvalidArgument, ErrPathTraversal:
		return codes.InvalidArgument
	case ErrUnauthorized:
		return codes.Unauthenticated
	case ErrEgressBlocked:
		return codes.PermissionDenied
	case ErrIdempotencyConflict:
		return codes.AlreadyExists
	case ErrSessionNotActive, ErrLeaseFenced:
		return codes.FailedPrecondition
	case ErrRateLimited, ErrQuotaExceeded, ErrCapacityExhausted, ErrOOMKilled, ErrPidsExhausted:
		return codes.ResourceExhausted
	case ErrTimeout:
		return codes.DeadlineExceeded
	case ErrNodeUnavailable:
		return codes.Unavailable
	case ErrOutputTruncated:
		return codes.OK
	default:
		return codes.Internal
	}
}
