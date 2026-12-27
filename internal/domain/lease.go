package domain

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

const leaseTokenByteLen = 16 // 128-bit random fencing token -> 32 lowercase hex chars.

// NewLeaseToken generates a cryptographically random 128-bit hex fencing token.
func NewLeaseToken() (string, error) {
	var raw [leaseTokenByteLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate lease token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// IsValidLeaseToken reports whether token is a 32-character lowercase hex string.
func IsValidLeaseToken(token string) bool {
	if len(token) != leaseTokenByteLen*2 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}
