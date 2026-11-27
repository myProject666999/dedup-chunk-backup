package backup

// Digest identifies a chunk by its SHA-256 hash. Blocks are stored once per
// digest.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Digest is a SHA-256 digest of a chunk's contents.
type Digest [32]byte

// DigestOf returns the SHA-256 digest of data.
func DigestOf(data []byte) Digest {
	return Digest(sha256.Sum256(data))
}

// ParseDigest parses a 64-character hexadecimal digest.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	if len(s) != hex.EncodedLen(len(d)) {
		return d, fmt.Errorf("backup: digest %q has length %d, want 64", s, len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return d, fmt.Errorf("backup: digest %q is not hexadecimal: %w", s, err)
	}
	copy(d[:], b)
	return d, nil
}

// String returns the full 64-character lowercase hexadecimal form. This form
// is only for storage; logs and error messages must use Short.
func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// Short returns the first 8 hexadecimal characters, the only form permitted
// in logs and error messages.
func (d Digest) Short() string { return d.String()[:8] }

// IsZero reports whether d is the all-zero digest.
func (d Digest) IsZero() bool {
	var zero Digest
	return d == zero
}
