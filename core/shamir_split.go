// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

const (
	GFPoly                 = 0x11b
	ShamirMaxShares        = 255
	ShamirCommitmentDomain = "bubble-shamir-v1|"
)

// ShamirError is the base Shamir refusal.
type ShamirError struct{ Message string }

func (e *ShamirError) Error() string { return e.Message }

// ShamirValidationError is a Shamir validation refusal.
type ShamirValidationError struct{ Message string }

func (e *ShamirValidationError) Error() string { return e.Message }

func shamirValErr(format string, args ...any) error {
	return &ShamirValidationError{Message: fmt.Sprintf(format, args...)}
}

func gfMul(a, b byte) byte {
	var res byte
	a &= 0xff
	bb := int(b)
	for bb != 0 {
		if bb&1 != 0 {
			res ^= a
		}
		hi := int(a) << 1
		if hi&0x100 != 0 {
			hi ^= GFPoly
		}
		a = byte(hi)
		bb >>= 1
	}
	return res & 0xff
}

func gfPow(a byte, exponent int) byte {
	result := byte(1)
	base := a & 0xff
	e := exponent
	for e != 0 {
		if e&1 != 0 {
			result = gfMul(result, base)
		}
		base = gfMul(base, base)
		e >>= 1
	}
	return result
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("inverse of 0 does not exist")
	}
	return gfPow(a, 254)
}

type parsedShards struct {
	raws     [][]byte
	xs       []byte
	payloads [][]byte
}

func parseShards(shards [][]byte, threshold int) (*parsedShards, error) {
	if threshold < 1 || threshold > ShamirMaxShares {
		return nil, shamirValErr("threshold must be between 1 and %d", ShamirMaxShares)
	}
	if len(shards) < threshold {
		return nil, shamirValErr("need at least %d shards to reconstruct, got %d", threshold, len(shards))
	}
	if len(shards) > ShamirMaxShares {
		return nil, shamirValErr("too many shards supplied: %d > %d", len(shards), ShamirMaxShares)
	}
	out := &parsedShards{}
	seen := make(map[byte]bool)
	shareLen := -1
	for _, raw := range shards {
		if len(raw) < 2 {
			return nil, shamirValErr("shard too short: expected x byte plus payload")
		}
		x := raw[0]
		if x == 0 {
			return nil, shamirValErr("shard x-coordinate 0 is reserved and refused")
		}
		if seen[x] {
			return nil, shamirValErr("duplicate x-coordinate in provided shards")
		}
		seen[x] = true
		payload := append([]byte(nil), raw[1:]...)
		if shareLen == -1 {
			shareLen = len(payload)
		} else if len(payload) != shareLen {
			return nil, shamirValErr("inconsistent shard sizes")
		}
		out.raws = append(out.raws, append([]byte(nil), raw...))
		out.xs = append(out.xs, x)
		out.payloads = append(out.payloads, payload)
	}
	return out, nil
}

func interpolate(xs []byte, payloads [][]byte) []byte {
	shareLen := len(payloads[0])
	out := make([]byte, shareLen)
	for idx := 0; idx < shareLen; idx++ {
		var secretByte byte
		for i := range xs {
			xi := xs[i]
			num := byte(1)
			den := byte(1)
			for j := range xs {
				if i == j {
					continue
				}
				xj := xs[j]
				num = gfMul(num, xj)
				den = gfMul(den, xi^xj)
			}
			li := gfMul(num, gfInv(den))
			secretByte ^= gfMul(payloads[i][idx], li)
		}
		out[idx] = secretByte
	}
	return out
}

// SplitResult is the output of Split.
type SplitResult struct {
	Shards      [][]byte
	Commitments []string
	N           int
	K           int
	Version     int
}

// SplitSecret splits secret into threshold-of-shares shards.
func SplitSecret(secret []byte, threshold, shares int) (*SplitResult, error) {
	if len(secret) == 0 {
		return nil, shamirValErr("secret must not be empty")
	}
	if !(1 <= threshold && threshold <= shares && shares <= ShamirMaxShares) {
		return nil, shamirValErr("invalid parameters: require 1 <= threshold <= shares <= %d", ShamirMaxShares)
	}
	coeffsPerByte := make([][]byte, len(secret))
	for i, b := range secret {
		coeffs := make([]byte, threshold)
		coeffs[0] = b
		if threshold > 1 {
			rnd, err := RandomBytes(threshold - 1)
			if err != nil {
				return nil, shamirValErr("random source failed: %v", err)
			}
			copy(coeffs[1:], rnd)
		}
		coeffsPerByte[i] = coeffs
	}
	shards := make([][]byte, 0, shares)
	for x := 1; x <= shares; x++ {
		shard := make([]byte, 1+len(secret))
		shard[0] = byte(x)
		for i, coeffs := range coeffsPerByte {
			y := coeffs[len(coeffs)-1]
			for k := len(coeffs) - 2; k >= 0; k-- {
				y = gfMul(y, byte(x)) ^ coeffs[k]
			}
			shard[i+1] = y
		}
		shards = append(shards, shard)
	}
	commitments := make([]string, len(shards))
	for i, shard := range shards {
		commitments[i] = ShamirCommitment(shard)
	}
	return &SplitResult{Shards: shards, Commitments: commitments, N: shares, K: threshold, Version: 1}, nil
}

// CombineShards reconstructs a secret from shards.
func CombineShards(shards [][]byte, threshold int) ([]byte, error) {
	parsed, err := parseShards(shards, threshold)
	if err != nil {
		return nil, err
	}
	return interpolate(parsed.xs, parsed.payloads), nil
}

// ShamirCommitment returns SHA-256("bubble-shamir-v1|" || shard) hex.
func ShamirCommitment(shard []byte) string {
	sum := sha256.Sum256(ConcatBytes([]byte(ShamirCommitmentDomain), shard))
	return BytesToHex(sum[:])
}

// VerifyShamirCommitment checks a shard against an expected hex digest.
func VerifyShamirCommitment(shard []byte, expected string) bool {
	return constantTimeStringEqual(ShamirCommitment(shard), strings.ToLower(expected))
}

// CombineVerified reconstructs only after matching each shard commitment.
func CombineVerified(shards [][]byte, threshold int, commitments []string) ([]byte, error) {
	parsed, err := parseShards(shards, threshold)
	if err != nil {
		return nil, err
	}
	if len(commitments) == 0 {
		return nil, shamirValErr("commitments must not be empty")
	}
	for i, raw := range parsed.raws {
		x := int(parsed.xs[i])
		if x > len(commitments) {
			return nil, shamirValErr("shard %d has no matching commitment at index %d", x, x-1)
		}
		expected := strings.ToLower(commitments[x-1])
		if !constantTimeStringEqual(ShamirCommitment(raw), expected) {
			return nil, shamirValErr("commitment mismatch for shard %d", x)
		}
	}
	return interpolate(parsed.xs, parsed.payloads), nil
}

func constantTimeStringEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
