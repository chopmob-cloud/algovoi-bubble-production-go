// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// UTF8 returns the UTF-8 bytes of s.
func UTF8(s string) []byte { return []byte(s) }

// BytesToHex returns lower-case hexadecimal.
func BytesToHex(b []byte) string { return hex.EncodeToString(b) }

// HexToBytes decodes a strictly hexadecimal string (even length, no whitespace).
func HexToBytes(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, errors.New("hex string must have even length")
	}
	for _, c := range []byte(s) {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return nil, errors.New("invalid hex")
		}
	}
	return hex.DecodeString(s)
}

// MustHexToBytes is HexToBytes for fixed fixture constants.
func MustHexToBytes(s string) []byte {
	b, err := HexToBytes(s)
	if err != nil {
		panic(err)
	}
	return b
}

// ConcatBytes concatenates byte slices without mutating the inputs.
func ConcatBytes(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Uint32BE encodes a uint32 big endian.
func Uint32BE(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

// Uint64BE encodes a uint64 big endian.
func Uint64BE(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

// RandomBytes returns length cryptographically random bytes.
func RandomBytes(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("invalid random length %d", length)
	}
	out := make([]byte, length)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ConstantTimeEqual compares equal-length slices without early exit.
func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
