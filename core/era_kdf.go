// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
)

const (
	KdfKeyLen   = 32
	KdfMaxField = 65536
	KdfMaxEra   = 1024
)

// DeriveEraKey derives a 32-byte era key with the five-field length-prefixed
// HKDF-SHA256 info string.
func DeriveEraKey(secret []byte, suiteID string, era int, habitatDigest, mlkemCTDigest []byte, purpose string) ([]byte, error) {
	if era < 0 {
		return nil, fmt.Errorf("era must be non-negative, got %d", era)
	}
	if era > KdfMaxEra {
		return nil, fmt.Errorf("era must be <= %d, got %d", KdfMaxEra, era)
	}
	fields := []struct {
		name  string
		value []byte
	}{
		{"suite_id", []byte(suiteID)},
		{"era", []byte(strconv.Itoa(era))},
		{"habitat_digest", habitatDigest},
		{"mlkem_ct_digest", mlkemCTDigest},
		{"purpose", []byte(purpose)},
	}
	info := make([]byte, 0)
	for _, f := range fields {
		if len(f.value) > KdfMaxField {
			return nil, fmt.Errorf("KDF info field too large: %d bytes (max %d)", len(f.value), KdfMaxField)
		}
		info = append(info, Uint32BE(uint32(len(f.value)))...)
		info = append(info, f.value...)
	}
	if len(habitatDigest) == 0 {
		return nil, errors.New("habitat_digest must be non-empty")
	}
	if len(mlkemCTDigest) == 0 {
		return nil, errors.New("mlkem_ct_digest must be non-empty")
	}
	return hkdf.Key(sha256.New, secret, nil, string(info), KdfKeyLen)
}

// RatchetStep advances a key with HKDF(salt=prev, ikm=empty, info=purpose:era).
func RatchetStep(prev []byte, era int, purpose string) ([]byte, error) {
	if purpose == "" {
		purpose = "era"
	}
	if era < 0 {
		return nil, fmt.Errorf("era must be non-negative, got %d", era)
	}
	if era > KdfMaxEra {
		return nil, fmt.Errorf("era must be <= %d, got %d", KdfMaxEra, era)
	}
	return hkdf.Key(sha256.New, []byte{}, prev, fmt.Sprintf("%s:%d", purpose, era), KdfKeyLen)
}

// EraKeyChain derives a forward chain beginning with DeriveEraKey and then
// RatchetStep for each subsequent era.
func EraKeyChain(secret []byte, eras []int, suiteID string, habitatDigest, mlkemCTDigest []byte, purpose string) (map[int][]byte, error) {
	if purpose == "" {
		purpose = "era"
	}
	out := make(map[int][]byte, len(eras))
	var prev []byte
	for i, era := range eras {
		if i == 0 {
			k, err := DeriveEraKey(secret, suiteID, era, habitatDigest, mlkemCTDigest, purpose)
			if err != nil {
				return nil, err
			}
			prev = k
		} else {
			k, err := RatchetStep(prev, era, purpose)
			if err != nil {
				return nil, err
			}
			prev = k
		}
		out[era] = append([]byte(nil), prev...)
	}
	return out, nil
}

// SHA256Hex returns the lower-case SHA-256 hex digest.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return BytesToHex(sum[:])
}
