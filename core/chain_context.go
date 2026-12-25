// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// ReservedGenesisIDs are domain tags reserved by other factories.
var ReservedGenesisIDs = map[string]bool{"evm": true, "named": true}

// MakeHabitatDigestEvm binds an EVM chain by EIP-155 chainId.
func MakeHabitatDigestEvm(chainID uint64, name string) ([]byte, error) {
	if chainID == 0 {
		return nil, fmt.Errorf("chain_id must be a positive integer, got %d", chainID)
	}
	if name == "" || containsNUL(name) {
		return nil, fmt.Errorf("name must be a non-empty string without null bytes")
	}
	preimage := ConcatBytes([]byte("evm\x00"), Uint64BE(chainID), []byte{0}, []byte(name))
	sum := sha256.Sum256(preimage)
	return sum[:], nil
}

// MakeHabitatDigest hashes genesis_id || 0x00 || raw genesis hash.
func MakeHabitatDigest(genesisID, genesisHashB64 string) ([]byte, error) {
	if genesisID == "" {
		return nil, fmt.Errorf("genesis_id must be a non-empty string")
	}
	if containsNUL(genesisID) {
		return nil, fmt.Errorf("genesis_id must not contain null bytes; the null byte is used as a separator in the preimage and its presence would undermine the collision-resistance argument")
	}
	if ReservedGenesisIDs[genesisID] {
		return nil, fmt.Errorf("genesis_id %q is reserved as a domain tag by another factory", genesisID)
	}
	if genesisHashB64 == "" {
		return nil, fmt.Errorf("genesis_hash_b64 is not valid base64: empty input")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(genesisHashB64)
	if err != nil {
		return nil, fmt.Errorf("genesis_hash_b64 is not valid base64: %v", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("genesis hash must decode to 32 bytes, got %d", len(raw))
	}
	preimage := ConcatBytes([]byte(genesisID), []byte{0}, raw)
	sum := sha256.Sum256(preimage)
	return sum[:], nil
}

// MakeHabitatDigestNamed hashes named || 0x00 || canonicalName.
func MakeHabitatDigestNamed(canonicalName string) ([]byte, error) {
	if canonicalName == "" {
		return nil, fmt.Errorf("canonical_name must be a non-empty string")
	}
	if containsNUL(canonicalName) {
		return nil, fmt.Errorf("canonical_name must not contain null bytes")
	}
	preimage := ConcatBytes([]byte("named\x00"), []byte(canonicalName))
	sum := sha256.Sum256(preimage)
	return sum[:], nil
}

func containsNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}
