// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

const (
	CustodySeedLen    = 32
	CustodyVersion    = 1
	CustodyRootDomain = "bubble-era-root-v1|"
	CustodyMinShares  = 1
	CustodyMaxShares  = 255
)

var hex64Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// CustodyError is a root-custody refusal.
type CustodyError struct{ Message string }

func (e *CustodyError) Error() string { return e.Message }

// CustodyValidationError reports invalid custody metadata or shards.
type CustodyValidationError struct{ Message string }

func (e *CustodyValidationError) Error() string { return e.Message }

func custodyValErr(format string, args ...any) error {
	return &CustodyValidationError{Message: fmt.Sprintf(format, args...)}
}

// CustodyClosedError reports use of a closed root-custody context.
type CustodyClosedError struct{ Message string }

func (e *CustodyClosedError) Error() string { return e.Message }

// CustodyMetadata is the validated root-custody metadata.
type CustodyMetadata struct {
	Version        int
	K              int
	N              int
	Commitments    []string
	RootCommitment string
}

func rootCommitment(seed []byte, version, k, n int) []byte {
	preimage := ConcatBytes([]byte(CustodyRootDomain), []byte{byte(version), byte(k), byte(n)}, seed)
	sum := sha256.Sum256(preimage)
	return sum[:]
}

func intFromAny(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
		return 0, false
	case PyFloat:
		f := float64(n)
		if float64(int(f)) == f {
			return int(f), true
		}
		return 0, false
	case uint64:
		return int(n), true
	}
	return 0, false
}

// ValidateMetadata accepts a CustodyMetadata or its JSON map shape.
func ValidateMetadata(metadata any) (CustodyMetadata, error) {
	if meta, ok := metadata.(CustodyMetadata); ok {
		return validateCustodyStruct(meta)
	}
	obj, ok := metadata.(map[string]any)
	if !ok {
		return CustodyMetadata{}, custodyValErr("metadata must be a dict")
	}
	required := []string{"version", "k", "n", "commitments", "root_commitment"}
	missing := make([]string, 0)
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return CustodyMetadata{}, custodyValErr("metadata missing keys: [%s]", strings.Join(missing, ", "))
	}
	version, okV := intFromAny(obj["version"])
	k, okK := intFromAny(obj["k"])
	n, okN := intFromAny(obj["n"])
	if !okV || !okK || !okN {
		return CustodyMetadata{}, custodyValErr("metadata version, k and n must be integers")
	}
	rawCommitments, ok := obj["commitments"].([]any)
	if !ok {
		if list, ok2 := obj["commitments"].([]string); ok2 {
			rawCommitments = make([]any, len(list))
			for i, s := range list {
				rawCommitments[i] = s
			}
		} else {
			return CustodyMetadata{}, custodyValErr("metadata commitments must be a non-empty list")
		}
	}
	commitments := make([]string, len(rawCommitments))
	for i, c := range rawCommitments {
		s, ok := c.(string)
		if !ok {
			return CustodyMetadata{}, custodyValErr("metadata commitments must be 64-character hex strings")
		}
		commitments[i] = s
	}
	rootVal, ok := obj["root_commitment"].(string)
	if !ok {
		return CustodyMetadata{}, custodyValErr("metadata root_commitment must be a 64-character hex string")
	}
	return validateCustodyStruct(CustodyMetadata{Version: version, K: k, N: n, Commitments: commitments, RootCommitment: rootVal})
}

func validateCustodyStruct(meta CustodyMetadata) (CustodyMetadata, error) {
	if meta.Version != CustodyVersion {
		return CustodyMetadata{}, custodyValErr("unsupported custody version: %d", meta.Version)
	}
	if !(CustodyMinShares <= meta.K && meta.K <= meta.N && meta.N <= CustodyMaxShares) {
		return CustodyMetadata{}, custodyValErr("metadata k/n out of range")
	}
	if len(meta.Commitments) == 0 {
		return CustodyMetadata{}, custodyValErr("metadata commitments must be a non-empty list")
	}
	if len(meta.Commitments) != meta.N {
		return CustodyMetadata{}, custodyValErr("metadata commitments length must equal n")
	}
	for _, c := range meta.Commitments {
		if !hex64Re.MatchString(c) {
			return CustodyMetadata{}, custodyValErr("metadata commitments must be 64-character hex strings")
		}
	}
	if !hex64Re.MatchString(meta.RootCommitment) {
		return CustodyMetadata{}, custodyValErr("metadata root_commitment must be a 64-character hex string")
	}
	out := meta
	out.Commitments = append([]string(nil), meta.Commitments...)
	return out, nil
}

// SplitRootResult is the output of SplitRoot.
type SplitRootResult struct {
	Shards         [][]byte
	Commitments    []string
	K              int
	N              int
	Version        int
	RootCommitment string
	Metadata       CustodyMetadata
}

// SplitRoot splits a 32-byte root seed.
func SplitRoot(seed []byte, threshold, shares int) (*SplitRootResult, error) {
	if len(seed) != CustodySeedLen {
		return nil, custodyValErr("seed must be exactly 32 bytes")
	}
	if !(CustodyMinShares <= threshold && threshold <= shares && shares <= CustodyMaxShares) {
		return nil, custodyValErr("require 1 <= threshold <= shares <= 255")
	}
	parts, err := SplitSecret(seed, threshold, shares)
	if err != nil {
		return nil, custodyValErr("%v", err)
	}
	commit := rootCommitment(seed, CustodyVersion, threshold, shares)
	hexCommit := BytesToHex(commit)
	meta := CustodyMetadata{Version: CustodyVersion, K: threshold, N: shares, Commitments: append([]string(nil), parts.Commitments...), RootCommitment: hexCommit}
	return &SplitRootResult{
		Shards: parts.Shards, Commitments: parts.Commitments, K: threshold, N: shares,
		Version: CustodyVersion, RootCommitment: hexCommit, Metadata: meta,
	}, nil
}

// ReconstructRoot reconstructs and checks the 32-byte root.
func ReconstructRoot(shards [][]byte, metadata any) ([]byte, error) {
	meta, err := ValidateMetadata(metadata)
	if err != nil {
		return nil, err
	}
	raw, err := CombineVerified(shards, meta.K, meta.Commitments)
	if err != nil {
		return nil, custodyValErr("%v", err)
	}
	if len(raw) != CustodySeedLen {
		return nil, custodyValErr("reconstructed seed has the wrong length")
	}
	commit := rootCommitment(raw, meta.Version, meta.K, meta.N)
	expected, err := HexToBytes(strings.ToLower(meta.RootCommitment))
	if err != nil {
		return nil, custodyValErr("metadata root_commitment must be a 64-character hex string")
	}
	if !ConstantTimeEqual(commit, expected) {
		return nil, custodyValErr("root commitment mismatch")
	}
	return raw, nil
}

// RootCustody is a short-lived root reconstruction context.
type RootCustody struct {
	shards   [][]byte
	metadata any
	buffer   []byte
	active   bool
	closed   bool
}

// NewRootCustody stores shards and metadata; Enter reconstructs.
func NewRootCustody(shards [][]byte, metadata any) *RootCustody {
	copied := make([][]byte, len(shards))
	for i, s := range shards {
		copied[i] = append([]byte(nil), s...)
	}
	return &RootCustody{shards: copied, metadata: metadata}
}

func (c *RootCustody) String() string {
	return fmt.Sprintf("RootCustody(active=%t, closed=%t, root=<redacted>)", c.active, c.closed)
}

// Enter opens the custody context and reconstructs the root.
func (c *RootCustody) Enter() (*RootCustody, error) {
	if c.closed || c.active {
		return nil, &CustodyClosedError{Message: "custody context is closed or already active"}
	}
	c.active = true
	root, err := ReconstructRoot(c.shards, c.metadata)
	if err != nil {
		c.active = false
		c.closed = true
		c.buffer = nil
		return nil, err
	}
	c.buffer = root
	return c, nil
}

// Exit wipes and closes the context.
func (c *RootCustody) Exit() {
	if c.buffer != nil {
		for i := range c.buffer {
			c.buffer[i] = 0
		}
	}
	c.active = false
	c.closed = true
}

func (c *RootCustody) requireOpen() ([]byte, error) {
	if c.closed || !c.active || c.buffer == nil {
		return nil, &CustodyClosedError{Message: "custody context is not open"}
	}
	return c.buffer, nil
}

// KeyAt returns the root-derived key for an epoch.
func (c *RootCustody) KeyAt(era int) ([]byte, error) {
	root, err := c.requireOpen()
	if err != nil {
		return nil, err
	}
	return KeyAt(root, era)
}

// DeriveEraKey derives under the open root.
func (c *RootCustody) DeriveEraKey(suiteID string, era int, habitatDigest, mlkemCTDigest []byte, purpose string) ([]byte, error) {
	root, err := c.requireOpen()
	if err != nil {
		return nil, err
	}
	return DeriveEraKey(root, suiteID, era, habitatDigest, mlkemCTDigest, purpose)
}

// Seal is refused in v1.0.0.
func (c *RootCustody) Seal(_ []byte, _ int, _ []byte) ([]byte, error) {
	if _, err := c.requireOpen(); err != nil {
		return nil, err
	}
	return nil, custodyValErr("sealing under a root-derived key was removed in v1.0.0 (updated 2026-12-22); use EpochStore.create() and bubble_life.seal()")
}

// Open opens a blob using a root-derived epoch key.
func (c *RootCustody) Open(blob []byte, era int, habitat []byte) ([]byte, error) {
	key, err := c.KeyAt(era)
	if err != nil {
		return nil, err
	}
	return Open(key, blob, era, habitat)
}

// WithCustody runs callback inside an open custody context.
func WithCustody(shards [][]byte, metadata any, callback func(*RootCustody) error) error {
	c := NewRootCustody(shards, metadata)
	if _, err := c.Enter(); err != nil {
		return err
	}
	defer c.Exit()
	return callback(c)
}
