// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	SurfacingSchema       = "bubble-surfacing-v1"
	SurfacingRecordType   = "bubble-surfacing-record-v1"
	SurfacingBurstType    = "bubble-burst-receipt-v1"
	SurfacingMaxReasonLen = 256
)

var (
	sfTokenRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sfHex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sfSurfacingKeys = map[string]bool{
		"schema": true, "type": true, "custodian_id": true, "domain": true,
		"share_commitment": true, "era": true, "counter": true,
	}
	sfBurstKeys = map[string]bool{
		"schema": true, "type": true, "custodian_id": true, "domain": true,
		"share_commitment": true, "era": true, "last_counter": true, "reason": true,
	}
)

// SurfacingError reports a surfacing or burst refusal.
type SurfacingError struct{ Message string }

func (e *SurfacingError) Error() string { return e.Message }

func sfToken(value string, name string) (string, error) {
	if !sfTokenRe.MatchString(value) {
		return "", &SurfacingError{Message: fmt.Sprintf("%s must be a token of 1-64 safe characters", name)}
	}
	return value, nil
}

func sfHex64(value string, name string) (string, error) {
	if !sfHex64Re.MatchString(value) {
		return "", &SurfacingError{Message: fmt.Sprintf("%s must be 64 lowercase hex characters", name)}
	}
	return value, nil
}

// Custodian is a registered custodian identity.
type Custodian struct {
	CustodianID     string
	Domain          string
	ShareCommitment string
	Public          *HybridPublicKey
}

// CustodianInput configures NewCustodian.
type CustodianInput struct {
	CustodianID     string
	Domain          string
	ShareCommitment string
	Public          *HybridPublicKey
}

// NewCustodian validates and constructs a Custodian.
func NewCustodian(input CustodianInput) (*Custodian, error) {
	if _, err := sfToken(input.CustodianID, "custodian_id"); err != nil {
		return nil, err
	}
	if _, err := sfToken(input.Domain, "domain"); err != nil {
		return nil, err
	}
	if _, err := sfHex64(input.ShareCommitment, "share_commitment"); err != nil {
		return nil, err
	}
	if input.Public == nil {
		return nil, &SurfacingError{Message: "custodian public key is required"}
	}
	return &Custodian{
		CustodianID: input.CustodianID, Domain: input.Domain,
		ShareCommitment: input.ShareCommitment, Public: input.Public,
	}, nil
}

// RegisterCustodian registers a fresh custodian bound to a new key pair.
func RegisterCustodian(custodianID, domain, shareCommitment string) (*Custodian, *HybridKeyPair, error) {
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		return nil, nil, err
	}
	custodian, err := NewCustodian(CustodianInput{
		CustodianID: custodianID, Domain: domain,
		ShareCommitment: shareCommitment, Public: keypair.Public(),
	})
	if err != nil {
		return nil, nil, err
	}
	return custodian, keypair, nil
}

func sfCheckPair(custodian *Custodian, keypair *HybridKeyPair) error {
	if custodian == nil {
		return &SurfacingError{Message: "custodian must be a registered Custodian"}
	}
	if keypair == nil || keypair.public == nil || !bpSamePublic(keypair.public, custodian.Public) {
		return &SurfacingError{Message: "keypair does not match custodian public key"}
	}
	return nil
}

func sfPublicID(key *HybridPublicKey) string {
	return fmt.Sprintf("%x\x00%x", key.Classical, key.PQC)
}

func sfReasonValid(value string) bool {
	return strings.TrimSpace(value) != "" && len(value) <= SurfacingMaxReasonLen
}

// MakeSurfacingRecord signs a surfacing record.
func MakeSurfacingRecord(custodian *Custodian, keypair *HybridKeyPair, era, counter int) (SignedStatement, error) {
	if err := sfCheckPair(custodian, keypair); err != nil {
		return nil, err
	}
	if era < 1 {
		return nil, &SurfacingError{Message: "era must be an integer >= 1"}
	}
	if counter < 1 {
		return nil, &SurfacingError{Message: "counter must be an integer >= 1"}
	}
	payload := map[string]any{
		"schema":           SurfacingSchema,
		"type":             SurfacingRecordType,
		"custodian_id":     custodian.CustodianID,
		"domain":           custodian.Domain,
		"share_commitment": custodian.ShareCommitment,
		"era":              era,
		"counter":          counter,
	}
	return SignPayload(keypair, payload, SignOptions{Era: era, SuiteID: ProductionSuite})
}

// MakeBurstReceipt signs a burst receipt.
func MakeBurstReceipt(custodian *Custodian, keypair *HybridKeyPair, era, lastCounter int, reason string) (SignedStatement, error) {
	if err := sfCheckPair(custodian, keypair); err != nil {
		return nil, err
	}
	if era < 1 {
		return nil, &SurfacingError{Message: "era must be an integer >= 1"}
	}
	if lastCounter < 0 {
		return nil, &SurfacingError{Message: "last_counter must be an integer >= 0"}
	}
	if !sfReasonValid(reason) {
		return nil, &SurfacingError{Message: "reason must be a non-empty bounded string"}
	}
	payload := map[string]any{
		"schema":           SurfacingSchema,
		"type":             SurfacingBurstType,
		"custodian_id":     custodian.CustodianID,
		"domain":           custodian.Domain,
		"share_commitment": custodian.ShareCommitment,
		"era":              era,
		"last_counter":     lastCounter,
		"reason":           reason,
	}
	return SignPayload(keypair, payload, SignOptions{Era: era, SuiteID: ProductionSuite})
}

// BurstVerifyOptions configures VerifyBurstReceipt.
type BurstVerifyOptions struct {
	ExpectedEra *int
}

// VerifyBurstReceipt verifies a burst receipt, failing closed.
func VerifyBurstReceipt(receipt any, custodian any, options ...BurstVerifyOptions) (result bool) {
	defer func() {
		if recover() != nil {
			result = false
		}
	}()
	cust, ok := custodian.(*Custodian)
	if !ok || cust == nil {
		return false
	}
	receiptMap, ok := bpAsMap(receipt)
	if !ok || receiptMap == nil {
		return false
	}
	payload, ok := bpAsMap(receiptMap["payload"])
	if !ok || payload == nil {
		return false
	}
	if len(payload) != len(sfBurstKeys) {
		return false
	}
	for key := range payload {
		if !sfBurstKeys[key] {
			return false
		}
	}
	era, ok := bpIntFromAny(payload["era"])
	if !ok || era < 1 {
		return false
	}
	var opts BurstVerifyOptions
	if len(options) > 0 {
		opts = options[0]
	}
	if opts.ExpectedEra != nil && *opts.ExpectedEra != era {
		return false
	}
	if !VerifySignedStatement(receipt, cust.Public, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: era}) {
		return false
	}
	if schema, _ := payload["schema"].(string); schema != SurfacingSchema {
		return false
	}
	if typ, _ := payload["type"].(string); typ != SurfacingBurstType {
		return false
	}
	custodianID, _ := payload["custodian_id"].(string)
	domain, _ := payload["domain"].(string)
	commitment, _ := payload["share_commitment"].(string)
	if custodianID != cust.CustodianID || domain != cust.Domain || commitment != cust.ShareCommitment {
		return false
	}
	reason, ok := payload["reason"].(string)
	if !ok || !sfReasonValid(reason) {
		return false
	}
	lastCounter, ok := bpIntFromAny(payload["last_counter"])
	if !ok || lastCounter < 0 {
		return false
	}
	return true
}

// SurfacingReport is the monitor evaluation result.
type SurfacingReport struct {
	Era                    int
	OK                     bool
	Surfaced               []string
	Missing                []string
	Quarantined            []string
	RequiresRotation       bool
	SharesDestroyed        bool
	DestructionIndependent bool
}

// ToDict returns the fixture-compatible mapping shape.
func (r *SurfacingReport) ToDict() map[string]any {
	return map[string]any{
		"era":                     r.Era,
		"ok":                      r.OK,
		"surfaced":                aqNonNilCopy(r.Surfaced),
		"missing":                 aqNonNilCopy(r.Missing),
		"quarantined":             aqNonNilCopy(r.Quarantined),
		"requires_rotation":       r.RequiresRotation,
		"shares_destroyed":        r.SharesDestroyed,
		"destruction_independent": r.DestructionIndependent,
	}
}

// SurfacingAnchorFunc is a digest anchor callback.
type SurfacingAnchorFunc func(digest string) (any, error)

type sfSurfacedEntry struct {
	digest string
	anchor map[string]any
}

// SurfacingMonitor tracks per-domain surfacing records.
type SurfacingMonitor struct {
	custodians    map[string]*Custodian
	requireAnchor bool
	lastCounter   map[string]int
	surfaced      map[string]sfSurfacedEntry
}

// NewSurfacingMonitor builds a monitor from a registry of custodians.
// requireAnchor defaults to true.
func NewSurfacingMonitor(registry any, requireAnchor ...bool) (*SurfacingMonitor, error) {
	source := make([]*Custodian, 0)
	switch r := registry.(type) {
	case map[string]*Custodian:
		for key, value := range r {
			if value == nil {
				return nil, &SurfacingError{Message: "registry entries must be Custodian objects"}
			}
			if key != value.CustodianID {
				return nil, &SurfacingError{Message: "registry keys must match custodian_id"}
			}
			source = append(source, value)
		}
	case map[string]any:
		for key, raw := range r {
			value, ok := raw.(*Custodian)
			if !ok || value == nil {
				return nil, &SurfacingError{Message: "registry entries must be Custodian objects"}
			}
			if key != value.CustodianID {
				return nil, &SurfacingError{Message: "registry keys must match custodian_id"}
			}
			source = append(source, value)
		}
	default:
		list, ok := bpAsList(registry)
		if !ok {
			return nil, &SurfacingError{Message: "registry must be a mapping or iterable"}
		}
		for _, raw := range list {
			value, ok := raw.(*Custodian)
			if !ok || value == nil {
				return nil, &SurfacingError{Message: "registry entries must be Custodian objects"}
			}
			source = append(source, value)
		}
	}
	custodians := map[string]*Custodian{}
	domains := map[string]bool{}
	publicKeys := map[string]bool{}
	for _, custodian := range source {
		if _, exists := custodians[custodian.CustodianID]; exists {
			return nil, &SurfacingError{Message: fmt.Sprintf("duplicate custodian: %s", custodian.CustodianID)}
		}
		if domains[custodian.Domain] {
			return nil, &SurfacingError{Message: fmt.Sprintf("duplicate custodian domain: %s", custodian.Domain)}
		}
		pid := sfPublicID(custodian.Public)
		if publicKeys[pid] {
			return nil, &SurfacingError{Message: "duplicate custodian public key across registry entries"}
		}
		custodians[custodian.CustodianID] = custodian
		domains[custodian.Domain] = true
		publicKeys[pid] = true
	}
	if len(custodians) == 0 {
		return nil, &SurfacingError{Message: "registry must not be empty"}
	}
	require := true
	if len(requireAnchor) > 0 {
		require = requireAnchor[0]
	}
	return &SurfacingMonitor{
		custodians: custodians, requireAnchor: require,
		lastCounter: map[string]int{}, surfaced: map[string]sfSurfacedEntry{},
	}, nil
}

func sfCallAnchor(anchor any, digest string) (receipt any, err error, callable bool) {
	var invoke func() (any, error)
	switch fn := anchor.(type) {
	case SurfacingAnchorFunc:
		invoke = func() (any, error) { return fn(digest) }
	case func(string) (any, error):
		invoke = func() (any, error) { return fn(digest) }
	case func(string) map[string]any:
		invoke = func() (any, error) { return fn(digest), nil }
	case func(string) (map[string]any, error):
		invoke = func() (any, error) { return fn(digest) }
	default:
		return nil, nil, false
	}
	callable = true
	defer func() {
		if recover() != nil {
			receipt = nil
			err = &SurfacingError{Message: "anchor panic"}
		}
	}()
	receipt, err = invoke()
	return receipt, err, callable
}

// Submit verifies, anchors and accepts a surfacing record.
func (m *SurfacingMonitor) Submit(record any, anchor any) (string, error) {
	recordMap, ok := bpAsMap(record)
	if !ok || recordMap == nil {
		return "", &SurfacingError{Message: "record must be a signed statement"}
	}
	payload, ok := bpAsMap(recordMap["payload"])
	if !ok || payload == nil {
		return "", &SurfacingError{Message: "malformed surfacing record payload"}
	}
	if len(payload) != len(sfSurfacingKeys) {
		return "", &SurfacingError{Message: "malformed surfacing record payload"}
	}
	for key := range payload {
		if !sfSurfacingKeys[key] {
			return "", &SurfacingError{Message: "malformed surfacing record payload"}
		}
	}
	custodianID, ok := payload["custodian_id"].(string)
	if !ok {
		return "", &SurfacingError{Message: "unregistered custodian"}
	}
	custodian, ok := m.custodians[custodianID]
	if !ok {
		return "", &SurfacingError{Message: "unregistered custodian"}
	}
	era, ok := bpIntFromAny(payload["era"])
	if !ok || era < 1 {
		return "", &SurfacingError{Message: "era must be an integer >= 1"}
	}
	counter, ok := bpIntFromAny(payload["counter"])
	if !ok || counter < 1 {
		return "", &SurfacingError{Message: "counter must be an integer >= 1"}
	}
	schema, _ := payload["schema"].(string)
	typ, _ := payload["type"].(string)
	if schema != SurfacingSchema || typ != SurfacingRecordType {
		return "", &SurfacingError{Message: "wrong surfacing schema or type"}
	}
	domain, _ := payload["domain"].(string)
	commitment, _ := payload["share_commitment"].(string)
	if domain != custodian.Domain || commitment != custodian.ShareCommitment {
		return "", &SurfacingError{Message: "record does not match registered custodian binding"}
	}
	if !VerifySignedStatement(record, custodian.Public, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: era}) {
		return "", &SurfacingError{Message: "surfacing signature is invalid"}
	}
	if last, exists := m.lastCounter[custodianID]; exists && counter <= last {
		return "", &SurfacingError{Message: "surfacing counter is not strictly increasing"}
	}
	digest, err := PayloadDigest(payload)
	if err != nil {
		return "", err
	}
	var anchorReceipt map[string]any
	if m.requireAnchor && anchor == nil {
		return "", &SurfacingError{Message: "an external anchor is required before acceptance"}
	}
	if anchor != nil {
		receipt, callErr, callable := sfCallAnchor(anchor, digest)
		if !callable {
			return "", &SurfacingError{Message: "anchor must be callable"}
		}
		if callErr != nil {
			return "", &SurfacingError{Message: "anchor failed; record refused"}
		}
		receiptMap, ok := bpAsMap(receipt)
		if !ok || receiptMap == nil {
			return "", &SurfacingError{Message: "anchor receipt must be a mapping"}
		}
		receiptDigest, _ := receiptMap["digest"].(string)
		if receiptDigest != digest {
			return "", &SurfacingError{Message: "anchor receipt does not bind this record"}
		}
		anchorID, ok := receiptMap["anchor_id"].(string)
		if !ok || strings.TrimSpace(anchorID) == "" {
			return "", &SurfacingError{Message: "anchor receipt must identify its anchor"}
		}
		anchorReceipt = make(map[string]any, len(receiptMap))
		for key, value := range receiptMap {
			anchorReceipt[key] = value
		}
	}
	m.lastCounter[custodianID] = counter
	m.surfaced[custodian.Domain+"\x00"+strconv.Itoa(era)] = sfSurfacedEntry{digest: digest, anchor: anchorReceipt}
	return digest, nil
}

// Evaluate reports surfacing completeness and quarantine for an era.
func (m *SurfacingMonitor) Evaluate(era int) (*SurfacingReport, error) {
	if era < 1 {
		return nil, &SurfacingError{Message: "era must be an integer >= 1"}
	}
	domainSet := map[string]bool{}
	for _, custodian := range m.custodians {
		domainSet[custodian.Domain] = true
	}
	domains := make([]string, 0, len(domainSet))
	for domain := range domainSet {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	surfaced := make([]string, 0)
	missing := make([]string, 0)
	for _, domain := range domains {
		if _, ok := m.surfaced[domain+"\x00"+strconv.Itoa(era)]; ok {
			surfaced = append(surfaced, domain)
		} else {
			missing = append(missing, domain)
		}
	}
	quarantined := append([]string(nil), missing...)
	if quarantined == nil {
		quarantined = []string{}
	}
	return &SurfacingReport{
		Era:                    era,
		OK:                     len(missing) == 0,
		Surfaced:               surfaced,
		Missing:                missing,
		Quarantined:            quarantined,
		RequiresRotation:       len(missing) > 0,
		SharesDestroyed:        false,
		DestructionIndependent: true,
	}, nil
}
