// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"crypto/sha256"
	"regexp"
	"strings"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	GermlineSchema       = "bubble-germline-soma-v1"
	GermlineRootBytes    = 32
	GermlineMaxReasonLen = 256
	GermlineRotationType = "germline-soma-rotation-v1"
	GermlineVetoType     = "germline-soma-veto-v1"
)

var (
	gsHex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gsVetoKeys = map[string]bool{
		"schema": true, "type": true, "action_digest": true, "era": true, "reason": true,
	}
)

// GermlineSomaError reports a germline/soma refusal.
type GermlineSomaError struct{ Message string }

func (e *GermlineSomaError) Error() string { return e.Message }

// RotationError reports a rotation approval refusal.
type RotationError struct{ Message string }

func (e *RotationError) Error() string { return e.Message }

func (e *RotationError) Unwrap() error { return &GermlineSomaError{Message: e.Message} }

func gsCommitment(root []byte) string {
	sum := sha256.Sum256(root)
	return core.BytesToHex(sum[:])
}

func gsRequireRoot(value []byte, name string) ([]byte, error) {
	if len(value) != GermlineRootBytes {
		return nil, &GermlineSomaError{Message: name + " must be exactly 32 bytes"}
	}
	return append([]byte(nil), value...), nil
}

func gsRequireReason(value string) (string, error) {
	if strings.TrimSpace(value) == "" || len(value) > GermlineMaxReasonLen {
		return "", &GermlineSomaError{Message: "reason must be a non-empty bounded string"}
	}
	return value, nil
}

// SomaState is the operational soma root state.
type SomaState struct {
	root       []byte
	Generation int
	Era        int
}

// SomaOptions configures CreateSoma; nil pointers select defaults.
type SomaOptions struct {
	Root       []byte
	Generation *int
	Era        *int
}

// NewSomaState validates and constructs a soma state.
func NewSomaState(root []byte, generation, era int) (*SomaState, error) {
	copied, err := gsRequireRoot(root, "soma root")
	if err != nil {
		return nil, err
	}
	if generation < 0 {
		return nil, &GermlineSomaError{Message: "generation must be a non-negative int"}
	}
	if era < 1 {
		return nil, &GermlineSomaError{Message: "era must be an integer >= 1"}
	}
	return &SomaState{root: copied, Generation: generation, Era: era}, nil
}

// CreateSomaRoot returns 32 random scope bytes.
func CreateSomaRoot() ([]byte, error) {
	return core.RandomBytes(GermlineRootBytes)
}

// CreateSoma creates a soma state, generating a random root when omitted.
func CreateSoma(options *SomaOptions) (*SomaState, error) {
	generation := 0
	era := 1
	var root []byte
	if options != nil {
		root = options.Root
		if options.Generation != nil {
			generation = *options.Generation
		}
		if options.Era != nil {
			era = *options.Era
		}
	}
	if root == nil {
		randomRoot, err := CreateSomaRoot()
		if err != nil {
			return nil, &GermlineSomaError{Message: "soma root generation failed"}
		}
		root = randomRoot
	}
	return NewSomaState(root, generation, era)
}

// Root returns a copy of the soma root.
func (s *SomaState) Root() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.root...)
}

// Commitment returns the soma root commitment.
func (s *SomaState) Commitment() string {
	if s == nil {
		return ""
	}
	return gsCommitment(s.root)
}

// EraKey returns the era key for the current era or an explicit era argument.
func (s *SomaState) EraKey(era ...int) ([]byte, error) {
	target := s.Era
	if len(era) > 0 {
		target = era[0]
	}
	if target < 1 {
		return nil, &GermlineSomaError{Message: "era must be an integer >= 1"}
	}
	key, err := core.KeyAt(s.root, target)
	if err != nil {
		return nil, &GermlineSomaError{Message: err.Error()}
	}
	return key, nil
}

// GermlineAuthority holds the governance key that signs rotations and vetoes.
type GermlineAuthority struct {
	keypair *HybridKeyPair
}

// CreateGermline builds a germline authority (random key when nil).
func CreateGermline(keypair *HybridKeyPair) (*GermlineAuthority, error) {
	if keypair == nil {
		generated, err := GenerateHybridKeyPair()
		if err != nil {
			return nil, err
		}
		keypair = generated
	}
	if keypair.public == nil {
		return nil, &GermlineSomaError{Message: "germline keypair is invalid"}
	}
	return &GermlineAuthority{keypair: keypair}, nil
}

// Public returns the governance public key.
func (g *GermlineAuthority) Public() *HybridPublicKey {
	if g == nil {
		return nil
	}
	return g.keypair.Public()
}

func (g *GermlineAuthority) String() string {
	return "GermlineAuthority(<governance key hidden>)"
}

// InnerKeypair returns the underlying hybrid key pair.
func (g *GermlineAuthority) InnerKeypair() *HybridKeyPair {
	if g == nil {
		return nil
	}
	return g.keypair
}

// ApproveRotation signs a germline rotation approval for the next soma root.
func ApproveRotation(germline *GermlineAuthority, soma *SomaState, newSomaRoot []byte, reason string) (SignedStatement, error) {
	if germline == nil || germline.keypair == nil {
		return nil, &GermlineSomaError{Message: "germline must be a GermlineAuthority"}
	}
	if soma == nil {
		return nil, &GermlineSomaError{Message: "soma must be a SomaState"}
	}
	newRoot, err := gsRequireRoot(newSomaRoot, "new soma root")
	if err != nil {
		return nil, err
	}
	if _, err := gsRequireReason(reason); err != nil {
		return nil, err
	}
	payload := map[string]any{
		"schema":         GermlineSchema,
		"type":           GermlineRotationType,
		"generation":     soma.Generation + 1,
		"old_commitment": soma.Commitment(),
		"new_commitment": gsCommitment(newRoot),
		"old_era":        soma.Era,
		"new_era":        soma.Era + 1,
		"reason":         reason,
	}
	return SignPayload(germline.keypair, payload, SignOptions{Era: soma.Era, SuiteID: ProductionSuite})
}

// ApplyRotation verifies a rotation approval and returns the rotated soma state.
func ApplyRotation(soma *SomaState, approval any, newSomaRoot []byte, germlinePublic any, expectedType ...string) (*SomaState, error) {
	expected := GermlineRotationType
	if len(expectedType) > 0 {
		expected = expectedType[0]
	}
	if soma == nil {
		return nil, &RotationError{Message: "soma must be a SomaState"}
	}
	if expected != GermlineRotationType {
		return nil, &RotationError{Message: "unsupported approval type"}
	}
	pub, ok := germlinePublic.(*HybridPublicKey)
	if !ok || pub == nil {
		return nil, &RotationError{Message: "germline public key is required"}
	}
	newRoot, err := gsRequireRoot(newSomaRoot, "new soma root")
	if err != nil {
		return nil, err
	}
	if !VerifySignedStatement(approval, pub, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: soma.Era}) {
		return nil, &RotationError{Message: "rotation approval signature is invalid"}
	}
	approvalMap, ok := bpAsMap(approval)
	if !ok {
		return nil, &RotationError{Message: "malformed rotation approval payload"}
	}
	payload, ok := bpAsMap(approvalMap["payload"])
	if !ok || payload == nil {
		return nil, &RotationError{Message: "malformed rotation approval payload"}
	}
	if schema, _ := payload["schema"].(string); schema != GermlineSchema {
		return nil, &RotationError{Message: "wrong approval schema or type"}
	}
	if typ, _ := payload["type"].(string); typ != GermlineRotationType {
		return nil, &RotationError{Message: "wrong approval schema or type"}
	}
	generation, ok := bpIntFromAny(payload["generation"])
	if !ok || generation != soma.Generation+1 {
		return nil, &RotationError{Message: "rotation generation is not the next generation"}
	}
	oldCommitment, _ := payload["old_commitment"].(string)
	if oldCommitment != soma.Commitment() {
		return nil, &RotationError{Message: "rotation approval names a different old soma"}
	}
	newCommitment, _ := payload["new_commitment"].(string)
	if newCommitment != gsCommitment(newRoot) {
		return nil, &RotationError{Message: "new soma root does not match approved commitment"}
	}
	oldEra, okOld := bpIntFromAny(payload["old_era"])
	newEra, okNew := bpIntFromAny(payload["new_era"])
	if !okOld || !okNew || oldEra != soma.Era || newEra != soma.Era+1 {
		return nil, &RotationError{Message: "rotation era transition is invalid"}
	}
	reason, ok := payload["reason"].(string)
	if !ok || strings.TrimSpace(reason) == "" || len(reason) > GermlineMaxReasonLen {
		return nil, &RotationError{Message: "rotation reason is invalid"}
	}
	return NewSomaState(newRoot, soma.Generation+1, soma.Era+1)
}

// ApprovalDigest returns the payload digest of a rotation approval.
func ApprovalDigest(approval any) (string, error) {
	approvalMap, ok := bpAsMap(approval)
	if !ok || approvalMap == nil {
		return "", &GermlineSomaError{Message: "malformed rotation approval payload"}
	}
	payload, ok := bpAsMap(approvalMap["payload"])
	if !ok || payload == nil {
		return "", &GermlineSomaError{Message: "malformed rotation approval payload"}
	}
	return PayloadDigest(payload)
}

// SignVeto signs a germline veto statement.
func SignVeto(germline *GermlineAuthority, actionDigest string, era int, reason string) (SignedStatement, error) {
	if germline == nil || germline.keypair == nil {
		return nil, &GermlineSomaError{Message: "germline must be a GermlineAuthority"}
	}
	if !gsHex64Re.MatchString(actionDigest) {
		return nil, &GermlineSomaError{Message: "action_digest must be 64 lowercase hex characters"}
	}
	if era < 1 {
		return nil, &GermlineSomaError{Message: "era must be an integer >= 1"}
	}
	if _, err := gsRequireReason(reason); err != nil {
		return nil, err
	}
	payload := map[string]any{
		"schema":        GermlineSchema,
		"type":          GermlineVetoType,
		"action_digest": actionDigest,
		"era":           era,
		"reason":        reason,
	}
	return SignPayload(germline.keypair, payload, SignOptions{Era: era, SuiteID: ProductionSuite})
}

// VetoVerifyOptions configures optional VerifyVeto checks.
type VetoVerifyOptions struct {
	ExpectedActionDigest *string
	ExpectedEra          *int
}

// VerifyVeto verifies a germline veto statement, failing closed.
func VerifyVeto(statement any, germlinePublic any, options ...VetoVerifyOptions) (result bool) {
	defer func() {
		if recover() != nil {
			result = false
		}
	}()
	stmt, ok := bpAsMap(statement)
	if !ok || stmt == nil {
		return false
	}
	payload, ok := bpAsMap(stmt["payload"])
	if !ok || payload == nil {
		return false
	}
	if len(payload) != len(gsVetoKeys) {
		return false
	}
	for key := range payload {
		if !gsVetoKeys[key] {
			return false
		}
	}
	if schema, _ := payload["schema"].(string); schema != GermlineSchema {
		return false
	}
	if typ, _ := payload["type"].(string); typ != GermlineVetoType {
		return false
	}
	actionDigest, ok := payload["action_digest"].(string)
	if !ok || !gsHex64Re.MatchString(actionDigest) {
		return false
	}
	era, ok := bpIntFromAny(payload["era"])
	if !ok || era < 1 {
		return false
	}
	reason, ok := payload["reason"].(string)
	if !ok || strings.TrimSpace(reason) == "" || len(reason) > GermlineMaxReasonLen {
		return false
	}
	var opts VetoVerifyOptions
	if len(options) > 0 {
		opts = options[0]
	}
	if opts.ExpectedActionDigest != nil && actionDigest != *opts.ExpectedActionDigest {
		return false
	}
	if opts.ExpectedEra != nil && era != *opts.ExpectedEra {
		return false
	}
	return VerifySignedStatement(statement, germlinePublic, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: era})
}
