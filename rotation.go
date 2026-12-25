// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	RotationStateSchema    = "bubble-production-rotation-state-v1"
	RevocationSchema       = "bubble-production-revocation-v1"
	RevocationOwnerType    = "revocation-owner"
	RevocationQuorumType   = "revocation-quorum"
	rotationExpectedPrefix = "bubble-production-rotation-expected-v1|"
)

var (
	rotTokenRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	rotHexRe     = regexp.MustCompile(`^[0-9a-f]*$`)
	rotStateKeys = []string{
		"expected_items",
		"expected_mac",
		"finalized",
		"items",
		"new_commitment",
		"old_commitment",
		"plan_id",
		"retired",
		"schema",
	}
)

func rotIsHex(value any) (string, bool) {
	s, ok := value.(string)
	if !ok || len(s)%2 != 0 || !rotHexRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func rotRequireBoundedText(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || s == "" || len(s) > 256 {
		return "", &RotationError{Message: name + " must be bounded non-empty text"}
	}
	for _, r := range s {
		if r < 32 {
			return "", &RotationError{Message: name + " must be bounded non-empty text"}
		}
	}
	return s, nil
}

func rotSha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return core.BytesToHex(sum[:])
}

// RevocationPolicyOptions configures NewRevocationPolicy.
type RevocationPolicyOptions struct {
	OwnerPublic     any
	QuorumPublics   any
	QuorumThreshold any
}

// RevocationPolicy is the owner key plus distinct quorum signers.
type RevocationPolicy struct {
	OwnerPublic     *HybridPublicKey
	QuorumPublics   map[string]*HybridPublicKey
	QuorumThreshold int
}

func rotQuorumEntries(raw any) (map[string]any, bool) {
	switch value := raw.(type) {
	case map[string]any:
		if value == nil {
			return nil, false
		}
		return value, true
	case map[string]*HybridPublicKey:
		if value == nil {
			return nil, false
		}
		out := make(map[string]any, len(value))
		for k, v := range value {
			out[k] = v
		}
		return out, true
	}
	return nil, false
}

// NewRevocationPolicy validates and constructs a revocation policy.
func NewRevocationPolicy(options RevocationPolicyOptions) (*RevocationPolicy, error) {
	owner, ok := options.OwnerPublic.(*HybridPublicKey)
	if !ok || owner == nil {
		return nil, &RotationError{Message: "revocation owner_public must be a HybridPublicKey"}
	}
	entries, ok := rotQuorumEntries(options.QuorumPublics)
	if !ok || len(entries) == 0 {
		return nil, &RotationError{Message: "revocation quorum_publics must be a non-empty map"}
	}
	quorum := make(map[string]*HybridPublicKey, len(entries))
	seen := map[string]bool{}
	for keyID, raw := range entries {
		if !rotTokenRe.MatchString(keyID) {
			return nil, &RotationError{Message: "revocation quorum signer id is invalid"}
		}
		pub, ok := raw.(*HybridPublicKey)
		if !ok || pub == nil {
			return nil, &RotationError{Message: "revocation quorum public key is invalid"}
		}
		represented := core.BytesToHex(pub.Classical) + ":" + core.BytesToHex(pub.PQC)
		if seen[represented] {
			return nil, &RotationError{Message: "revocation quorum public keys must be distinct"}
		}
		seen[represented] = true
		quorum[keyID] = pub
	}
	threshold, ok := bpIntFromAny(options.QuorumThreshold)
	if !ok || threshold < 1 || threshold > len(entries) {
		return nil, &RotationError{Message: "revocation quorum threshold is invalid"}
	}
	return &RevocationPolicy{OwnerPublic: owner, QuorumPublics: quorum, QuorumThreshold: threshold}, nil
}

// RotationPlanOptions configures PlanRotation.
type RotationPlanOptions struct {
	Reason string
	Mode   string
}

// RotationPlan binds an old soma to a new root with a germline approval.
type RotationPlan struct {
	OldSoma      *SomaState
	Mode         string
	ActionDigest string
	newRoot      []byte
	approval     SignedStatement
}

// OldCommitment returns the old soma commitment.
func (p *RotationPlan) OldCommitment() string {
	if p == nil || p.OldSoma == nil {
		return ""
	}
	return p.OldSoma.Commitment()
}

// NewCommitment returns the commitment of the new root.
func (p *RotationPlan) NewCommitment() string {
	if p == nil {
		return ""
	}
	return rotSha256Hex(p.newRoot)
}

// NewRoot returns a copy of the new root.
func (p *RotationPlan) NewRoot() []byte {
	if p == nil {
		return nil
	}
	return append([]byte(nil), p.newRoot...)
}

// Approval returns the signed germline approval.
func (p *RotationPlan) Approval() SignedStatement {
	if p == nil {
		return nil
	}
	return p.approval
}

func (p *RotationPlan) String() string {
	if p == nil {
		return "RotationPlan(<nil>)"
	}
	oldEra := 0
	if p.OldSoma != nil {
		oldEra = p.OldSoma.Era
	}
	return "RotationPlan(mode=" + rotJSONString(p.Mode) + ", old_era=" + rotJSONInt(oldEra) + ", new_root=<redacted>)"
}

func rotJSONString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

func rotJSONInt(v int) string {
	return rotJSONStringInt(int64(v))
}

func rotJSONStringInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// PlanRotation creates a rotation plan and germline approval.
func PlanRotation(oldSoma *SomaState, newRoot []byte, germline *GermlineAuthority, options RotationPlanOptions) (*RotationPlan, error) {
	if oldSoma == nil {
		return nil, &RotationError{Message: "old_soma must be a SomaState"}
	}
	if len(newRoot) != 32 {
		return nil, &RotationError{Message: "new_root must be exactly 32 bytes"}
	}
	if germline == nil || germline.keypair == nil {
		return nil, &RotationError{Message: "germline must be a GermlineAuthority"}
	}
	mode := options.Mode
	if mode == "" {
		mode = "routine"
	}
	if mode != "routine" && mode != "revocation" {
		return nil, &RotationError{Message: "mode must be routine or revocation"}
	}
	approval, err := ApproveRotation(germline, oldSoma, newRoot, options.Reason)
	if err != nil {
		var gsErr *GermlineSomaError
		if errors.As(err, &gsErr) {
			return nil, &RotationError{Message: gsErr.Message}
		}
		return nil, err
	}
	digest, err := ApprovalDigest(approval)
	if err != nil {
		var gsErr *GermlineSomaError
		if errors.As(err, &gsErr) {
			return nil, &RotationError{Message: gsErr.Message}
		}
		return nil, err
	}
	return &RotationPlan{
		OldSoma:      oldSoma,
		Mode:         mode,
		ActionDigest: digest,
		newRoot:      append([]byte(nil), newRoot...),
		approval:     approval,
	}, nil
}

func rotRevocationPayload(plan *RotationPlan, statementType, reason string, signerID *string) (map[string]any, error) {
	if plan == nil {
		return nil, &RotationError{Message: "plan must be a RotationPlan"}
	}
	if plan.Mode != "revocation" {
		return nil, &RotationError{Message: "revocation authorization requires a revocation plan"}
	}
	reasonText, err := rotRequireBoundedText(reason, "reason")
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"schema":         RevocationSchema,
		"type":           statementType,
		"action_digest":  plan.ActionDigest,
		"old_commitment": plan.OldCommitment(),
		"new_commitment": plan.NewCommitment(),
		"mode":           "revocation",
		"reason":         reasonText,
	}
	if signerID != nil {
		if !rotTokenRe.MatchString(*signerID) {
			return nil, &RotationError{Message: "revocation signer_id is invalid"}
		}
		payload["signer_id"] = *signerID
	}
	return payload, nil
}

// SignOwnerAuthorization signs a revocation owner authorization.
func SignOwnerAuthorization(ownerKeypair *HybridKeyPair, plan *RotationPlan, reason string) (SignedStatement, error) {
	if ownerKeypair == nil || ownerKeypair.public == nil {
		return nil, &RotationError{Message: "owner signer must be a HybridKeyPair"}
	}
	payload, err := rotRevocationPayload(plan, RevocationOwnerType, reason, nil)
	if err != nil {
		return nil, err
	}
	return SignPayload(ownerKeypair, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
}

// SignQuorumAuthorization signs a revocation quorum authorization.
func SignQuorumAuthorization(quorumKeypair *HybridKeyPair, plan *RotationPlan, signerID, reason string) (SignedStatement, error) {
	if quorumKeypair == nil || quorumKeypair.public == nil {
		return nil, &RotationError{Message: "quorum signer must be a HybridKeyPair"}
	}
	payload, err := rotRevocationPayload(plan, RevocationQuorumType, reason, &signerID)
	if err != nil {
		return nil, err
	}
	return SignPayload(quorumKeypair, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
}

type rotationItem struct {
	OldBlob string
	NewBlob string
	Habitat string
}

type rotationState struct {
	Schema        string
	PlanID        string
	OldCommitment string
	NewCommitment string
	Items         map[string]rotationItem
	ExpectedItems []string
	ExpectedMAC   string
	Finalized     bool
	Retired       bool
}

// RotationManagerOptions configures NewRotationManager.
type RotationManagerOptions struct {
	OldShards        [][]byte
	OldMetadata      any
	NewShards        [][]byte
	NewMetadata      any
	GermlinePublic   *HybridPublicKey
	RevocationPolicy *RevocationPolicy
	StatePath        string
	NewVaultPath     string
}

// ResealBatchOptions configures ResealBatch.
type ResealBatchOptions struct {
	BatchSize any
}

// FinalizeOptions configures Finalize.
type FinalizeOptions struct {
	Vetoes               any
	OwnerAuthorization   any
	QuorumAuthorizations any
	OwnerApproval        bool
	RevocationQuorum     bool
}

// RotationManager performs resumable per-item re-seal with verification.
type RotationManager struct {
	mu               sync.Mutex
	plan             *RotationPlan
	oldShards        [][]byte
	oldMetadata      any
	newShards        [][]byte
	newMetadata      any
	germlinePublic   *HybridPublicKey
	revocationPolicy *RevocationPolicy
	statePath        string
	newVaultPath     string
	stateMacOK       bool
	finalizeChecked  bool
	state            *rotationState
}

func rotCopyShards(shards [][]byte) [][]byte {
	out := make([][]byte, len(shards))
	for i, shard := range shards {
		out[i] = append([]byte(nil), shard...)
	}
	return out
}

func rotCloneValue(value any) any {
	data, err := json.Marshal(value)
	if err != nil {
		return value
	}
	parsed, err := core.Loads(string(data))
	if err != nil {
		return value
	}
	return parsed
}

func rotReconstruct(shards [][]byte, metadata any) ([]byte, error) {
	return core.ReconstructRoot(shards, metadata)
}

// NewRotationManager validates shards against the plan and loads state.
func NewRotationManager(plan *RotationPlan, options RotationManagerOptions) (*RotationManager, error) {
	if plan == nil {
		return nil, &RotationError{Message: "plan must be a RotationPlan"}
	}
	if options.GermlinePublic == nil {
		return nil, &RotationError{Message: "germline_public is required"}
	}
	oldRoot, err := rotReconstruct(options.OldShards, options.OldMetadata)
	if err != nil {
		return nil, &RotationError{Message: "rotation shards do not match the plan"}
	}
	if rotSha256Hex(oldRoot) != plan.OldCommitment() {
		return nil, &RotationError{Message: "rotation old shards do not match the plan"}
	}
	newRoot, err := rotReconstruct(options.NewShards, options.NewMetadata)
	if err != nil {
		return nil, &RotationError{Message: "rotation shards do not match the plan"}
	}
	if rotSha256Hex(newRoot) != plan.NewCommitment() {
		return nil, &RotationError{Message: "rotation new shards do not match the approved root"}
	}
	statePath, err := filepath.Abs(options.StatePath)
	if err != nil {
		statePath = options.StatePath
	}
	newVaultPath := options.NewVaultPath
	if newVaultPath == "" {
		newVaultPath = statePath + ".vault"
	} else if abs, absErr := filepath.Abs(newVaultPath); absErr == nil {
		newVaultPath = abs
	}
	manager := &RotationManager{
		plan:             plan,
		oldShards:        rotCopyShards(options.OldShards),
		oldMetadata:      rotCloneValue(options.OldMetadata),
		newShards:        rotCopyShards(options.NewShards),
		newMetadata:      rotCloneValue(options.NewMetadata),
		germlinePublic:   options.GermlinePublic,
		revocationPolicy: options.RevocationPolicy,
		statePath:        statePath,
		newVaultPath:     newVaultPath,
		stateMacOK:       true,
	}
	state, err := manager.load()
	if err != nil {
		return nil, err
	}
	manager.state = state
	return manager, nil
}

func (m *RotationManager) String() string {
	return "RotationManager(<roots hidden>)"
}

func (m *RotationManager) initialState() *rotationState {
	return &rotationState{
		Schema:        RotationStateSchema,
		PlanID:        m.plan.ActionDigest,
		OldCommitment: m.plan.OldCommitment(),
		NewCommitment: m.plan.NewCommitment(),
		Items:         map[string]rotationItem{},
		ExpectedItems: []string{},
		ExpectedMAC:   "",
	}
}

func (m *RotationManager) expectedMac(expectedItems []string, items map[string]rotationItem) string {
	joined := make([]byte, 0)
	joined = append(joined, []byte(rotationExpectedPrefix)...)
	for i, shard := range m.newShards {
		if i > 0 {
			joined = append(joined, 0x7c)
		}
		joined = append(joined, shard...)
	}
	sum := sha256.Sum256(joined)
	key := sum[:]

	sortedExpected := append([]string(nil), expectedItems...)
	sort.Strings(sortedExpected)
	itemIDs := make([]string, 0, len(items))
	for id := range items {
		itemIDs = append(itemIDs, id)
	}
	sort.Strings(itemIDs)

	var b strings.Builder
	b.WriteString(`{"expected_items":[`)
	for i, id := range sortedExpected {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(rotJSONString(id))
	}
	b.WriteString(`],"items":{`)
	for i, id := range itemIDs {
		if i > 0 {
			b.WriteString(",")
		}
		entry := items[id]
		b.WriteString(rotJSONString(id))
		b.WriteString(`:{"habitat":`)
		b.WriteString(rotJSONString(entry.Habitat))
		b.WriteString(`,"new_blob":`)
		b.WriteString(rotJSONString(entry.NewBlob))
		b.WriteString(`,"old_blob":`)
		b.WriteString(rotJSONString(entry.OldBlob))
		b.WriteString("}")
	}
	b.WriteString(`},"plan_id":`)
	b.WriteString(rotJSONString(m.plan.ActionDigest))
	b.WriteString("}")

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(b.String()))
	return hex.EncodeToString(mac.Sum(nil))
}

func rotEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *RotationManager) load() (*rotationState, error) {
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m.initialState(), nil
		}
		return nil, &RotationError{Message: "rotation state is unreadable"}
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, &RotationError{Message: "rotation state is unreadable"}
	}
	record, ok := parsed.(map[string]any)
	if !ok || record == nil {
		return nil, &RotationError{Message: "rotation state is malformed or for another plan"}
	}
	rawKeys := make([]string, 0, len(record))
	for key := range record {
		rawKeys = append(rawKeys, key)
	}
	sort.Strings(rawKeys)
	if !rotEqualStrings(rawKeys, rotStateKeys) {
		return nil, &RotationError{Message: "rotation state is malformed or for another plan"}
	}
	schema, _ := record["schema"].(string)
	planID, _ := record["plan_id"].(string)
	oldCommit, _ := record["old_commitment"].(string)
	newCommit, _ := record["new_commitment"].(string)
	itemsRaw, itemsOK := record["items"].(map[string]any)
	expectedRaw, expectedOK := record["expected_items"].([]any)
	expectedMAC, macOK := record["expected_mac"].(string)
	finalized, finalizedOK := record["finalized"].(bool)
	retired, retiredOK := record["retired"].(bool)
	if schema != RotationStateSchema || planID != m.plan.ActionDigest ||
		oldCommit != m.plan.OldCommitment() || newCommit != m.plan.NewCommitment() ||
		!itemsOK || itemsRaw == nil || !expectedOK ||
		!macOK || !finalizedOK || !retiredOK {
		return nil, &RotationError{Message: "rotation state is malformed or for another plan"}
	}
	expectedItems := make([]string, 0, len(expectedRaw))
	seenExpected := map[string]bool{}
	for _, rawItem := range expectedRaw {
		item, ok := rawItem.(string)
		if !ok {
			return nil, &RotationError{Message: "rotation state is malformed or for another plan"}
		}
		if seenExpected[item] {
			return nil, &RotationError{Message: "rotation state is malformed or for another plan"}
		}
		seenExpected[item] = true
		expectedItems = append(expectedItems, item)
	}
	items := make(map[string]rotationItem, len(itemsRaw))
	for itemID, rawEntry := range itemsRaw {
		entry, ok := rawEntry.(map[string]any)
		if !ok || entry == nil {
			return nil, &RotationError{Message: "rotation state item is malformed"}
		}
		keys := make([]string, 0, len(entry))
		for key := range entry {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if !rotEqualStrings(keys, []string{"habitat", "new_blob", "old_blob"}) {
			return nil, &RotationError{Message: "rotation state item is malformed"}
		}
		oldBlob, okOld := rotIsHex(entry["old_blob"])
		newBlob, okNew := rotIsHex(entry["new_blob"])
		habitat, okHabitat := rotIsHex(entry["habitat"])
		if !okOld || !okNew || !okHabitat {
			return nil, &RotationError{Message: "rotation state item is malformed"}
		}
		items[itemID] = rotationItem{OldBlob: oldBlob, NewBlob: newBlob, Habitat: habitat}
	}
	state := &rotationState{
		Schema:        schema,
		PlanID:        planID,
		OldCommitment: oldCommit,
		NewCommitment: newCommit,
		Items:         items,
		ExpectedItems: expectedItems,
		ExpectedMAC:   expectedMAC,
		Finalized:     finalized,
		Retired:       retired,
	}
	if state.ExpectedMAC != m.expectedMac(state.ExpectedItems, state.Items) {
		m.stateMacOK = false
	}
	return state, nil
}

func (m *RotationManager) stateToMap(state *rotationState) map[string]any {
	items := make(map[string]any, len(state.Items))
	for id, entry := range state.Items {
		items[id] = map[string]any{
			"habitat":  entry.Habitat,
			"new_blob": entry.NewBlob,
			"old_blob": entry.OldBlob,
		}
	}
	expected := make([]any, 0, len(state.ExpectedItems))
	for _, item := range state.ExpectedItems {
		expected = append(expected, item)
	}
	return map[string]any{
		"schema":         state.Schema,
		"plan_id":        state.PlanID,
		"old_commitment": state.OldCommitment,
		"new_commitment": state.NewCommitment,
		"items":          items,
		"expected_items": expected,
		"expected_mac":   state.ExpectedMAC,
		"finalized":      state.Finalized,
		"retired":        state.Retired,
	}
}

func (m *RotationManager) save(state *rotationState) error {
	state.ExpectedMAC = m.expectedMac(state.ExpectedItems, state.Items)
	m.stateMacOK = true
	dir := filepath.Dir(m.statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &RotationError{Message: "rotation state could not be saved"}
	}
	temp := m.statePath + "." + rotUUID() + ".tmp"
	data, err := json.Marshal(m.stateToMap(state))
	if err != nil {
		return &RotationError{Message: "rotation state could not be saved"}
	}
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return &RotationError{Message: "rotation state could not be saved"}
	}
	writeErr := func() error {
		if err := WriteAllSync(int(f.Fd()), data); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(temp)
		return &RotationError{Message: "rotation state could not be saved"}
	}
	if err := os.Rename(temp, m.statePath); err != nil {
		_ = os.Remove(temp)
		return &RotationError{Message: "rotation state could not be saved"}
	}
	_ = FsyncDirectory(dir)
	_ = os.Chmod(m.statePath, 0o600)
	return nil
}

func rotUUID() string {
	rnd, err := core.RandomBytes(16)
	if err != nil {
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(rnd)
}

type resealInput struct {
	oldBlob []byte
	habitat []byte
}

func rotParseResealData(data any) (map[string]resealInput, []string, error) {
	out := map[string]resealInput{}
	switch value := data.(type) {
	case map[string]any:
		if value == nil {
			return nil, nil, &RotationError{Message: "data must be a mapping"}
		}
		for id, rawEntry := range value {
			entry, ok := bpAsMap(rawEntry)
			if !ok || entry == nil {
				return nil, nil, &RotationError{Message: "rotation item is malformed"}
			}
			keys := make([]string, 0, len(entry))
			for key := range entry {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if !rotEqualStrings(keys, []string{"habitat", "old_blob"}) {
				return nil, nil, &RotationError{Message: "rotation item is malformed"}
			}
			oldBlob, okOld := entry["old_blob"].([]byte)
			habitat, okHabitat := entry["habitat"].([]byte)
			if !okOld || !okHabitat {
				return nil, nil, &RotationError{Message: "rotation item is malformed"}
			}
			out[id] = resealInput{oldBlob: oldBlob, habitat: habitat}
		}
	case map[string]ResealItem:
		if value == nil {
			return nil, nil, &RotationError{Message: "data must be a mapping"}
		}
		for id, entry := range value {
			if entry.OldBlob == nil || entry.Habitat == nil {
				return nil, nil, &RotationError{Message: "rotation item is malformed"}
			}
			out[id] = resealInput{oldBlob: entry.OldBlob, habitat: entry.Habitat}
		}
	default:
		return nil, nil, &RotationError{Message: "data must be a mapping"}
	}
	ids := make([]string, 0, len(out))
	for id := range out {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return out, ids, nil
}

// ResealItem is a typed reseal input entry.
type ResealItem struct {
	OldBlob []byte
	Habitat []byte
}

func rotOpenWithShares(blob []byte, shards [][]byte, metadata any, era int, habitat []byte) (plaintext []byte, err error) {
	defer func() {
		if recover() != nil {
			plaintext = nil
			err = errors.New("open failed")
		}
	}()
	err = core.WithCustody(shards, metadata, func(custody *core.RootCustody) error {
		value, openErr := custody.Open(blob, era, habitat)
		if openErr != nil {
			return openErr
		}
		plaintext = value
		return nil
	})
	return plaintext, err
}

// ResealBatch re-seals up to batch_size new items and returns their ids.
func (m *RotationManager) ResealBatch(data any, options ...ResealBatchOptions) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	batchSize := 1
	if len(options) > 0 && options[0].BatchSize != nil {
		parsed, ok := bpIntFromAny(options[0].BatchSize)
		if !ok || parsed < 1 {
			return nil, &RotationError{Message: "batch_size must be a positive int"}
		}
		batchSize = parsed
	}
	inputs, expectedItems, err := rotParseResealData(data)
	if err != nil {
		return nil, err
	}
	if m.state.Finalized {
		return nil, &RotationError{Message: "rotation is already finalized"}
	}
	if m.state.Retired {
		return nil, &RotationError{Message: "rotation is already retired"}
	}
	if !m.stateMacOK {
		return nil, &RotationError{Message: "rotation expected item set is unauthenticated"}
	}
	mergedSet := map[string]bool{}
	for _, item := range m.state.ExpectedItems {
		mergedSet[item] = true
	}
	for _, item := range expectedItems {
		mergedSet[item] = true
	}
	merged := make([]string, 0, len(mergedSet))
	for item := range mergedSet {
		merged = append(merged, item)
	}
	sort.Strings(merged)
	if !rotEqualStrings(merged, m.state.ExpectedItems) {
		m.state.ExpectedItems = merged
		if err := m.save(m.state); err != nil {
			return nil, err
		}
	}
	done := make([]string, 0)
	for _, itemID := range expectedItems {
		if len(done) >= batchSize {
			break
		}
		input := inputs[itemID]
		if existing, exists := m.state.Items[itemID]; exists {
			if existing.OldBlob != core.BytesToHex(input.oldBlob) ||
				existing.Habitat != core.BytesToHex(input.habitat) {
				return nil, &RotationError{Message: "rotation existing item does not match supplied data"}
			}
			continue
		}
		plaintext, openErr := rotOpenWithShares(input.oldBlob, m.oldShards, m.oldMetadata, m.plan.OldSoma.Era, input.habitat)
		if openErr != nil {
			return nil, &RotationError{Message: "rotation re-seal failed"}
		}
		newBlob, sealErr := SealWithShares(plaintext, m.newVaultPath, m.newShards, m.newMetadata, m.plan.OldSoma.Era+1, input.habitat)
		if sealErr != nil {
			return nil, &RotationError{Message: "rotation re-seal failed"}
		}
		m.state.Items[itemID] = rotationItem{
			OldBlob: core.BytesToHex(input.oldBlob),
			NewBlob: core.BytesToHex(newBlob),
			Habitat: core.BytesToHex(input.habitat),
		}
		if err := m.save(m.state); err != nil {
			return nil, err
		}
		done = append(done, itemID)
	}
	return done, nil
}

func (m *RotationManager) verifyResealLocked() (int, error) {
	if !m.stateMacOK {
		return 0, &RotationError{Message: "rotation expected item set is unauthenticated"}
	}
	if len(m.state.Items) == 0 {
		return 0, &RotationError{Message: "no re-sealed items to verify"}
	}
	expected := map[string]bool{}
	for _, item := range m.state.ExpectedItems {
		expected[item] = true
	}
	if len(expected) == 0 || len(expected) != len(m.state.Items) {
		return 0, &RotationError{Message: "rotation item set is incomplete or unexpected"}
	}
	for id := range m.state.Items {
		if !expected[id] {
			return 0, &RotationError{Message: "rotation item set is incomplete or unexpected"}
		}
	}
	seenEntries := map[string]bool{}
	for _, entry := range m.state.Items {
		key := entry.OldBlob + "|" + entry.NewBlob + "|" + entry.Habitat
		if seenEntries[key] {
			return 0, &RotationError{Message: "rotation item entries are duplicated"}
		}
		seenEntries[key] = true
	}
	for _, entry := range m.state.Items {
		oldBlob, err := core.HexToBytes(entry.OldBlob)
		if err != nil {
			return 0, &RotationError{Message: "rotation verification failed"}
		}
		habitat, err := core.HexToBytes(entry.Habitat)
		if err != nil {
			return 0, &RotationError{Message: "rotation verification failed"}
		}
		oldPlain, err := rotOpenWithShares(oldBlob, m.oldShards, m.oldMetadata, m.plan.OldSoma.Era, habitat)
		if err != nil {
			return 0, &RotationError{Message: "rotation verification failed"}
		}
		newBlob, err := core.HexToBytes(entry.NewBlob)
		if err != nil {
			return 0, &RotationError{Message: "rotation verification failed"}
		}
		newPlain, err := OpenWithShares(newBlob, m.newVaultPath, m.newShards, m.newMetadata, m.plan.OldSoma.Era+1, habitat)
		if err != nil {
			return 0, &RotationError{Message: "rotation verification failed"}
		}
		if !bytes.Equal(oldPlain, newPlain) {
			return 0, &RotationError{Message: "rotation plaintext mismatch"}
		}
	}
	return len(m.state.Items), nil
}

// VerifyReseal opens every re-sealed item with both old and new shards.
func (m *RotationManager) VerifyReseal() (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	verified, err := m.verifyResealLocked()
	if err != nil {
		return nil, err
	}
	return map[string]any{"verified": verified}, nil
}

func (m *RotationManager) verifyRevocationStatement(statement any, publicKey *HybridPublicKey, statementType string, signerID *string) bool {
	if !VerifySignedStatement(statement, publicKey, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: 0}) {
		return false
	}
	stmt, ok := bpAsMap(statement)
	if !ok || stmt == nil {
		return false
	}
	payload, ok := bpAsMap(stmt["payload"])
	if !ok || payload == nil {
		return false
	}
	expectedKeys := []string{
		"schema", "type", "action_digest", "old_commitment", "new_commitment", "mode", "reason",
	}
	if signerID != nil {
		expectedKeys = append(expectedKeys, "signer_id")
	}
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	sortedExpected := append([]string(nil), expectedKeys...)
	sort.Strings(sortedExpected)
	if !rotEqualStrings(keys, sortedExpected) {
		return false
	}
	schema, _ := payload["schema"].(string)
	typ, _ := payload["type"].(string)
	actionDigest, _ := payload["action_digest"].(string)
	oldCommit, _ := payload["old_commitment"].(string)
	newCommit, _ := payload["new_commitment"].(string)
	mode, _ := payload["mode"].(string)
	if schema != RevocationSchema || typ != statementType ||
		actionDigest != m.plan.ActionDigest ||
		oldCommit != m.plan.OldCommitment() ||
		newCommit != m.plan.NewCommitment() ||
		mode != "revocation" {
		return false
	}
	if signerID != nil {
		value, _ := payload["signer_id"].(string)
		if value != *signerID {
			return false
		}
	}
	return true
}

func rotQuorumList(value any) ([]any, bool) {
	if value == nil {
		return nil, false
	}
	if _, isBytes := value.([]byte); isBytes {
		return nil, false
	}
	if list, ok := value.([]any); ok {
		return list, true
	}
	if list, ok := value.([]SignedStatement); ok {
		out := make([]any, len(list))
		for i, item := range list {
			out[i] = item
		}
		return out, true
	}
	return bpAsList(value)
}

func (m *RotationManager) checkRevocationAuthorization(ownerAuthorization any, quorumAuthorizations any) error {
	policy := m.revocationPolicy
	if policy == nil {
		return &RotationError{Message: "revocation policy is not configured"}
	}
	if !m.verifyRevocationStatement(ownerAuthorization, policy.OwnerPublic, RevocationOwnerType, nil) {
		return &RotationError{Message: "revocation owner authorization is invalid"}
	}
	quorum, ok := rotQuorumList(quorumAuthorizations)
	if !ok {
		return &RotationError{Message: "revocation quorum authorizations must be a sequence"}
	}
	seen := map[string]bool{}
	for _, statement := range quorum {
		stmt, _ := bpAsMap(statement)
		var signerID string
		if stmt != nil {
			if payload, ok := bpAsMap(stmt["payload"]); ok && payload != nil {
				if value, ok := payload["signer_id"].(string); ok {
					signerID = value
				}
			}
		}
		if signerID == "" {
			return &RotationError{Message: "revocation quorum authorization signer is invalid"}
		}
		pub, exists := policy.QuorumPublics[signerID]
		if !exists {
			return &RotationError{Message: "revocation quorum authorization signer is invalid"}
		}
		if seen[signerID] {
			return &RotationError{Message: "revocation quorum authorization duplicates a signer"}
		}
		if !m.verifyRevocationStatement(statement, pub, RevocationQuorumType, &signerID) {
			return &RotationError{Message: "revocation quorum authorization is invalid"}
		}
		seen[signerID] = true
	}
	if len(seen) < policy.QuorumThreshold {
		return &RotationError{Message: "revocation quorum authorization threshold not met"}
	}
	return nil
}

func (m *RotationManager) checkVetoes(vetoes any, ownerAuthorization, quorumAuthorizations any, ownerApproval, revocationQuorum bool) error {
	if vetoes == nil {
		vetoes = []any{}
	}
	list, ok := rotQuorumList(vetoes)
	if !ok {
		return &RotationError{Message: "vetoes must be a sequence"}
	}
	validVetoes := 0
	expectedDigest := m.plan.ActionDigest
	expectedEra := m.plan.OldSoma.Era
	for _, veto := range list {
		if !VerifyVeto(veto, m.germlinePublic, VetoVerifyOptions{
			ExpectedActionDigest: &expectedDigest,
			ExpectedEra:          &expectedEra,
		}) {
			return &RotationError{Message: "veto signature or binding is invalid"}
		}
		validVetoes++
	}
	if m.plan.Mode == "revocation" {
		if ownerApproval || revocationQuorum {
			return &RotationError{Message: "revocation requires signed owner and quorum proof, not caller booleans"}
		}
		if ownerAuthorization == nil {
			return &RotationError{Message: "revocation requires signed owner authorization"}
		}
		emptyQuorum := quorumAuthorizations == nil
		if !emptyQuorum {
			if quorumList, ok := rotQuorumList(quorumAuthorizations); ok && len(quorumList) == 0 {
				emptyQuorum = true
			}
		}
		if emptyQuorum {
			return &RotationError{Message: "revocation requires signed quorum authorizations"}
		}
		return m.checkRevocationAuthorization(ownerAuthorization, quorumAuthorizations)
	}
	if validVetoes > 0 {
		return &RotationError{Message: "rotation vetoed by governance"}
	}
	return nil
}

func (m *RotationManager) applyRotationLocked() (*SomaState, error) {
	newSoma, err := ApplyRotation(m.plan.OldSoma, m.plan.approval, m.plan.newRoot, m.germlinePublic)
	if err != nil {
		var rotErr *RotationError
		if errors.As(err, &rotErr) {
			return nil, rotErr
		}
		return nil, &RotationError{Message: err.Error()}
	}
	return newSoma, nil
}

// Finalize verifies the re-sealed items and applies the germline rotation.
func (m *RotationManager) Finalize(options ...FinalizeOptions) (*SomaState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var opts FinalizeOptions
	if len(options) > 0 {
		opts = options[0]
	}
	if m.state.Finalized {
		if !m.stateMacOK {
			return nil, &RotationError{Message: "rotation expected item set is unauthenticated"}
		}
		if err := m.checkVetoes(opts.Vetoes, opts.OwnerAuthorization, opts.QuorumAuthorizations, opts.OwnerApproval, opts.RevocationQuorum); err != nil {
			return nil, err
		}
		if _, err := m.verifyResealLocked(); err != nil {
			return nil, err
		}
		newSoma, err := m.applyRotationLocked()
		if err != nil {
			return nil, err
		}
		m.finalizeChecked = true
		return newSoma, nil
	}
	if m.state.Retired {
		return nil, &RotationError{Message: "rotation is already retired"}
	}
	if len(m.state.Items) == 0 {
		return nil, &RotationError{Message: "rotation has no re-sealed items"}
	}
	if err := m.checkVetoes(opts.Vetoes, opts.OwnerAuthorization, opts.QuorumAuthorizations, opts.OwnerApproval, opts.RevocationQuorum); err != nil {
		return nil, err
	}
	if _, err := m.verifyResealLocked(); err != nil {
		return nil, err
	}
	newSoma, err := m.applyRotationLocked()
	if err != nil {
		return nil, err
	}
	m.state.Finalized = true
	m.finalizeChecked = true
	if err := m.save(m.state); err != nil {
		return nil, err
	}
	return newSoma, nil
}

// RetireOldRoot logically retires the old root after finalize verification.
func (m *RotationManager) RetireOldRoot() (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.state.Finalized || !m.finalizeChecked {
		return nil, &RotationError{Message: "old root cannot be retired before finalize verification"}
	}
	if _, err := m.verifyResealLocked(); err != nil {
		return nil, err
	}
	m.state.Retired = true
	if err := m.save(m.state); err != nil {
		return nil, err
	}
	return map[string]any{
		"retired":              true,
		"old_shards_destroyed": false,
		"old_commitment":       m.plan.OldCommitment(),
	}, nil
}
