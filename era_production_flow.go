// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// EraFlowError reports an ERA production flow refusal.
type EraFlowError struct{ Message string }

func (e *EraFlowError) Error() string { return e.Message }

// EraFlowCheck is one named boolean flow check.
type EraFlowCheck struct {
	Name string
	OK   bool
}

// EraFlowReport is the complete ERA flow report.
type EraFlowReport struct {
	OK                bool
	Checks            []EraFlowCheck
	InitialGeneration int
	RotatedGeneration int
	InitialEra        int
	RotatedEra        int
	Threshold         int
	Shares            int
	ProfileRefusals   []string
}

// ToDict returns the fixture-compatible mapping shape.
func (r *EraFlowReport) ToDict() map[string]any {
	checks := make([]any, 0, len(r.Checks))
	for _, check := range r.Checks {
		checks = append(checks, map[string]any{"name": check.Name, "ok": check.OK})
	}
	refusals := make([]string, len(r.ProfileRefusals))
	copy(refusals, r.ProfileRefusals)
	return map[string]any{
		"ok":                 r.OK,
		"checks":             checks,
		"initial_generation": r.InitialGeneration,
		"rotated_generation": r.RotatedGeneration,
		"initial_era":        r.InitialEra,
		"rotated_era":        r.RotatedEra,
		"threshold":          r.Threshold,
		"shares":             r.Shares,
		"profile_refusals":   refusals,
	}
}

// EraFlowReportToDict is the function form of EraFlowReport.ToDict.
func EraFlowReportToDict(r *EraFlowReport) map[string]any { return r.ToDict() }

// EraFlowOptions configures RunEraFlow; nil/empty values use defaults.
type EraFlowOptions struct {
	Habitat []byte
	Payload []byte
	Era     *int
	// TerminalCustodian, when non-nil, additionally exercises the
	// custodian-bound TerminalEraVault path on the rotated era.
	TerminalCustodian any
}

func efParseProfile(profile any) (*ProductionProfile, error) {
	switch v := profile.(type) {
	case *ProductionProfile:
		if v != nil {
			return v, nil
		}
		return nil, &EraFlowError{Message: "production profile refused: profile must be a mapping"}
	case ProductionProfile:
		copied := v
		return &copied, nil
	default:
		parsed, err := ProductionProfileFromMapping(profile)
		if err != nil {
			var policyErr *ProductionPolicyError
			if errors.As(err, &policyErr) {
				return nil, &EraFlowError{Message: "production profile refused: " + policyErr.Message}
			}
			return nil, err
		}
		return parsed, nil
	}
}

func efBuildTopology(profile *ProductionProfile, split *core.SplitRootResult) map[string]any {
	n := profile.Threshold.N
	providers := make([]string, len(profile.Providers))
	for i, provider := range profile.Providers {
		providers[i] = provider.ID
	}
	shares := make([]any, 0, n)
	for index := 0; index < n; index++ {
		commitment := split.Commitments[index]
		saltSum := sha256.Sum256(core.UTF8(fmt.Sprintf("flow-salt-%d-%s", index, commitment)))
		salt := core.BytesToHex(saltSum[:])
		nonceSum := sha256.Sum256(core.UTF8(fmt.Sprintf("flow-nonce-%d-%s", index, commitment)))
		nonce := core.BytesToHex(nonceSum[:])[:24]
		provider := providers[index%len(providers)]
		shares = append(shares, map[string]any{
			"share_id":         fmt.Sprintf("s%d", index+1),
			"custodian_id":     fmt.Sprintf("c%d", index+1),
			"domain":           fmt.Sprintf("d%d", index+1),
			"host":             fmt.Sprintf("h%d", index+1),
			"provider":         provider,
			"unlock_factor_id": fmt.Sprintf("u%d", index+1),
			"envelope": map[string]any{
				"version":     1,
				"kdf":         "argon2id",
				"kdf_floor":   19,
				"kdf_ceiling": 21,
				"salt":        salt,
				"nonce":       nonce,
			},
		})
	}
	return map[string]any{
		"schema":         TopologySchema,
		"version":        1,
		"domain_aliases": map[string]any{},
		"shares":         shares,
	}
}

type efCustodianEntry struct {
	custodian *Custodian
	keypair   *HybridKeyPair
}

func efCustodians(commitments []string) ([]efCustodianEntry, error) {
	entries := make([]efCustodianEntry, 0, len(commitments))
	for index, commitment := range commitments {
		custodian, keypair, err := RegisterCustodian(
			fmt.Sprintf("c%d", index+1),
			fmt.Sprintf("d%d", index+1),
			commitment,
		)
		if err != nil {
			return nil, err
		}
		entries = append(entries, efCustodianEntry{custodian: custodian, keypair: keypair})
	}
	return entries, nil
}

func efAnchor() SurfacingAnchorFunc {
	return func(digest string) (any, error) {
		return map[string]any{"anchor_id": "flow-anchor", "digest": digest}, nil
	}
}

func efSurface(entries []efCustodianEntry, era int) (*SurfacingMonitor, error) {
	registry := make(map[string]*Custodian, len(entries))
	for _, entry := range entries {
		registry[entry.custodian.CustodianID] = entry.custodian
	}
	monitor, err := NewSurfacingMonitor(registry)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		record, err := MakeSurfacingRecord(entry.custodian, entry.keypair, era, 1)
		if err != nil {
			return nil, err
		}
		if _, err := monitor.Submit(record, efAnchor()); err != nil {
			return nil, err
		}
	}
	return monitor, nil
}

type efQuorumResult struct {
	request    QuorumRequest
	registry   map[string]*Approver
	positiveOK bool
	phasesBind bool
}

func efQuorum(actionDigest string, era, threshold, count int, requestID, nonce string) (*efQuorumResult, error) {
	type entry struct {
		approver *Approver
		keypair  *HybridKeyPair
	}
	entries := make([]entry, 0, count)
	for index := 0; index < count; index++ {
		phase := "air"
		if index%2 == 0 {
			phase = "water"
		}
		approver, keypair, err := RegisterApprover(
			fmt.Sprintf("ap%d", index+1),
			fmt.Sprintf("d%d", index+1),
			phase,
		)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry{approver: approver, keypair: keypair})
	}
	registry := make(map[string]*Approver, len(entries))
	for _, item := range entries {
		registry[item.approver.ApproverID] = item.approver
	}
	request, err := CreateRequest(requestID, actionDigest, era, nonce)
	if err != nil {
		return nil, err
	}
	approvals := make([]SignedStatement, 0, len(entries))
	for _, item := range entries {
		approval, err := SignApproval(item.approver, item.keypair, request)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, approval)
	}
	minDomains := threshold
	positive, err := EvaluateQuorum(request, approvals, registry, QuorumOptions{
		Threshold: threshold, MinDomains: &minDomains,
	})
	if err != nil {
		return nil, err
	}
	waterEntries := make([]entry, 0)
	for _, item := range entries {
		if item.approver.Phase == "water" {
			waterEntries = append(waterEntries, item)
		}
	}
	waterRegistry := make(map[string]*Approver, len(waterEntries))
	for _, item := range waterEntries {
		waterRegistry[item.approver.ApproverID] = item.approver
	}
	waterApprovals := make([]SignedStatement, 0, len(waterEntries))
	for _, item := range waterEntries {
		approval, err := SignApproval(item.approver, item.keypair, request)
		if err != nil {
			return nil, err
		}
		waterApprovals = append(waterApprovals, approval)
	}
	one := 1
	negative, err := EvaluateQuorum(request, waterApprovals, waterRegistry, QuorumOptions{
		Threshold: 1, MinDomains: &one,
	})
	if err != nil {
		return nil, err
	}
	phasesBind := !negative.OK && bpContainsString(negative.Reasons, "missing_phase:air")
	return &efQuorumResult{
		request: request, registry: registry,
		positiveOK: positive.OK, phasesBind: phasesBind,
	}, nil
}

func efRaisesCustody(action func() error) bool {
	err := action()
	if err == nil {
		return false
	}
	var target *core.CustodyValidationError
	return errors.As(err, &target)
}

func efRaisesLifeOrVault(action func() error) bool {
	err := action()
	if err == nil {
		return false
	}
	var lifeErr *core.LifeError
	if errors.As(err, &lifeErr) {
		return true
	}
	var vaultErr *EraVaultError
	return errors.As(err, &vaultErr)
}

func efRaisesRotation(action func() error) bool {
	err := action()
	if err == nil {
		return false
	}
	var rotationErr *RotationError
	return errors.As(err, &rotationErr)
}

func efWrapTerminalFlowError(err error) error {
	if err == nil {
		return nil
	}
	var vaultErr *EraVaultError
	if errors.As(err, &vaultErr) {
		return &EraFlowError{Message: "terminal era flow refused: " + err.Error()}
	}
	var eraDestroyErr *core.EraDestroyError
	if errors.As(err, &eraDestroyErr) {
		return &EraFlowError{Message: "terminal era flow refused: " + err.Error()}
	}
	var custodianErr *core.CustodianError
	if errors.As(err, &custodianErr) {
		return &EraFlowError{Message: "terminal era flow refused: " + err.Error()}
	}
	return err
}

func efBytesEqual(a, b []byte) bool { return bytes.Equal(a, b) }

// RunEraFlow executes the complete ERA production flow with self-checks.
func RunEraFlow(profile any, options ...EraFlowOptions) (*EraFlowReport, error) {
	var opts EraFlowOptions
	if len(options) > 0 {
		opts = options[0]
	}
	habitat := opts.Habitat
	if habitat == nil {
		habitat = core.UTF8("flow-habitat")
	}
	payload := opts.Payload
	if payload == nil {
		payload = core.UTF8("complete ERA production flow payload")
	}
	era := 1
	if opts.Era != nil {
		era = *opts.Era
	}
	if len(habitat) == 0 {
		return nil, &EraFlowError{Message: "habitat must be non-empty bytes"}
	}
	if len(payload) == 0 {
		return nil, &EraFlowError{Message: "payload must be non-empty bytes"}
	}
	habitat = append([]byte(nil), habitat...)
	payload = append([]byte(nil), payload...)
	parsed, err := efParseProfile(profile)
	if err != nil {
		return nil, err
	}
	if parsed.Threshold.K < 2 || parsed.Threshold.N < 2 {
		return nil, &EraFlowError{Message: "complete flow requires threshold and share count >= 2"}
	}
	if len(parsed.Providers) == 0 {
		return nil, &EraFlowError{Message: "production profile refused: providers must be a non-empty bounded list"}
	}
	if era < 1 {
		return nil, &EraFlowError{Message: "era must be an integer >= 1"}
	}
	if era > core.LifeMaxEpoch {
		return nil, &EraFlowError{Message: "era exceeds supported maximum"}
	}
	vaultDir := ""
	rotatedVaultDir := ""
	terminalDir := ""
	defer func() {
		if vaultDir != "" {
			_ = os.RemoveAll(vaultDir)
		}
		if rotatedVaultDir != "" {
			_ = os.RemoveAll(rotatedVaultDir)
		}
		if terminalDir != "" {
			_ = os.RemoveAll(terminalDir)
		}
	}()
	checks := make([]EraFlowCheck, 0, 26)
	check := func(name string, condition bool) {
		checks = append(checks, EraFlowCheck{Name: name, OK: condition})
	}
	germline, err := CreateGermline(nil)
	if err != nil {
		return nil, err
	}
	soma, err := CreateSoma(&SomaOptions{Era: &era})
	if err != nil {
		return nil, err
	}
	k := parsed.Threshold.K
	n := parsed.Threshold.N
	split, err := core.SplitRoot(soma.Root(), k, n)
	if err != nil {
		return nil, err
	}
	topology := efBuildTopology(parsed, split)
	profileReport, err := ValidateProductionProfile(parsed, topology, nil, nil)
	if err != nil {
		return nil, err
	}
	if !profileReport.OK {
		return nil, &EraFlowError{Message: "production profile refused: " + strings.Join(profileReport.Refusals, ", ")}
	}
	check("production_profile_ready", true)

	commitments := split.Commitments
	shards := split.Shards
	metadata := split.Metadata
	check("root_split_matches_metadata",
		split.K == k && split.N == n && len(shards) == n && len(commitments) == n &&
			metadata.K == k && metadata.N == n && metadata.RootCommitment == split.RootCommitment)
	check("below_threshold_refused", efRaisesCustody(func() error {
		_, err := core.ReconstructRoot(shards[:k-1], metadata)
		return err
	}))
	tampered := append([]byte(nil), shards[0]...)
	tampered[len(tampered)-1] ^= 1
	check("tampered_shard_refused", efRaisesCustody(func() error {
		combined := make([][]byte, 0, k)
		combined = append(combined, tampered)
		combined = append(combined, shards[1:k]...)
		_, err := core.ReconstructRoot(combined, metadata)
		return err
	}))
	reconstructed, err := core.ReconstructRoot(shards[:k], metadata)
	if err != nil {
		return nil, err
	}
	check("reconstruct_matches_soma_root", efBytesEqual(reconstructed, soma.Root()))

	suiteID := "bubble-production-flow-v1"
	habitatDigestSum := sha256.Sum256(habitat)
	habitatDigest := habitatDigestSum[:]
	ctSum := sha256.Sum256(core.UTF8("flow-ct"))
	ctDigest := ctSum[:]
	purpose := "era"
	if err := core.WithCustody(shards[:k], metadata, func(custody *core.RootCustody) error {
		eraKey, err := custody.KeyAt(era)
		if err != nil {
			return err
		}
		somaEraKey, err := soma.EraKey(era)
		if err != nil {
			return err
		}
		lifeKey, err := core.KeyAt(soma.Root(), era)
		if err != nil {
			return err
		}
		check("era_key_matches_soma_and_bubble_life", efBytesEqual(eraKey, somaEraKey) && efBytesEqual(eraKey, lifeKey))
		derived, err := custody.DeriveEraKey(suiteID, era, habitatDigest, ctDigest, purpose)
		if err != nil {
			return err
		}
		expectedDerived, err := core.DeriveEraKey(soma.Root(), suiteID, era, habitatDigest, ctDigest, purpose)
		if err != nil {
			return err
		}
		otherHabitatSum := sha256.Sum256(core.UTF8("other-habitat"))
		otherCTSum := sha256.Sum256(core.UTF8("other-ct"))
		alterations := []struct {
			suite        string
			era          int
			habitat      []byte
			ct           []byte
			purposeValue string
		}{
			{"other-suite", era, habitatDigest, ctDigest, purpose},
			{suiteID, era + 1, habitatDigest, ctDigest, purpose},
			{suiteID, era, otherHabitatSum[:], ctDigest, purpose},
			{suiteID, era, habitatDigest, otherCTSum[:], purpose},
			{suiteID, era, habitatDigest, ctDigest, "other-purpose"},
		}
		allDiffer := true
		for _, alt := range alterations {
			altKey, err := custody.DeriveEraKey(alt.suite, alt.era, alt.habitat, alt.ct, alt.purposeValue)
			if err != nil {
				return err
			}
			if efBytesEqual(altKey, derived) {
				allDiffer = false
				break
			}
		}
		check("era_kdf_fields_bound", efBytesEqual(derived, expectedDerived) && allDiffer)
		return nil
	}); err != nil {
		return nil, err
	}

	vaultDir, err = os.MkdirTemp("", "bubble-era-flow-vault-")
	if err != nil {
		return nil, err
	}
	sealed, err := SealWithShares(payload, vaultDir, shards[:k], metadata, era, habitat)
	if err != nil {
		return nil, err
	}
	opened, err := OpenWithShares(sealed, vaultDir, shards[:k], metadata, era, habitat)
	if err != nil {
		return nil, err
	}
	check("era_seal_open_round_trip", efBytesEqual(opened, payload))
	check("wrong_era_and_habitat_refused",
		efRaisesLifeOrVault(func() error {
			_, err := OpenWithShares(sealed, vaultDir, shards[:k], metadata, era+1, habitat)
			return err
		}) &&
			efRaisesLifeOrVault(func() error {
				_, err := OpenWithShares(sealed, vaultDir, shards[:k], metadata, era, core.UTF8("wrong-habitat"))
				return err
			}))
	otherRoot, err := CreateSomaRoot()
	if err != nil {
		return nil, err
	}
	otherSplit, err := core.SplitRoot(otherRoot, k, n)
	if err != nil {
		return nil, err
	}
	check("cross_root_open_refused", efRaisesLifeOrVault(func() error {
		_, err := OpenWithShares(sealed, vaultDir, otherSplit.Shards[:k], otherSplit.Metadata, era, habitat)
		return err
	}))

	payloadSum := sha256.Sum256(payload)
	quorumResult, err := efQuorum(core.BytesToHex(payloadSum[:]), era, k, n, "flow-action", "flow-action-nonce")
	if err != nil {
		return nil, err
	}
	if !(quorumResult.positiveOK && quorumResult.phasesBind) {
		return nil, &EraFlowError{Message: "action quorum refused"}
	}
	check("quorum_requires_both_phases", quorumResult.positiveOK && quorumResult.phasesBind && len(quorumResult.registry) == n)

	entries, err := efCustodians(commitments)
	if err != nil {
		return nil, err
	}
	monitor, err := efSurface(entries, era)
	if err != nil {
		return nil, err
	}
	surfacingReport, err := monitor.Evaluate(era)
	if err != nil {
		return nil, err
	}
	check("surfacing_complete_for_era", surfacingReport.OK && len(surfacingReport.Missing) == 0)
	partialEntries := entries[:len(entries)-1]
	allRegistry := make(map[string]*Custodian, len(entries))
	for _, entry := range entries {
		allRegistry[entry.custodian.CustodianID] = entry.custodian
	}
	partialMonitor, err := NewSurfacingMonitor(allRegistry)
	if err != nil {
		return nil, err
	}
	for _, entry := range partialEntries {
		record, err := MakeSurfacingRecord(entry.custodian, entry.keypair, era, 1)
		if err != nil {
			return nil, err
		}
		if _, err := partialMonitor.Submit(record, efAnchor()); err != nil {
			return nil, err
		}
	}
	partialReport, err := partialMonitor.Evaluate(era)
	if err != nil {
		return nil, err
	}
	quarantineAligned := len(partialReport.Quarantined) == len(partialReport.Missing)
	if quarantineAligned {
		for i := range partialReport.Quarantined {
			if partialReport.Quarantined[i] != partialReport.Missing[i] {
				quarantineAligned = false
				break
			}
		}
	}
	noDestroy := true
	if monitorType := reflect.TypeOf(partialMonitor); monitorType != nil {
		if _, exists := monitorType.MethodByName("Destroy"); exists {
			noDestroy = false
		}
	}
	check("missing_surfacing_quarantines_without_destroying",
		!partialReport.OK &&
			len(partialReport.Missing) == 1 &&
			partialReport.Missing[0] == fmt.Sprintf("d%d", n) &&
			quarantineAligned &&
			partialReport.RequiresRotation &&
			!partialReport.SharesDestroyed &&
			partialReport.DestructionIndependent &&
			noDestroy)

	newRoot, err := CreateSomaRoot()
	if err != nil {
		return nil, err
	}
	approval, err := ApproveRotation(germline, soma, newRoot, "complete flow rotation")
	if err != nil {
		return nil, err
	}
	rotationDigestSum := sha256.Sum256(core.ConcatBytes(core.UTF8("rotation:"), newRoot))
	rotationQuorum, err := efQuorum(core.BytesToHex(rotationDigestSum[:]), soma.Era, k, n, "flow-rotation", "flow-rotation-nonce")
	if err != nil {
		return nil, err
	}
	if !(rotationQuorum.positiveOK && rotationQuorum.phasesBind) {
		return nil, &EraFlowError{Message: "rotation quorum refused"}
	}
	check("rotation_requires_quorum", rotationQuorum.positiveOK && rotationQuorum.phasesBind)
	check("rotation_approved_by_germline",
		efRaisesRotation(func() error {
			randomRoot, err := CreateSomaRoot()
			if err != nil {
				return err
			}
			_, err = ApplyRotation(soma, approval, randomRoot, germline.Public())
			return err
		}) &&
			efRaisesRotation(func() error {
				otherGermline, err := CreateGermline(nil)
				if err != nil {
					return err
				}
				_, err = ApplyRotation(soma, approval, newRoot, otherGermline.Public())
				return err
			}))
	rotated, err := ApplyRotation(soma, approval, newRoot, germline.Public())
	if err != nil {
		return nil, err
	}
	rotatedEraKey, err := rotated.EraKey(rotated.Era)
	if err != nil {
		return nil, err
	}
	rotatedLifeKey, err := core.KeyAt(rotated.Root(), rotated.Era)
	if err != nil {
		return nil, err
	}
	check("rotation_advances_lineage",
		rotated.Generation == soma.Generation+1 &&
			rotated.Era == soma.Era+1 &&
			rotated.Commitment() != soma.Commitment() &&
			efBytesEqual(rotatedEraKey, rotatedLifeKey))

	rotatedSplit, err := core.SplitRoot(rotated.Root(), k, n)
	if err != nil {
		return nil, err
	}
	rotatedVaultDir, err = os.MkdirTemp("", "bubble-era-flow-rotated-vault-")
	if err != nil {
		return nil, err
	}
	rotatedTopology := efBuildTopology(parsed, rotatedSplit)
	rotatedProfileReport, err := ValidateProductionProfile(parsed, rotatedTopology, nil, nil)
	if err != nil {
		return nil, err
	}
	check("production_profile_ready_after_rotation", rotatedProfileReport.OK)
	rotatedEntries, err := efCustodians(rotatedSplit.Commitments)
	if err != nil {
		return nil, err
	}
	rotatedMonitor, err := efSurface(rotatedEntries, rotated.Era)
	if err != nil {
		return nil, err
	}
	rotatedSurfacing, err := rotatedMonitor.Evaluate(rotated.Era)
	if err != nil {
		return nil, err
	}
	rotatedPayload := core.ConcatBytes(payload, core.UTF8("|rotated"))
	rotatedBlob, err := SealWithShares(rotatedPayload, rotatedVaultDir, rotatedSplit.Shards[:k], rotatedSplit.Metadata, rotated.Era, habitat)
	if err != nil {
		return nil, err
	}
	rotatedOpen, err := OpenWithShares(rotatedBlob, rotatedVaultDir, rotatedSplit.Shards[:k], rotatedSplit.Metadata, rotated.Era, habitat)
	if err != nil {
		return nil, err
	}
	check("rotated_split_and_seal_round_trip",
		rotatedSurfacing.OK &&
			efBytesEqual(rotatedOpen, rotatedPayload) &&
			rotatedSplit.RootCommitment != split.RootCommitment)
	oldOpensNew := efRaisesLifeOrVault(func() error {
		_, err := OpenWithShares(rotatedBlob, rotatedVaultDir, shards[:k], metadata, rotated.Era, habitat)
		return err
	})
	newOpensOld := efRaisesLifeOrVault(func() error {
		_, err := OpenWithShares(sealed, vaultDir, rotatedSplit.Shards[:k], rotatedSplit.Metadata, era, habitat)
		return err
	})
	openedOld, err := OpenWithShares(sealed, vaultDir, shards[:k], metadata, era, habitat)
	if err != nil {
		return nil, err
	}
	oldOpensOld := efBytesEqual(openedOld, payload)
	check("old_and_new_roots_are_domain_separated", oldOpensNew && newOpensOld)
	check("old_ciphertext_old_root_limit", oldOpensOld)

	rotatedPayloadSum := sha256.Sum256(rotatedPayload)
	rotatedQuorum, err := efQuorum(core.BytesToHex(rotatedPayloadSum[:]), rotated.Era, k, n, "flow-action-rotated", "flow-action-rotated-nonce")
	if err != nil {
		return nil, err
	}
	check("rotated_era_quorum_ok", rotatedQuorum.positiveOK)

	vaultKey, err := VaultKeyFromShares(rotatedSplit.Shards[:k], rotatedSplit.Metadata, habitat)
	if err != nil {
		return nil, err
	}
	record := map[string]any{
		"format":           core.EraVerifyFormat,
		"era":              rotated.Era,
		"epoch":            rotated.Era,
		"habitat":          core.BytesToHex(habitat),
		"blob":             base64.StdEncoding.EncodeToString(rotatedBlob),
		"plaintext_sha256": core.BytesToHex(rotatedPayloadSum[:]),
	}
	before, err := core.VerifySeal(record, rotatedVaultDir, vaultKey, VaultWindow)
	if err != nil {
		return nil, err
	}
	destroyed, err := core.ShredEra(rotatedVaultDir, rotated.Era, vaultKey, VaultWindow)
	if err != nil {
		return nil, err
	}
	after, err := core.VerifySeal(record, rotatedVaultDir, vaultKey, VaultWindow)
	if err != nil {
		return nil, err
	}
	destroyedContains := false
	for _, value := range destroyed {
		if int(value) == rotated.Era {
			destroyedContains = true
		}
	}
	check("era_store_shred_refuses_open",
		before.Status == "OPENED" &&
			destroyedContains &&
			after.Status == "REFUSED" &&
			strings.Contains(strings.ToLower(after.Reason), "destroyed"))
	check("shred_removes_store_copy_and_shares_cannot_rederive", efRaisesLifeOrVault(func() error {
		_, err := OpenWithShares(rotatedBlob, rotatedVaultDir, rotatedSplit.Shards[:k], rotatedSplit.Metadata, rotated.Era, habitat)
		return err
	}))

	if opts.TerminalCustodian != nil {
		terminalDir, err = os.MkdirTemp("", "bubble-era-flow-terminal-vault-")
		if err != nil {
			return nil, err
		}
		terminalVault, terr := NewTerminalEraVault(terminalDir, opts.TerminalCustodian, VaultWindow)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		terminalBlob, terr := terminalVault.Seal(rotatedPayload, rotated.Era, habitat)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		terminalOpened, terr := terminalVault.Open(terminalBlob, rotated.Era, habitat)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		check("terminal_era_custodian_round_trip", efBytesEqual(terminalOpened, rotatedPayload))
		indexPath := filepath.Join(terminalDir, "index.json")
		indexBackup, terr := os.ReadFile(indexPath)
		if terr != nil {
			return nil, terr
		}
		destroyedTerminal, terr := terminalVault.Destroy(rotated.Era)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		refusedAfterDestroy := false
		if _, openErr := terminalVault.Open(terminalBlob, rotated.Era, habitat); openErr != nil {
			var vaultErr *EraVaultError
			refusedAfterDestroy = errors.As(openErr, &vaultErr)
		}
		secondDestroy, terr := terminalVault.Destroy(rotated.Era)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		check("terminal_era_destroy_refused",
			destroyedTerminal && !secondDestroy && refusedAfterDestroy)
		if terr := os.WriteFile(indexPath, indexBackup, 0o600); terr != nil {
			return nil, terr
		}
		restoredTerminal, terr := NewTerminalEraVault(terminalDir, opts.TerminalCustodian, VaultWindow)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		restoredOpenRefused := false
		if _, openErr := restoredTerminal.Open(terminalBlob, rotated.Era, habitat); openErr != nil {
			var vaultErr *EraVaultError
			restoredOpenRefused = errors.As(openErr, &vaultErr)
		}
		restoredStatus, terr := restoredTerminal.Status(rotated.Era)
		if terr != nil {
			return nil, efWrapTerminalFlowError(terr)
		}
		check("terminal_era_backup_cannot_resurrect",
			restoredOpenRefused && restoredStatus == core.StatusDestroyed)
	}

	allOK := true
	for _, item := range checks {
		if !item.OK {
			allOK = false
		}
	}
	return &EraFlowReport{
		OK:                allOK,
		Checks:            checks,
		InitialGeneration: soma.Generation,
		RotatedGeneration: rotated.Generation,
		InitialEra:        era,
		RotatedEra:        rotated.Era,
		Threshold:         k,
		Shares:            n,
		ProfileRefusals:   []string{},
	}, nil
}

// AssertEraFlow refuses unless the flow report is valid and ok.
func AssertEraFlow(report any) error {
	switch value := report.(type) {
	case *EraFlowReport:
		if value == nil {
			return &EraFlowError{Message: "ERA production flow refused: invalid report"}
		}
		if value.OK {
			return nil
		}
		failed := make([]string, 0)
		for _, check := range value.Checks {
			if !check.OK {
				failed = append(failed, check.Name)
			}
		}
		message := strings.Join(failed, ", ")
		if message == "" {
			message = "not ok"
		}
		return &EraFlowError{Message: "ERA production flow refused: " + message}
	case EraFlowReport:
		return AssertEraFlow(&value)
	case map[string]any:
		if value == nil {
			return &EraFlowError{Message: "ERA production flow refused: invalid report"}
		}
		okVal, hasOK := value["ok"].(bool)
		checksRaw, hasChecks := value["checks"]
		checksList, isList := bpAsList(checksRaw)
		if !hasOK || !hasChecks || !isList {
			return &EraFlowError{Message: "ERA production flow refused: invalid report"}
		}
		if okVal {
			return nil
		}
		failed := make([]string, 0)
		for _, item := range checksList {
			checkMap, ok := bpAsMap(item)
			if !ok || checkMap == nil {
				continue
			}
			checkOK, _ := checkMap["ok"].(bool)
			if !checkOK {
				name, _ := checkMap["name"].(string)
				failed = append(failed, name)
			}
		}
		message := strings.Join(failed, ", ")
		if message == "" {
			message = "not ok"
		}
		return &EraFlowError{Message: "ERA production flow refused: " + message}
	default:
		return &EraFlowError{Message: "ERA production flow refused: invalid report"}
	}
}
