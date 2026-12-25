// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"fmt"
	"math"
	"regexp"
	"sort"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	AmphibiousSchema       = "bubble-amphibious-quorum-v1"
	AmphibiousApprovalType = "bubble-amphibious-approval-v1"
	AmphibiousRequestType  = "bubble-amphibious-request-v1"
)

var (
	AmphibiousPhases = []string{"water", "air"}
	aqTokenRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	aqHex64Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	aqRequestKeys    = map[string]bool{
		"schema": true, "type": true, "request_id": true,
		"action_digest": true, "era": true, "nonce": true,
	}
	aqApprovalKeys = map[string]bool{
		"schema": true, "type": true, "request_id": true, "action_digest": true,
		"era": true, "nonce": true, "approver_id": true, "domain": true, "phase": true,
	}
)

// AmphibiousError reports an amphibious quorum refusal.
type AmphibiousError struct{ Message string }

func (e *AmphibiousError) Error() string { return e.Message }

// FoamPolicyError reports a foam margin policy refusal.
type FoamPolicyError struct{ Message string }

func (e *FoamPolicyError) Error() string { return e.Message }

func (e *FoamPolicyError) Unwrap() error { return &AmphibiousError{Message: e.Message} }

func aqIsPhase(phase string) bool {
	for _, candidate := range AmphibiousPhases {
		if phase == candidate {
			return true
		}
	}
	return false
}

func aqToken(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || !aqTokenRe.MatchString(s) {
		return "", &AmphibiousError{Message: fmt.Sprintf("%s must be a token of 1-64 safe characters", name)}
	}
	return s, nil
}

func aqHex64(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || !aqHex64Re.MatchString(s) {
		return "", &AmphibiousError{Message: fmt.Sprintf("%s must be 64 lowercase hex characters", name)}
	}
	return s, nil
}

// Approver is a registered quorum participant.
type Approver struct {
	ApproverID string
	Domain     string
	Phase      string
	Public     *HybridPublicKey
}

// ApproverInput configures NewApprover.
type ApproverInput struct {
	ApproverID string
	Domain     string
	Phase      string
	Public     *HybridPublicKey
}

// NewApprover validates and constructs an Approver.
func NewApprover(input ApproverInput) (*Approver, error) {
	if _, err := aqToken(input.ApproverID, "approver_id"); err != nil {
		return nil, err
	}
	if _, err := aqToken(input.Domain, "domain"); err != nil {
		return nil, err
	}
	if !aqIsPhase(input.Phase) {
		return nil, &AmphibiousError{Message: fmt.Sprintf("phase must be one of (%s)", joinPhases())}
	}
	if input.Public == nil {
		return nil, &AmphibiousError{Message: "approver public key is required"}
	}
	return &Approver{
		ApproverID: input.ApproverID, Domain: input.Domain,
		Phase: input.Phase, Public: input.Public,
	}, nil
}

func joinPhases() string {
	out := ""
	for i, phase := range AmphibiousPhases {
		if i > 0 {
			out += ", "
		}
		out += phase
	}
	return out
}

// RegisterApprover registers a fresh approver bound to a new key pair.
func RegisterApprover(approverID, domain, phase string) (*Approver, *HybridKeyPair, error) {
	if !aqIsPhase(phase) {
		return nil, nil, &AmphibiousError{Message: fmt.Sprintf("phase must be one of (%s)", joinPhases())}
	}
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		return nil, nil, err
	}
	approver, err := NewApprover(ApproverInput{
		ApproverID: approverID, Domain: domain, Phase: phase, Public: keypair.Public(),
	})
	if err != nil {
		return nil, nil, err
	}
	return approver, keypair, nil
}

// QuorumRequest is the request mapping shape.
type QuorumRequest = map[string]any

func aqCreateRequestRaw(requestID, actionDigest, era, nonce any) (QuorumRequest, error) {
	eraNum, ok := bpIntFromAny(era)
	if !ok || eraNum < 1 {
		return nil, &AmphibiousError{Message: "era must be an integer >= 1"}
	}
	id, err := aqToken(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	digest, err := aqHex64(actionDigest, "action_digest")
	if err != nil {
		return nil, err
	}
	nonceToken, err := aqToken(nonce, "nonce")
	if err != nil {
		return nil, err
	}
	return QuorumRequest{
		"schema":        AmphibiousSchema,
		"type":          AmphibiousRequestType,
		"request_id":    id,
		"action_digest": digest,
		"era":           eraNum,
		"nonce":         nonceToken,
	}, nil
}

// CreateRequest constructs a quorum request.
func CreateRequest(requestID, actionDigest string, era int, nonce string) (QuorumRequest, error) {
	return aqCreateRequestRaw(requestID, actionDigest, era, nonce)
}

func aqCheckRequest(request any) (QuorumRequest, error) {
	req, ok := bpAsMap(request)
	if !ok || req == nil || len(req) != len(aqRequestKeys) {
		return nil, &AmphibiousError{Message: "malformed request shape"}
	}
	for key := range req {
		if !aqRequestKeys[key] {
			return nil, &AmphibiousError{Message: "malformed request shape"}
		}
	}
	if schema, _ := req["schema"].(string); schema != AmphibiousSchema {
		return nil, &AmphibiousError{Message: "wrong request schema or type"}
	}
	if typ, _ := req["type"].(string); typ != AmphibiousRequestType {
		return nil, &AmphibiousError{Message: "wrong request schema or type"}
	}
	return aqCreateRequestRaw(req["request_id"], req["action_digest"], req["era"], req["nonce"])
}

// SignApproval signs an amphibious approval for a request.
func SignApproval(approver any, keypair *HybridKeyPair, request any) (SignedStatement, error) {
	registered, ok := approver.(*Approver)
	if !ok || registered == nil {
		return nil, &AmphibiousError{Message: "approver must be a registered Approver"}
	}
	if keypair == nil || keypair.public == nil || !bpSamePublic(keypair.public, registered.Public) {
		return nil, &AmphibiousError{Message: "keypair does not match approver public key"}
	}
	req, err := aqCheckRequest(request)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{}
	for key, value := range req {
		payload[key] = value
	}
	payload["type"] = AmphibiousApprovalType
	payload["approver_id"] = registered.ApproverID
	payload["domain"] = registered.Domain
	payload["phase"] = registered.Phase
	era, _ := bpIntFromAny(req["era"])
	return SignPayload(keypair, payload, SignOptions{Era: era, SuiteID: ProductionSuite})
}

// QuorumDecision is the result of EvaluateQuorum.
type QuorumDecision struct {
	OK        bool
	Reasons   []string
	Approvers []string
	Domains   []string
	Phases    []string
}

// ToDict returns the fixture-compatible mapping shape.
func (d *QuorumDecision) ToDict() map[string]any {
	return map[string]any{
		"ok":        d.OK,
		"reasons":   aqNonNilCopy(d.Reasons),
		"approvers": aqNonNilCopy(d.Approvers),
		"domains":   aqNonNilCopy(d.Domains),
		"phases":    aqNonNilCopy(d.Phases),
	}
}

func aqNonNilCopy(list []string) []string {
	out := make([]string, len(list))
	copy(out, list)
	return out
}

func aqRegistryMap(registry any) (map[string]*Approver, error) {
	result := map[string]*Approver{}
	switch r := registry.(type) {
	case map[string]*Approver:
		for key, value := range r {
			if value == nil {
				return nil, &AmphibiousError{Message: "registry entries must be Approver objects"}
			}
			if key != value.ApproverID {
				return nil, &AmphibiousError{Message: "registry keys must match approver_id"}
			}
			result[key] = value
		}
	case map[string]any:
		for key, raw := range r {
			value, ok := raw.(*Approver)
			if !ok || value == nil {
				return nil, &AmphibiousError{Message: "registry entries must be Approver objects"}
			}
			if key != value.ApproverID {
				return nil, &AmphibiousError{Message: "registry keys must match approver_id"}
			}
			result[key] = value
		}
	default:
		list, ok := bpAsList(registry)
		if !ok {
			return nil, &AmphibiousError{Message: "registry must be a mapping or iterable"}
		}
		for _, raw := range list {
			value, ok := raw.(*Approver)
			if !ok || value == nil {
				return nil, &AmphibiousError{Message: "registry entries must be Approver objects"}
			}
			if _, exists := result[value.ApproverID]; exists {
				return nil, &AmphibiousError{Message: fmt.Sprintf("duplicate registry approver: %s", value.ApproverID)}
			}
			result[value.ApproverID] = value
		}
	}
	seenPublic := map[string]bool{}
	for _, value := range result {
		publicID := core.BytesToHex(value.Public.Classical) + ":" + core.BytesToHex(value.Public.PQC)
		if seenPublic[publicID] {
			return nil, &AmphibiousError{Message: "duplicate approver public key across registry entries"}
		}
		seenPublic[publicID] = true
	}
	return result, nil
}

// QuorumOptions configures EvaluateQuorum.
type QuorumOptions struct {
	Threshold      int
	MinDomains     *int
	RequiredPhases []string // nil selects the default PHASES
}

func aqFailedDecision(reason string) *QuorumDecision {
	return &QuorumDecision{OK: false, Reasons: []string{reason}, Approvers: []string{}, Domains: []string{}, Phases: []string{}}
}

// EvaluateQuorum evaluates approvals against a registry and threshold policy.
func EvaluateQuorum(request any, approvals any, registry any, options QuorumOptions) (*QuorumDecision, error) {
	threshold := options.Threshold
	minDomains := threshold
	if options.MinDomains != nil {
		minDomains = *options.MinDomains
	}
	requiredPhases := AmphibiousPhases
	if options.RequiredPhases != nil {
		requiredPhases = options.RequiredPhases
	}
	if threshold < 1 {
		return nil, &AmphibiousError{Message: "threshold must be an integer >= 1"}
	}
	if minDomains < 1 {
		return nil, &AmphibiousError{Message: "min_domains must be an integer >= 1"}
	}
	if len(requiredPhases) == 0 {
		return nil, &AmphibiousError{Message: "required_phases must be a non-empty subset of PHASES"}
	}
	seenPhases := map[string]bool{}
	for _, phase := range requiredPhases {
		if !aqIsPhase(phase) {
			return nil, &AmphibiousError{Message: "required_phases must be a non-empty subset of PHASES"}
		}
		if seenPhases[phase] {
			return nil, &AmphibiousError{Message: "required_phases must not contain duplicates"}
		}
		seenPhases[phase] = true
	}
	req, err := aqCheckRequest(request)
	if err != nil {
		return aqFailedDecision("malformed_request"), nil
	}
	registryEntries, err := aqRegistryMap(registry)
	if err != nil {
		return aqFailedDecision("malformed_registry"), nil
	}
	list, ok := bpAsList(approvals)
	if !ok {
		return aqFailedDecision("malformed_approvals"), nil
	}
	reqEra, _ := bpIntFromAny(req["era"])
	reasons := []string{}
	seen := map[string]bool{}
	accepted := make([]*Approver, 0)
	for _, raw := range list {
		approvalMap, _ := bpAsMap(raw)
		var payload map[string]any
		if approvalMap != nil {
			if p, ok := bpAsMap(approvalMap["payload"]); ok {
				payload = p
			}
		}
		approverID := ""
		haveID := false
		if payload != nil {
			if id, ok := payload["approver_id"].(string); ok {
				approverID = id
				haveID = true
			}
		}
		label := "unknown"
		if haveID {
			label = approverID
		}
		if !haveID {
			reasons = append(reasons, "unregistered_approver:"+label)
			continue
		}
		approver, inRegistry := registryEntries[approverID]
		if !inRegistry {
			reasons = append(reasons, "unregistered_approver:"+label)
			continue
		}
		if seen[approverID] {
			reasons = append(reasons, "duplicate_approver:"+approverID)
			continue
		}
		seen[approverID] = true
		if !VerifySignedStatement(raw, approver.Public, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: reqEra}) {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		if payload == nil {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		if len(payload) != len(aqApprovalKeys) {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		keysOK := true
		for key := range payload {
			if !aqApprovalKeys[key] {
				keysOK = false
				break
			}
		}
		if !keysOK {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		mismatch := false
		for _, key := range []string{"schema", "request_id", "action_digest", "era", "nonce"} {
			if !bpValuesEqual(payload[key], req[key]) {
				mismatch = true
				break
			}
		}
		if mismatch {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		schema, _ := payload["schema"].(string)
		typ, _ := payload["type"].(string)
		payloadApproverID, _ := payload["approver_id"].(string)
		domain, _ := payload["domain"].(string)
		phase, _ := payload["phase"].(string)
		if schema != AmphibiousSchema || typ != AmphibiousApprovalType ||
			payloadApproverID != approver.ApproverID || domain != approver.Domain || phase != approver.Phase {
			reasons = append(reasons, "invalid_approval:"+approverID)
			continue
		}
		accepted = append(accepted, approver)
	}
	phasesRaw := make([]string, 0, len(accepted))
	domainsRaw := make([]string, 0, len(accepted))
	approversRaw := make([]string, 0, len(accepted))
	for _, approver := range accepted {
		phasesRaw = append(phasesRaw, approver.Phase)
		domainsRaw = append(domainsRaw, approver.Domain)
		approversRaw = append(approversRaw, approver.ApproverID)
	}
	phases := bpUniqueSorted(phasesRaw)
	domains := bpUniqueSorted(domainsRaw)
	requiredSorted := append([]string(nil), requiredPhases...)
	sort.Strings(requiredSorted)
	for _, phase := range requiredSorted {
		if !bpContainsString(phases, phase) {
			reasons = append(reasons, "missing_phase:"+phase)
		}
	}
	needDomains := threshold
	if minDomains > needDomains {
		needDomains = minDomains
	}
	if len(domains) < needDomains {
		reasons = append(reasons, fmt.Sprintf("insufficient_domains:%d<%d", len(domains), needDomains))
	}
	return &QuorumDecision{
		OK:        len(reasons) == 0,
		Reasons:   aqNonNilCopy(reasons),
		Approvers: bpUniqueSorted(approversRaw),
		Domains:   aqNonNilCopy(domains),
		Phases:    aqNonNilCopy(phases),
	}, nil
}

// FoamOptions configures AssessFoamMargin.
type FoamOptions struct {
	Threshold       float64
	MaxDomainWeight *float64
	MinMargin       *int
	MinDomains      *int
}

// FoamReport is the foam margin assessment.
type FoamReport struct {
	OK                 bool
	Reasons            []string
	Total              float64
	DistinctDomains    int
	MaxDomainWeight    float64
	DomainsToThreshold *int
	Margin             float64
}

// ToDict returns the fixture-compatible mapping shape.
func (r *FoamReport) ToDict() map[string]any {
	var domainsToThreshold any
	if r.DomainsToThreshold != nil {
		domainsToThreshold = *r.DomainsToThreshold
	}
	var margin any = r.Margin
	if asInt, ok := bpFloatToInt(r.Margin); ok {
		margin = asInt
	}
	return map[string]any{
		"ok":                   r.OK,
		"reasons":              aqNonNilCopy(r.Reasons),
		"total":                r.Total,
		"distinct_domains":     r.DistinctDomains,
		"max_domain_weight":    r.MaxDomainWeight,
		"domains_to_threshold": domainsToThreshold,
		"margin":               margin,
	}
}

// AssessFoamMargin measures custody concentration against a threshold.
func AssessFoamMargin(domainWeights any, options FoamOptions) (*FoamReport, error) {
	weightsMap, ok := bpAsMap(domainWeights)
	if !ok || len(weightsMap) == 0 {
		return nil, &AmphibiousError{Message: "domain_weights must be a non-empty mapping"}
	}
	threshold := options.Threshold
	maxDomainWeight := 0.5
	if options.MaxDomainWeight != nil {
		maxDomainWeight = *options.MaxDomainWeight
	}
	minMargin := 2
	if options.MinMargin != nil {
		minMargin = *options.MinMargin
	}
	minDomains := 2
	if options.MinDomains != nil {
		minDomains = *options.MinDomains
	}
	if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold <= 0 {
		return nil, &AmphibiousError{Message: "threshold must be a positive finite number"}
	}
	if math.IsNaN(maxDomainWeight) || math.IsInf(maxDomainWeight, 0) || !(maxDomainWeight > 0 && maxDomainWeight <= 1) {
		return nil, &AmphibiousError{Message: "max_domain_weight must be in (0, 1]"}
	}
	if minMargin < 0 {
		return nil, &AmphibiousError{Message: "min_margin must be a non-negative int"}
	}
	if minDomains < 1 {
		return nil, &AmphibiousError{Message: "min_domains must be an integer >= 1"}
	}
	weights := make(map[string]float64, len(weightsMap))
	domainKeys := make([]string, 0, len(weightsMap))
	for key := range weightsMap {
		domainKeys = append(domainKeys, key)
	}
	sort.Strings(domainKeys)
	for _, domain := range domainKeys {
		if _, err := aqToken(domain, "domain"); err != nil {
			return nil, err
		}
		weight, ok := bpFiniteNumber(weightsMap[domain])
		if !ok || weight <= 0 {
			return nil, &AmphibiousError{Message: "every domain weight must be positive and finite"}
		}
		weights[domain] = weight
	}
	total := 0.0
	maxVal := 0.0
	for _, weight := range weights {
		total += weight
		if weight > maxVal {
			maxVal = weight
		}
	}
	if math.IsNaN(total) || math.IsInf(total, 0) {
		return nil, &AmphibiousError{Message: "total domain weight must be finite"}
	}
	maxWeight := maxVal / total
	ordered := make([]float64, 0, len(weights))
	for _, weight := range weights {
		ordered = append(ordered, weight)
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(ordered)))
	running := 0.0
	var domainsToThreshold *int
	for index, weight := range ordered {
		running += weight
		if domainsToThreshold == nil && running >= threshold {
			value := index + 1
			domainsToThreshold = &value
		}
	}
	reasons := []string{}
	margin := 0.0
	if total < threshold || domainsToThreshold == nil {
		reasons = append(reasons, "insufficient_shares")
		margin = 0
	} else {
		margin = float64(*domainsToThreshold)
		if margin < float64(minMargin) {
			reasons = append(reasons, "thin_margin")
		}
	}
	if maxWeight > maxDomainWeight {
		reasons = append(reasons, "coarsened")
	}
	if len(weights) < minDomains {
		reasons = append(reasons, "too_few_domains")
	}
	return &FoamReport{
		OK:                 len(reasons) == 0,
		Reasons:            reasons,
		Total:              total,
		DistinctDomains:    len(weights),
		MaxDomainWeight:    maxWeight,
		DomainsToThreshold: domainsToThreshold,
		Margin:             margin,
	}, nil
}

// AssertFoamMargin refuses a foam report that is invalid or not ok.
func AssertFoamMargin(report any) error {
	var ok bool
	var reasons []string
	switch value := report.(type) {
	case *FoamReport:
		if value == nil {
			return &FoamPolicyError{Message: "foam margin refused: invalid report"}
		}
		ok = value.OK
		reasons = value.Reasons
	case FoamReport:
		ok = value.OK
		reasons = value.Reasons
	case map[string]any:
		if value == nil {
			return &FoamPolicyError{Message: "foam margin refused: invalid report"}
		}
		_, hasOK := value["ok"]
		_, hasReasons := value["reasons"]
		_, hasTotal := value["total"]
		_, hasDistinct := value["distinct_domains"]
		_, hasMaxWeight := value["max_domain_weight"]
		if !hasOK || !hasReasons || !hasTotal || !hasDistinct || !hasMaxWeight {
			return &FoamPolicyError{Message: "foam margin refused: invalid report"}
		}
		okBool, _ := value["ok"].(bool)
		ok = okBool
		if rawReasons, isList := bpAsList(value["reasons"]); isList {
			for _, item := range rawReasons {
				if s, isString := item.(string); isString {
					reasons = append(reasons, s)
				}
			}
		} else if value["reasons"] != nil && !ok {
			return &FoamPolicyError{Message: "foam margin refused: invalid report"}
		}
	default:
		return &FoamPolicyError{Message: "foam margin refused: invalid report"}
	}
	if !ok {
		joined := ""
		for i, reason := range reasons {
			if i > 0 {
				joined += ", "
			}
			joined += reason
		}
		return &FoamPolicyError{Message: "foam margin refused: " + joined}
	}
	return nil
}
