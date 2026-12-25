// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	ProfileSchema              = "bubble-production-profile-v1"
	TopologySchema             = "bubble-production-topology-v1"
	ProfileSupportedVersion    = 1
	ProfileMaxItems            = 64
	ProfileMaxTokenLen         = 64
	ProfileMaxPathLen          = 512
	ProfileMaxEndpointLen      = 512
	ProfileMaxKDFParam         = 10_000_000
	ProfileMaxOptionalControls = 16
	ProfileProductionMode      = "production"
	ProfileDiagnosticMode      = "read_only_diagnostic"
)

var (
	ProfileKDFS             = map[string]bool{"argon2id": true}
	ProfileTransports       = []string{"unix", "tls"}
	ProfileAuthByTransport  = map[string]map[string]bool{"unix": {"peer_credentials": true, "signed_request": true}, "tls": {"mtls": true, "signed_request": true}}
	ProfileDeploymentModes  = map[string]bool{ProfileProductionMode: true, ProfileDiagnosticMode: true}
	ProfilePrivateFileModes = map[string]bool{"0400": true, "0600": true}
	ppTokenRe               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	ppModeRe                = regexp.MustCompile(`^[0-7]{4}$`)
	ppSaltRe                = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ppNonceRe               = regexp.MustCompile(`^[0-9a-f]{24}$`)
	ppHex64Re               = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ppPathRe                = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	ppEndpointRe            = regexp.MustCompile(`^[^\s\x00-\x1f\x7f]*$`)
	ppProfileKeys           = ppKeySet("schema", "version", "threshold", "providers", "broker", "audit", "anchor", "files", "deployment", "optional_controls")
	ppThresholdKeys         = ppKeySet("k", "n", "min_domains")
	ppProviderKeys          = ppKeySet("id", "kind", "sandbox_only", "in_process", "hardware", "hardware_verifier")
	ppBrokerKeys            = ppKeySet("endpoint", "transport", "authentication", "caller_allowlist", "pinned_key_fingerprint", "host", "envelopes_held", "unlock_factors_held")
	ppAuditKeys             = ppKeySet("sink", "reachable", "append_only", "signed")
	ppAnchorKeys            = ppKeySet("endpoint", "host", "reachable", "independent_host", "key_id")
	ppFileKeys              = ppKeySet("path", "mode", "private_material")
	ppDeploymentKeys        = ppKeySet("mode", "platform", "project_root")
	ppTopologyKeys          = ppKeySet("schema", "version", "domain_aliases", "shares")
	ppShareKeys             = ppKeySet("share_id", "custodian_id", "domain", "host", "provider", "unlock_factor_id", "envelope")
	ppEnvelopeKeys          = ppKeySet("version", "kdf", "kdf_floor", "kdf_ceiling", "salt", "nonce")
)

func ppKeySet(keys ...string) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, key := range keys {
		out[key] = true
	}
	return out
}

// ProductionPolicyError reports a production profile refusal or malformed input.
type ProductionPolicyError struct{ Message string }

func (e *ProductionPolicyError) Error() string { return e.Message }

// ProfileThreshold is the k/n/min_domains threshold block.
type ProfileThreshold struct {
	K          int
	N          int
	MinDomains int
}

// ProfileProvider is a declared provider entry.
type ProfileProvider struct {
	ID               string
	Kind             string
	SandboxOnly      bool
	InProcess        bool
	Hardware         bool
	HardwareVerifier *string
}

// ProfileBrokerConfig is the broker configuration block.
type ProfileBrokerConfig struct {
	Endpoint             string
	Transport            string
	Authentication       string
	CallerAllowlist      []string
	PinnedKeyFingerprint string
	Host                 string
	EnvelopesHeld        int
	UnlockFactorsHeld    int
}

// ProfileAuditConfig is the audit configuration block.
type ProfileAuditConfig struct {
	Sink       string
	Reachable  bool
	AppendOnly bool
	Signed     bool
}

// ProfileAnchorConfig is the anchor configuration block.
type ProfileAnchorConfig struct {
	Endpoint        string
	Host            string
	Reachable       bool
	IndependentHost bool
	KeyID           string
}

// ProfilePrivateFile is a private file declaration.
type ProfilePrivateFile struct {
	Path            string
	Mode            string
	PrivateMaterial bool
}

// ProfileDeploymentConfig is the deployment configuration block.
type ProfileDeploymentConfig struct {
	Mode        string
	Platform    string
	ProjectRoot string
}

// ProductionProfile is the parsed production deployment profile.
type ProductionProfile struct {
	Schema           string
	Version          int
	Threshold        ProfileThreshold
	Providers        []ProfileProvider
	Broker           ProfileBrokerConfig
	Audit            ProfileAuditConfig
	Anchor           ProfileAnchorConfig
	Files            []ProfilePrivateFile
	Deployment       ProfileDeploymentConfig
	OptionalControls []string
}

// ProfileEnvelope is a share envelope declaration.
type ProfileEnvelope struct {
	Version    int
	KDF        string
	KDFFloor   int
	KDFCeiling int
	Salt       string
	Nonce      string
}

// ProfileShare is one topology share entry.
type ProfileShare struct {
	ShareID        string
	CustodianID    string
	Domain         string
	Host           string
	Provider       string
	UnlockFactorID string
	Envelope       ProfileEnvelope
}

// Topology is the parsed share topology.
type Topology struct {
	Schema        string
	Version       int
	DomainAliases [][2]string
	Shares        []ProfileShare
}

// ProductionReport is the validation report.
type ProductionReport struct {
	OK       bool
	Refusals []string
}

// ToDict returns the fixture-compatible mapping shape.
func (r *ProductionReport) ToDict() map[string]any {
	refusals := r.Refusals
	if refusals == nil {
		refusals = []string{}
	}
	copied := make([]string, len(refusals))
	copy(copied, refusals)
	return map[string]any{"ok": r.OK, "refusals": copied}
}

// ProductionReportToDict is the function form of ProductionReport.ToDict.
func ProductionReportToDict(r *ProductionReport) map[string]any { return r.ToDict() }

func ppIntOf(value any, name string, minimum int, maximum *int) (int, error) {
	n, ok := bpIntFromAny(value)
	if !ok || n < minimum || (maximum != nil && n > *maximum) {
		return 0, &ProductionPolicyError{Message: name + " is outside its integer bounds"}
	}
	return n, nil
}

func ppBoolOf(value any, name string) (bool, error) {
	b, ok := value.(bool)
	if !ok {
		return false, &ProductionPolicyError{Message: name + " must be a boolean"}
	}
	return b, nil
}

func ppTokenOf(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || len(s) > ProfileMaxTokenLen || !ppTokenRe.MatchString(s) {
		return "", &ProductionPolicyError{Message: name + " must be a safe token of bounded length"}
	}
	return s, nil
}

func ppTextOf(value any, name string, allowEmpty bool) (string, error) {
	s, ok := value.(string)
	if !ok || len(s) > ProfileMaxEndpointLen {
		return "", &ProductionPolicyError{Message: name + " must be a bounded string"}
	}
	if !ppEndpointRe.MatchString(s) {
		return "", &ProductionPolicyError{Message: name + " contains control characters or whitespace"}
	}
	if !allowEmpty && s == "" {
		return "", &ProductionPolicyError{Message: name + " must not be empty"}
	}
	return s, nil
}

func ppPathOf(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || s == "" || len(s) > ProfileMaxPathLen || !ppPathRe.MatchString(s) || strings.Contains(s, "//") {
		return "", &ProductionPolicyError{Message: name + " must be a normalized absolute path"}
	}
	parts := strings.Split(s, "/")[1:]
	if len(parts) == 0 {
		return "", &ProductionPolicyError{Message: name + " must be a normalized absolute path"}
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", &ProductionPolicyError{Message: name + " must be a normalized absolute path"}
		}
	}
	return s, nil
}

func ppMappingOf(value any, keys map[string]bool, name string) (map[string]any, error) {
	m, ok := bpAsMap(value)
	if !ok || m == nil {
		return nil, &ProductionPolicyError{Message: name + " must be a mapping"}
	}
	if len(m) != len(keys) {
		return nil, ppMappingError(m, keys, name)
	}
	for key := range m {
		if !keys[key] {
			return nil, ppMappingError(m, keys, name)
		}
	}
	return m, nil
}

func ppMappingError(m map[string]any, keys map[string]bool, name string) error {
	missing := make([]string, 0)
	for key := range keys {
		if _, ok := m[key]; !ok {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	unknown := make([]string, 0)
	for key := range m {
		if !keys[key] {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	return &ProductionPolicyError{Message: fmt.Sprintf(
		"%s must have exactly the allowed fields; missing=%s unknown=%s",
		name, strings.Join(missing, ","), strings.Join(unknown, ","),
	)}
}

func ppCheckVersion(value any, name string) (int, error) {
	n, ok := bpIntFromAny(value)
	if !ok || n != ProfileSupportedVersion {
		return 0, &ProductionPolicyError{Message: fmt.Sprintf("%s version must be %d", name, ProfileSupportedVersion)}
	}
	return n, nil
}

func ppParseThreshold(value any) (ProfileThreshold, error) {
	raw, err := ppMappingOf(value, ppThresholdKeys, "threshold")
	if err != nil {
		return ProfileThreshold{}, err
	}
	maxItems := ProfileMaxItems
	k, err := ppIntOf(raw["k"], "threshold.k", 1, &maxItems)
	if err != nil {
		return ProfileThreshold{}, err
	}
	n, err := ppIntOf(raw["n"], "threshold.n", 1, &maxItems)
	if err != nil {
		return ProfileThreshold{}, err
	}
	minDomains, err := ppIntOf(raw["min_domains"], "threshold.min_domains", 1, &maxItems)
	if err != nil {
		return ProfileThreshold{}, err
	}
	if k > n {
		return ProfileThreshold{}, &ProductionPolicyError{Message: "threshold.k must not exceed threshold.n"}
	}
	return ProfileThreshold{K: k, N: n, MinDomains: minDomains}, nil
}

func ppParseProviders(value any) ([]ProfileProvider, error) {
	list, ok := bpAsList(value)
	if !ok || len(list) < 1 || len(list) > ProfileMaxItems {
		return nil, &ProductionPolicyError{Message: "providers must be a non-empty bounded list"}
	}
	providers := make([]ProfileProvider, 0, len(list))
	seen := map[string]bool{}
	for _, item := range list {
		raw, err := ppMappingOf(item, ppProviderKeys, "provider")
		if err != nil {
			return nil, err
		}
		id, err := ppTokenOf(raw["id"], "provider.id")
		if err != nil {
			return nil, err
		}
		if seen[id] {
			return nil, &ProductionPolicyError{Message: fmt.Sprintf("duplicate provider id: %s", id)}
		}
		seen[id] = true
		kind, err := ppTokenOf(raw["kind"], "provider.kind")
		if err != nil {
			return nil, err
		}
		sandboxOnly, err := ppBoolOf(raw["sandbox_only"], "provider.sandbox_only")
		if err != nil {
			return nil, err
		}
		inProcess, err := ppBoolOf(raw["in_process"], "provider.in_process")
		if err != nil {
			return nil, err
		}
		hardware, err := ppBoolOf(raw["hardware"], "provider.hardware")
		if err != nil {
			return nil, err
		}
		var verifier *string
		if raw["hardware_verifier"] != nil {
			tok, err := ppTokenOf(raw["hardware_verifier"], "provider.hardware_verifier")
			if err != nil {
				return nil, err
			}
			if !hardware {
				return nil, &ProductionPolicyError{Message: "provider.hardware_verifier requires hardware=true"}
			}
			verifier = &tok
		}
		providers = append(providers, ProfileProvider{
			ID: id, Kind: kind, SandboxOnly: sandboxOnly, InProcess: inProcess,
			Hardware: hardware, HardwareVerifier: verifier,
		})
	}
	return providers, nil
}

func ppParseBroker(value any) (ProfileBrokerConfig, error) {
	raw, err := ppMappingOf(value, ppBrokerKeys, "broker")
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	endpoint, err := ppTextOf(raw["endpoint"], "broker.endpoint", true)
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	transport, err := ppTokenOf(raw["transport"], "broker.transport")
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	authentication, err := ppTokenOf(raw["authentication"], "broker.authentication")
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	allowlist, ok := bpAsList(raw["caller_allowlist"])
	if !ok || len(allowlist) > ProfileMaxItems {
		return ProfileBrokerConfig{}, &ProductionPolicyError{Message: "broker.caller_allowlist must be a bounded list"}
	}
	callers := make([]string, 0, len(allowlist))
	for _, item := range allowlist {
		caller, err := ppTokenOf(item, "broker.caller")
		if err != nil {
			return ProfileBrokerConfig{}, err
		}
		callers = append(callers, caller)
	}
	fingerprint, ok := raw["pinned_key_fingerprint"].(string)
	if !ok || len(fingerprint) > 128 {
		return ProfileBrokerConfig{}, &ProductionPolicyError{Message: "broker.pinned_key_fingerprint must be a string"}
	}
	host, err := ppTokenOf(raw["host"], "broker.host")
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	maxItems := ProfileMaxItems
	envelopesHeld, err := ppIntOf(raw["envelopes_held"], "broker.envelopes_held", 0, &maxItems)
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	unlockHeld, err := ppIntOf(raw["unlock_factors_held"], "broker.unlock_factors_held", 0, &maxItems)
	if err != nil {
		return ProfileBrokerConfig{}, err
	}
	return ProfileBrokerConfig{
		Endpoint: endpoint, Transport: transport, Authentication: authentication,
		CallerAllowlist: callers, PinnedKeyFingerprint: fingerprint, Host: host,
		EnvelopesHeld: envelopesHeld, UnlockFactorsHeld: unlockHeld,
	}, nil
}

// ProfileBrokerConfigFromMapping parses a broker mapping.
func ProfileBrokerConfigFromMapping(value any) (ProfileBrokerConfig, error) {
	return ppParseBroker(value)
}

func ppParseAudit(value any) (ProfileAuditConfig, error) {
	raw, err := ppMappingOf(value, ppAuditKeys, "audit")
	if err != nil {
		return ProfileAuditConfig{}, err
	}
	sink, err := ppTextOf(raw["sink"], "audit.sink", true)
	if err != nil {
		return ProfileAuditConfig{}, err
	}
	reachable, err := ppBoolOf(raw["reachable"], "audit.reachable")
	if err != nil {
		return ProfileAuditConfig{}, err
	}
	appendOnly, err := ppBoolOf(raw["append_only"], "audit.append_only")
	if err != nil {
		return ProfileAuditConfig{}, err
	}
	signed, err := ppBoolOf(raw["signed"], "audit.signed")
	if err != nil {
		return ProfileAuditConfig{}, err
	}
	return ProfileAuditConfig{Sink: sink, Reachable: reachable, AppendOnly: appendOnly, Signed: signed}, nil
}

func ppParseAnchor(value any) (ProfileAnchorConfig, error) {
	raw, err := ppMappingOf(value, ppAnchorKeys, "anchor")
	if err != nil {
		return ProfileAnchorConfig{}, err
	}
	endpoint, err := ppTextOf(raw["endpoint"], "anchor.endpoint", true)
	if err != nil {
		return ProfileAnchorConfig{}, err
	}
	keyID, ok := raw["key_id"].(string)
	if !ok || len(keyID) > ProfileMaxTokenLen {
		return ProfileAnchorConfig{}, &ProductionPolicyError{Message: "anchor.key_id must be a bounded string"}
	}
	if keyID != "" && !ppTokenRe.MatchString(keyID) {
		return ProfileAnchorConfig{}, &ProductionPolicyError{Message: "anchor.key_id must be a safe token"}
	}
	host, err := ppTokenOf(raw["host"], "anchor.host")
	if err != nil {
		return ProfileAnchorConfig{}, err
	}
	reachable, err := ppBoolOf(raw["reachable"], "anchor.reachable")
	if err != nil {
		return ProfileAnchorConfig{}, err
	}
	independentHost, err := ppBoolOf(raw["independent_host"], "anchor.independent_host")
	if err != nil {
		return ProfileAnchorConfig{}, err
	}
	return ProfileAnchorConfig{
		Endpoint: endpoint, Host: host, Reachable: reachable,
		IndependentHost: independentHost, KeyID: keyID,
	}, nil
}

func ppParseFiles(value any) ([]ProfilePrivateFile, error) {
	list, ok := bpAsList(value)
	if !ok || len(list) > ProfileMaxItems {
		return nil, &ProductionPolicyError{Message: "files must be a bounded list"}
	}
	files := make([]ProfilePrivateFile, 0, len(list))
	seen := map[string]bool{}
	for _, item := range list {
		raw, err := ppMappingOf(item, ppFileKeys, "file")
		if err != nil {
			return nil, err
		}
		path, err := ppPathOf(raw["path"], "file.path")
		if err != nil {
			return nil, err
		}
		if seen[path] {
			return nil, &ProductionPolicyError{Message: fmt.Sprintf("duplicate file path: %s", path)}
		}
		seen[path] = true
		mode, ok := raw["mode"].(string)
		if !ok || !ppModeRe.MatchString(mode) {
			return nil, &ProductionPolicyError{Message: "file.mode must be four octal digits"}
		}
		privateMaterial, err := ppBoolOf(raw["private_material"], "file.private_material")
		if err != nil {
			return nil, err
		}
		files = append(files, ProfilePrivateFile{Path: path, Mode: mode, PrivateMaterial: privateMaterial})
	}
	return files, nil
}

func ppParseDeployment(value any) (ProfileDeploymentConfig, error) {
	raw, err := ppMappingOf(value, ppDeploymentKeys, "deployment")
	if err != nil {
		return ProfileDeploymentConfig{}, err
	}
	mode, ok := raw["mode"].(string)
	if !ok || !ProfileDeploymentModes[mode] {
		return ProfileDeploymentConfig{}, &ProductionPolicyError{Message: "deployment.mode is not supported"}
	}
	platform, err := ppTokenOf(raw["platform"], "deployment.platform")
	if err != nil {
		return ProfileDeploymentConfig{}, err
	}
	projectRoot, err := ppPathOf(raw["project_root"], "deployment.project_root")
	if err != nil {
		return ProfileDeploymentConfig{}, err
	}
	return ProfileDeploymentConfig{Mode: mode, Platform: platform, ProjectRoot: projectRoot}, nil
}

// ProfileDeploymentConfigFromMapping parses a deployment mapping.
func ProfileDeploymentConfigFromMapping(value any) (ProfileDeploymentConfig, error) {
	return ppParseDeployment(value)
}

// ProductionProfileFromMapping parses and validates a profile mapping.
func ProductionProfileFromMapping(value any) (*ProductionProfile, error) {
	raw, err := ppMappingOf(value, ppProfileKeys, "profile")
	if err != nil {
		return nil, err
	}
	schema, _ := raw["schema"].(string)
	if schema != ProfileSchema {
		return nil, &ProductionPolicyError{Message: "profile schema is not supported"}
	}
	version, err := ppCheckVersion(raw["version"], "profile")
	if err != nil {
		return nil, err
	}
	threshold, err := ppParseThreshold(raw["threshold"])
	if err != nil {
		return nil, err
	}
	providers, err := ppParseProviders(raw["providers"])
	if err != nil {
		return nil, err
	}
	broker, err := ppParseBroker(raw["broker"])
	if err != nil {
		return nil, err
	}
	audit, err := ppParseAudit(raw["audit"])
	if err != nil {
		return nil, err
	}
	anchor, err := ppParseAnchor(raw["anchor"])
	if err != nil {
		return nil, err
	}
	files, err := ppParseFiles(raw["files"])
	if err != nil {
		return nil, err
	}
	deployment, err := ppParseDeployment(raw["deployment"])
	if err != nil {
		return nil, err
	}
	optionsRaw, ok := bpAsList(raw["optional_controls"])
	if !ok || len(optionsRaw) > ProfileMaxOptionalControls {
		return nil, &ProductionPolicyError{Message: "optional_controls must be a bounded list"}
	}
	parsedOptions := make([]string, 0, len(optionsRaw))
	seenOptions := map[string]bool{}
	for _, item := range optionsRaw {
		option, err := ppTokenOf(item, "optional_control")
		if err != nil {
			return nil, err
		}
		if seenOptions[option] {
			return nil, &ProductionPolicyError{Message: "optional_controls must be unique"}
		}
		seenOptions[option] = true
		parsedOptions = append(parsedOptions, option)
	}
	return &ProductionProfile{
		Schema: ProfileSchema, Version: version, Threshold: threshold,
		Providers: providers, Broker: broker, Audit: audit, Anchor: anchor,
		Files: files, Deployment: deployment, OptionalControls: parsedOptions,
	}, nil
}

func ppParseShare(value any) (ProfileShare, error) {
	raw, err := ppMappingOf(value, ppShareKeys, "share")
	if err != nil {
		return ProfileShare{}, err
	}
	envRaw, err := ppMappingOf(raw["envelope"], ppEnvelopeKeys, "envelope")
	if err != nil {
		return ProfileShare{}, err
	}
	maxVersion := 1000
	version, err := ppIntOf(envRaw["version"], "envelope.version", 1, &maxVersion)
	if err != nil {
		return ProfileShare{}, err
	}
	kdf, ok := envRaw["kdf"].(string)
	if !ok || !ProfileKDFS[kdf] {
		return ProfileShare{}, &ProductionPolicyError{Message: "envelope.kdf is not supported"}
	}
	maxKDF := ProfileMaxKDFParam
	kdfFloor, err := ppIntOf(envRaw["kdf_floor"], "envelope.kdf_floor", 1, &maxKDF)
	if err != nil {
		return ProfileShare{}, err
	}
	kdfCeiling, err := ppIntOf(envRaw["kdf_ceiling"], "envelope.kdf_ceiling", 1, &maxKDF)
	if err != nil {
		return ProfileShare{}, err
	}
	if kdfFloor > kdfCeiling {
		return ProfileShare{}, &ProductionPolicyError{Message: "envelope.kdf_floor must not exceed kdf_ceiling"}
	}
	salt, ok := envRaw["salt"].(string)
	if !ok || !ppSaltRe.MatchString(salt) {
		return ProfileShare{}, &ProductionPolicyError{Message: "envelope.salt must be 32-byte lowercase hex"}
	}
	nonce, ok := envRaw["nonce"].(string)
	if !ok || !ppNonceRe.MatchString(nonce) {
		return ProfileShare{}, &ProductionPolicyError{Message: "envelope.nonce must be 12-byte lowercase hex"}
	}
	shareID, err := ppTokenOf(raw["share_id"], "share_id")
	if err != nil {
		return ProfileShare{}, err
	}
	custodianID, err := ppTokenOf(raw["custodian_id"], "custodian_id")
	if err != nil {
		return ProfileShare{}, err
	}
	domain, err := ppTokenOf(raw["domain"], "domain")
	if err != nil {
		return ProfileShare{}, err
	}
	host, err := ppTokenOf(raw["host"], "host")
	if err != nil {
		return ProfileShare{}, err
	}
	provider, err := ppTokenOf(raw["provider"], "provider")
	if err != nil {
		return ProfileShare{}, err
	}
	unlockFactorID, err := ppTokenOf(raw["unlock_factor_id"], "unlock_factor_id")
	if err != nil {
		return ProfileShare{}, err
	}
	return ProfileShare{
		ShareID: shareID, CustodianID: custodianID, Domain: domain, Host: host,
		Provider: provider, UnlockFactorID: unlockFactorID,
		Envelope: ProfileEnvelope{
			Version: version, KDF: kdf, KDFFloor: kdfFloor, KDFCeiling: kdfCeiling,
			Salt: salt, Nonce: nonce,
		},
	}, nil
}

// TopologyFromMapping parses and validates a topology mapping.
func TopologyFromMapping(value any) (*Topology, error) {
	raw, err := ppMappingOf(value, ppTopologyKeys, "topology")
	if err != nil {
		return nil, err
	}
	schema, _ := raw["schema"].(string)
	if schema != TopologySchema {
		return nil, &ProductionPolicyError{Message: "topology schema is not supported"}
	}
	version, err := ppCheckVersion(raw["version"], "topology")
	if err != nil {
		return nil, err
	}
	aliasesRaw, ok := bpAsMap(raw["domain_aliases"])
	if !ok || len(aliasesRaw) > ProfileMaxItems {
		return nil, &ProductionPolicyError{Message: "domain_aliases must be a bounded mapping"}
	}
	aliasKeys := make([]string, 0, len(aliasesRaw))
	for key := range aliasesRaw {
		aliasKeys = append(aliasKeys, key)
	}
	sort.Strings(aliasKeys)
	aliases := make([][2]string, 0, len(aliasesRaw))
	for _, alias := range aliasKeys {
		aliasToken, err := ppTokenOf(alias, "domain_alias")
		if err != nil {
			return nil, err
		}
		targetToken, err := ppTokenOf(aliasesRaw[alias], "domain_alias_target")
		if err != nil {
			return nil, err
		}
		aliases = append(aliases, [2]string{aliasToken, targetToken})
	}
	sharesRaw, ok := bpAsList(raw["shares"])
	if !ok || len(sharesRaw) < 1 || len(sharesRaw) > ProfileMaxItems {
		return nil, &ProductionPolicyError{Message: "shares must be a non-empty bounded list"}
	}
	shares := make([]ProfileShare, 0, len(sharesRaw))
	for _, item := range sharesRaw {
		share, err := ppParseShare(item)
		if err != nil {
			return nil, err
		}
		shares = append(shares, share)
	}
	for _, field := range []string{"share_id", "custodian_id", "unlock_factor_id"} {
		seen := map[string]bool{}
		for _, share := range shares {
			var value string
			switch field {
			case "share_id":
				value = share.ShareID
			case "custodian_id":
				value = share.CustodianID
			default:
				value = share.UnlockFactorID
			}
			if seen[value] {
				return nil, &ProductionPolicyError{Message: "duplicate " + field}
			}
			seen[value] = true
		}
	}
	return &Topology{Schema: TopologySchema, Version: version, DomainAliases: aliases, Shares: shares}, nil
}

func ppAddToSetMap(m map[string]map[string]bool, key, value string) {
	set, ok := m[key]
	if !ok {
		set = map[string]bool{}
		m[key] = set
	}
	set[value] = true
}

func ppValidateProviders(profile *ProductionProfile, refusals map[string]bool) {
	localNames := map[string]bool{
		"local_broker_client": true,
		"localbrokerclient":   true,
		"local_broker":        true,
		"localbroker":         true,
	}
	for _, provider := range profile.Providers {
		normalizedKind := strings.ReplaceAll(strings.ToLower(provider.Kind), "-", "_")
		normalizedID := strings.ReplaceAll(strings.ToLower(provider.ID), "-", "_")
		if provider.SandboxOnly || strings.Contains(normalizedKind, "sandbox") {
			refusals[fmt.Sprintf("sandbox_provider:%s", provider.ID)] = true
		}
		if localNames[normalizedKind] || localNames[normalizedID] {
			refusals[fmt.Sprintf("local_broker_client:%s", provider.ID)] = true
		}
		if provider.InProcess {
			refusals[fmt.Sprintf("in_process_provider:%s", provider.ID)] = true
		}
		if provider.Hardware {
			if provider.HardwareVerifier == nil {
				refusals[fmt.Sprintf("hardware_without_verifier:%s", provider.ID)] = true
			} else if *provider.HardwareVerifier == provider.ID {
				refusals[fmt.Sprintf("hardware_verifier_not_independent:%s", provider.ID)] = true
			}
		}
	}
}

func ppValidateBroker(broker ProfileBrokerConfig, threshold ProfileThreshold, refusals map[string]bool) {
	if broker.Endpoint == "" {
		refusals["broker_endpoint_missing"] = true
	}
	supportedTransport := false
	for _, transport := range ProfileTransports {
		if broker.Transport == transport {
			supportedTransport = true
			break
		}
	}
	if !supportedTransport {
		refusals["unsupported_transport"] = true
	} else {
		prefix := "tls://"
		if broker.Transport == "unix" {
			prefix = "unix://"
		}
		rest := ""
		if strings.HasPrefix(broker.Endpoint, prefix) {
			rest = broker.Endpoint[len(prefix):]
		}
		if !strings.HasPrefix(broker.Endpoint, prefix) || len(broker.Endpoint) <= len(prefix) {
			refusals["broker_endpoint_transport_mismatch"] = true
		} else if broker.Transport == "unix" && !strings.HasPrefix(rest, "/") {
			refusals["broker_endpoint_invalid"] = true
		} else if broker.Transport == "tls" && strings.Trim(rest, "/") == "" {
			refusals["broker_endpoint_invalid"] = true
		}
		if !ProfileAuthByTransport[broker.Transport][broker.Authentication] {
			refusals["broker_unauthenticated"] = true
		}
	}
	if len(broker.CallerAllowlist) == 0 {
		refusals["empty_caller_allowlist"] = true
	}
	seen := map[string]bool{}
	for _, caller := range broker.CallerAllowlist {
		if seen[caller] {
			refusals[fmt.Sprintf("duplicate_caller:%s", caller)] = true
		}
		seen[caller] = true
	}
	if !ppHex64Re.MatchString(broker.PinnedKeyFingerprint) {
		refusals["unpinned_broker_key"] = true
	}
	if broker.EnvelopesHeld >= threshold.K {
		refusals[fmt.Sprintf("broker_holds_k_envelopes:%d", broker.EnvelopesHeld)] = true
	}
	if broker.UnlockFactorsHeld >= threshold.K {
		refusals[fmt.Sprintf("broker_holds_k_unlock_factors:%d", broker.UnlockFactorsHeld)] = true
	}
}

func ppIsUnder(path, root string) bool {
	trimmed := strings.TrimRight(root, "/")
	return path == trimmed || strings.HasPrefix(path, trimmed+"/")
}

func ppValidateTopology(profile *ProductionProfile, topology *Topology, broker ProfileBrokerConfig, deployment ProfileDeploymentConfig, refusals map[string]bool) {
	threshold := profile.Threshold
	if len(topology.Shares) != threshold.N {
		refusals["share_count_mismatch"] = true
	}
	aliases := map[string]string{}
	for _, pair := range topology.DomainAliases {
		aliases[pair[0]] = pair[1]
	}
	for alias, target := range aliases {
		if alias == target {
			refusals[fmt.Sprintf("self_domain_alias:%s", alias)] = true
		}
		if _, ok := aliases[target]; ok {
			refusals[fmt.Sprintf("chained_domain_alias:%s", alias)] = true
		}
	}
	providerIDs := map[string]bool{}
	for _, provider := range profile.Providers {
		providerIDs[provider.ID] = true
	}
	domainHosts := map[string]map[string]bool{}
	hostDomains := map[string]map[string]bool{}
	hostEnvelopes := map[string]int{}
	hostUnlocks := map[string]map[string]bool{}
	providerEnvelopes := map[string]int{}
	providerUnlocks := map[string]map[string]bool{}
	salts := map[string]bool{}
	nonces := map[string]bool{}
	for _, share := range topology.Shares {
		if !providerIDs[share.Provider] {
			refusals[fmt.Sprintf("unknown_provider:%s", share.Provider)] = true
		}
		canonical := share.Domain
		if t, ok := aliases[share.Domain]; ok {
			canonical = t
		}
		ppAddToSetMap(domainHosts, canonical, share.Host)
		ppAddToSetMap(hostDomains, share.Host, canonical)
		hostEnvelopes[share.Host]++
		ppAddToSetMap(hostUnlocks, share.Host, share.UnlockFactorID)
		providerEnvelopes[share.Provider]++
		ppAddToSetMap(providerUnlocks, share.Provider, share.UnlockFactorID)
		if salts[share.Envelope.Salt] {
			refusals[fmt.Sprintf("duplicate_salt:%s", share.ShareID)] = true
		}
		salts[share.Envelope.Salt] = true
		if nonces[share.Envelope.Nonce] {
			refusals[fmt.Sprintf("duplicate_nonce:%s", share.ShareID)] = true
		}
		nonces[share.Envelope.Nonce] = true
	}
	for domain, hosts := range domainHosts {
		if len(hosts) > 1 {
			refusals[fmt.Sprintf("domain_spans_hosts:%s", domain)] = true
		}
	}
	for host, domains := range hostDomains {
		if len(domains) > 1 {
			refusals[fmt.Sprintf("host_shared_between_domains:%s", host)] = true
		}
	}
	needDomains := threshold.K
	if threshold.MinDomains > needDomains {
		needDomains = threshold.MinDomains
	}
	if len(domainHosts) < needDomains {
		refusals[fmt.Sprintf("insufficient_domains:%d<%d", len(domainHosts), needDomains)] = true
	}
	if len(hostDomains) < needDomains {
		refusals[fmt.Sprintf("insufficient_hosts:%d<%d", len(hostDomains), needDomains)] = true
	}
	for host, count := range hostEnvelopes {
		if count >= threshold.K {
			refusals[fmt.Sprintf("host_holds_k_envelopes:%s", host)] = true
		}
	}
	for host, unlockIDs := range hostUnlocks {
		if len(unlockIDs) >= threshold.K {
			refusals[fmt.Sprintf("host_holds_k_unlock_factors:%s", host)] = true
		}
	}
	for provider, count := range providerEnvelopes {
		if count >= threshold.K {
			refusals[fmt.Sprintf("provider_holds_k_envelopes:%s", provider)] = true
		}
	}
	for provider, unlockIDs := range providerUnlocks {
		if len(unlockIDs) >= threshold.K {
			refusals[fmt.Sprintf("provider_holds_k_unlock_factors:%s", provider)] = true
		}
	}
	if hostDomains[broker.Host] != nil {
		refusals[fmt.Sprintf("broker_on_custodian_host:%s", broker.Host)] = true
	}
	if hostDomains[profile.Anchor.Host] != nil {
		refusals[fmt.Sprintf("anchor_on_custodian_host:%s", profile.Anchor.Host)] = true
	}
	if profile.Anchor.Host == broker.Host {
		refusals[fmt.Sprintf("anchor_on_broker_host:%s", broker.Host)] = true
	}
	for _, item := range profile.Files {
		if !item.PrivateMaterial {
			continue
		}
		if !ProfilePrivateFileModes[item.Mode] {
			refusals[fmt.Sprintf("private_file_permissions:%s", item.Path)] = true
		}
		if ppIsUnder(item.Path, deployment.ProjectRoot) {
			refusals[fmt.Sprintf("private_file_in_project_tree:%s", item.Path)] = true
		}
	}
}

var ppURLSchemeRe = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9+.-]*):(.*)$`)

func ppURLSplit(value string) (scheme, netloc, path string) {
	rest := value
	if match := ppURLSchemeRe.FindStringSubmatch(rest); match != nil {
		scheme = strings.ToLower(match[1])
		rest = match[2]
	}
	if strings.HasPrefix(rest, "//") {
		after := rest[2:]
		if end := strings.IndexAny(after, "/?#"); end == -1 {
			netloc = after
			rest = ""
		} else {
			netloc = after[:end]
			rest = after[end:]
		}
	}
	if end := strings.IndexAny(rest, "?#"); end == -1 {
		path = rest
	} else {
		path = rest[:end]
	}
	return scheme, netloc, path
}

func ppSecureEndpointValid(endpoint string, schemes ...string) bool {
	scheme, netloc, path := ppURLSplit(endpoint)
	allowed := false
	for _, candidate := range schemes {
		if scheme == candidate {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	if scheme == "unix" {
		return netloc == "" && strings.HasPrefix(path, "/") && len(path) > 1
	}
	return netloc != ""
}

func ppValidateAuditAnchor(profile *ProductionProfile, refusals map[string]bool) {
	audit := profile.Audit
	if audit.Sink == "" {
		refusals["audit_sink_missing"] = true
	} else if !(strings.HasPrefix(audit.Sink, "https://") || strings.HasPrefix(audit.Sink, "tls://") || strings.HasPrefix(audit.Sink, "unix://")) {
		refusals["audit_sink_insecure"] = true
	} else if !ppSecureEndpointValid(audit.Sink, "https", "tls", "unix") {
		refusals["audit_sink_invalid"] = true
	}
	if !audit.Reachable {
		refusals["audit_unreachable"] = true
	}
	if !audit.AppendOnly {
		refusals["audit_not_append_only"] = true
	}
	if !audit.Signed {
		refusals["audit_not_signed"] = true
	}
	anchor := profile.Anchor
	if anchor.Endpoint == "" {
		refusals["anchor_endpoint_missing"] = true
	} else if !(strings.HasPrefix(anchor.Endpoint, "tls://") || strings.HasPrefix(anchor.Endpoint, "https://")) {
		refusals["anchor_endpoint_insecure"] = true
	} else if !ppSecureEndpointValid(anchor.Endpoint, "tls", "https") {
		refusals["anchor_endpoint_invalid"] = true
	}
	if !anchor.Reachable {
		refusals["anchor_unreachable"] = true
	}
	if !anchor.IndependentHost {
		refusals["anchor_not_independent"] = true
	}
	if anchor.KeyID == "" {
		refusals["anchor_key_missing"] = true
	}
}

func ppCoerceProfile(value any) (*ProductionProfile, error) {
	switch v := value.(type) {
	case *ProductionProfile:
		if v == nil {
			return nil, &ProductionPolicyError{Message: "profile must be a mapping"}
		}
		return v, nil
	case ProductionProfile:
		copied := v
		return &copied, nil
	default:
		return ProductionProfileFromMapping(value)
	}
}

func ppCoerceTopology(value any) (*Topology, error) {
	switch v := value.(type) {
	case *Topology:
		if v == nil {
			return nil, &ProductionPolicyError{Message: "topology must be a mapping"}
		}
		return v, nil
	case Topology:
		copied := v
		return &copied, nil
	default:
		return TopologyFromMapping(value)
	}
}

func ppCoerceBroker(value any, fallback ProfileBrokerConfig) (ProfileBrokerConfig, error) {
	if value == nil {
		return fallback, nil
	}
	switch v := value.(type) {
	case *ProfileBrokerConfig:
		if v == nil {
			return fallback, nil
		}
		return *v, nil
	case ProfileBrokerConfig:
		return v, nil
	default:
		return ppParseBroker(value)
	}
}

func ppCoerceDeployment(value any, fallback ProfileDeploymentConfig) (ProfileDeploymentConfig, error) {
	if value == nil {
		return fallback, nil
	}
	switch v := value.(type) {
	case *ProfileDeploymentConfig:
		if v == nil {
			return fallback, nil
		}
		return *v, nil
	case ProfileDeploymentConfig:
		return v, nil
	default:
		return ppParseDeployment(value)
	}
}

// ValidateProductionProfile validates a profile against its topology and
// optional broker/deployment overrides.
func ValidateProductionProfile(profile, topology, broker, deployment any) (*ProductionReport, error) {
	parsedProfile, err := ppCoerceProfile(profile)
	if err != nil {
		return nil, err
	}
	parsedTopology, err := ppCoerceTopology(topology)
	if err != nil {
		return nil, err
	}
	parsedBroker, err := ppCoerceBroker(broker, parsedProfile.Broker)
	if err != nil {
		return nil, err
	}
	parsedDeployment, err := ppCoerceDeployment(deployment, parsedProfile.Deployment)
	if err != nil {
		return nil, err
	}
	refusals := map[string]bool{}
	threshold := parsedProfile.Threshold
	if threshold.MinDomains < threshold.K {
		refusals["min_domains_below_threshold"] = true
	}
	if threshold.MinDomains > threshold.N {
		refusals["min_domains_above_n"] = true
	}
	ppValidateProviders(parsedProfile, refusals)
	ppValidateBroker(parsedBroker, threshold, refusals)
	ppValidateAuditAnchor(parsedProfile, refusals)
	ppValidateTopology(parsedProfile, parsedTopology, parsedBroker, parsedDeployment, refusals)
	if parsedDeployment.Mode == ProfileDiagnosticMode {
		refusals["diagnostic_only"] = true
	}
	if parsedDeployment.Platform != "linux" {
		refusals["unsupported_platform"] = true
	}
	sorted := make([]string, 0, len(refusals))
	for refusal := range refusals {
		sorted = append(sorted, refusal)
	}
	sort.Strings(sorted)
	return &ProductionReport{OK: len(sorted) == 0, Refusals: sorted}, nil
}

// AssertProductionReady refuses with ProductionPolicyError unless the profile validates.
func AssertProductionReady(profile, topology, broker, deployment any) error {
	report, err := ValidateProductionProfile(profile, topology, broker, deployment)
	if err != nil {
		return err
	}
	if !report.OK {
		return &ProductionPolicyError{Message: "production profile refused: " + strings.Join(report.Refusals, ", ")}
	}
	return nil
}

// LoadJSONStrict reads a strict canonical JSON object file.
func LoadJSONStrict(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	obj, err := core.Loads(string(raw))
	if err != nil {
		var canonErr *core.CanonError
		if errors.As(err, &canonErr) && strings.HasPrefix(canonErr.Message, "duplicate key: ") {
			return nil, &ProductionPolicyError{Message: "duplicate JSON key: " + strings.TrimPrefix(canonErr.Message, "duplicate key: ")}
		}
		return nil, err
	}
	return obj, nil
}

func ppErrorPayload(message string) map[string]any {
	return map[string]any{"ok": false, "refusals": []string{"input_error:" + message}}
}

func ppEmit(w io.Writer, payload map[string]any, asJSON bool) {
	if asJSON {
		data, err := jsonMarshal(payload)
		if err == nil {
			_, _ = w.Write(append(data, '\n'))
		}
		return
	}
	ok, _ := payload["ok"].(bool)
	if ok {
		_, _ = io.WriteString(w, "production profile ready\n")
		return
	}
	refusals, _ := payload["refusals"].([]string)
	_, _ = io.WriteString(w, "production profile refused: "+strings.Join(refusals, "; ")+"\n")
}

// ProductionProfileMain runs the profile CLI against stdout.
func ProductionProfileMain(argv []string) int { return ProductionProfileMainIO(argv, os.Stdout) }

// ProductionProfileMainIO runs the profile CLI with an explicit output writer.
func ProductionProfileMainIO(argv []string, out io.Writer) int {
	args := map[string]string{}
	asJSON := false
	for index := 0; index < len(argv); index++ {
		arg := argv[index]
		if arg == "--json" {
			asJSON = true
		} else if strings.HasPrefix(arg, "--") {
			name := arg[2:]
			index++
			if index >= len(argv) {
				ppEmit(out, ppErrorPayload(fmt.Sprintf("--%s requires a value", name)), asJSON)
				return 2
			}
			args[name] = argv[index]
		}
	}
	if args["profile"] == "" || args["topology"] == "" {
		ppEmit(out, ppErrorPayload("--profile and --topology are required"), asJSON)
		return 2
	}
	profile, err := LoadJSONStrict(args["profile"])
	if err != nil {
		ppEmit(out, ppErrorPayload(err.Error()), asJSON)
		return 2
	}
	topology, err := LoadJSONStrict(args["topology"])
	if err != nil {
		ppEmit(out, ppErrorPayload(err.Error()), asJSON)
		return 2
	}
	var broker any
	var deployment any
	if args["broker"] != "" {
		broker, err = LoadJSONStrict(args["broker"])
		if err != nil {
			ppEmit(out, ppErrorPayload(err.Error()), asJSON)
			return 2
		}
	}
	if args["deployment"] != "" {
		deployment, err = LoadJSONStrict(args["deployment"])
		if err != nil {
			ppEmit(out, ppErrorPayload(err.Error()), asJSON)
			return 2
		}
	}
	report, err := ValidateProductionProfile(profile, topology, broker, deployment)
	if err != nil {
		ppEmit(out, ppErrorPayload(err.Error()), asJSON)
		return 2
	}
	ppEmit(out, report.ToDict(), asJSON)
	if report.OK {
		return 0
	}
	return 1
}
