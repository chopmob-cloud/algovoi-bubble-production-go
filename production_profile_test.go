// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestProductionProfileScenariosMatchPython(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	scenarios := mustMap(t, P["scenarios"])
	for name, raw := range scenarios {
		scenario := mustMap(t, raw)
		profile := mustMap(t, scenario["profile"])
		topology := mustMap(t, scenario["topology"])
		report, err := ValidateProductionProfile(profile, topology, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantOK := mustBool(t, scenario["ok"])
		wantRefusals := stringsFromFixture(t, scenario["refusals"])
		if report.OK != wantOK {
			t.Fatalf("%s: ok=%v want %v (refusals %v)", name, report.OK, wantOK, report.Refusals)
		}
		assertStringsEqual(t, report.Refusals, wantRefusals)
		if !sort.StringsAreSorted(report.Refusals) {
			t.Fatalf("%s: refusals not sorted: %v", name, report.Refusals)
		}
		again, err := ValidateProductionProfile(profile, topology, nil, nil)
		if err != nil {
			t.Fatalf("%s repeat: %v", name, err)
		}
		assertStringsEqual(t, again.Refusals, report.Refusals)
		if again.OK != report.OK {
			t.Fatalf("%s repeat ok mismatch", name)
		}
	}
	profileMap := mustMap(t, P["profile"])
	topologyMap := mustMap(t, P["topology"])
	report, err := ValidateProductionProfile(profileMap, topologyMap, nil, nil)
	if err != nil {
		t.Fatalf("base profile: %v", err)
	}
	assertCanonEqual(t, report.ToDict(), map[string]any{"ok": true, "refusals": []string{}})
}

func TestProductionProfileCoercionAndOverrides(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	profileMap := mustMap(t, P["profile"])
	topologyMap := mustMap(t, P["topology"])
	parsedProfile, err := ProductionProfileFromMapping(profileMap)
	if err != nil {
		t.Fatalf("parse profile: %v", err)
	}
	parsedTopology, err := TopologyFromMapping(topologyMap)
	if err != nil {
		t.Fatalf("parse topology: %v", err)
	}
	report, err := ValidateProductionProfile(parsedProfile, parsedTopology, nil, nil)
	if err != nil || !report.OK || len(report.Refusals) != 0 {
		t.Fatalf("parsed objects rejected: %v %+v", err, report)
	}
	broker, err := ProfileBrokerConfigFromMapping(profileMap["broker"])
	if err != nil {
		t.Fatalf("parse broker: %v", err)
	}
	deployment, err := ProfileDeploymentConfigFromMapping(profileMap["deployment"])
	if err != nil {
		t.Fatalf("parse deployment: %v", err)
	}
	report, err = ValidateProductionProfile(parsedProfile, parsedTopology, broker, deployment)
	if err != nil || !report.OK || len(report.Refusals) != 0 {
		t.Fatalf("broker/deployment objects rejected: %v %+v", err, report)
	}
	badBroker := cloneJSONMap(t, mustMap(t, profileMap["broker"]))
	badBroker["host"] = "h1"
	report, err = ValidateProductionProfile(profileMap, topologyMap, badBroker, nil)
	if err != nil {
		t.Fatalf("bad broker: %v", err)
	}
	if !bpContainsString(report.Refusals, "broker_on_custodian_host:h1") {
		t.Fatalf("missing broker refusal: %v", report.Refusals)
	}
	badDeployment := cloneJSONMap(t, mustMap(t, profileMap["deployment"]))
	badDeployment["platform"] = "windows"
	report, err = ValidateProductionProfile(profileMap, topologyMap, nil, badDeployment)
	if err != nil {
		t.Fatalf("bad deployment: %v", err)
	}
	if !bpContainsString(report.Refusals, "unsupported_platform") {
		t.Fatalf("missing platform refusal: %v", report.Refusals)
	}
}

func TestProductionProfileAssertMessage(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	scenario := mustMap(t, mustMap(t, P["scenarios"])["audit_unreachable"])
	err := AssertProductionReady(scenario["profile"], scenario["topology"], nil, nil)
	var policyErr *ProductionPolicyError
	if !errors.As(err, &policyErr) {
		t.Fatalf("expected ProductionPolicyError, got %v", err)
	}
	if policyErr.Message != mustString(t, P["assert_message_example"]) {
		t.Fatalf("message=%q want %q", policyErr.Message, mustString(t, P["assert_message_example"]))
	}
	for _, refusal := range stringsFromFixture(t, scenario["refusals"]) {
		if !strings.Contains(policyErr.Message, refusal) {
			t.Fatalf("message %q missing refusal %q", policyErr.Message, refusal)
		}
	}
	if err := AssertProductionReady(P["profile"], P["topology"], nil, nil); err != nil {
		t.Fatalf("valid profile refused: %v", err)
	}
}

func TestProductionProfileMalformedInputs(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	profileMap := mustMap(t, P["profile"])
	topologyMap := mustMap(t, P["topology"])
	bad := func(mutateProfile, mutateTopology func(profile map[string]any, topology map[string]any)) error {
		profile := cloneJSONMap(t, profileMap)
		topology := cloneJSONMap(t, topologyMap)
		if mutateProfile != nil {
			mutateProfile(profile, topology)
		}
		if mutateTopology != nil {
			mutateTopology(profile, topology)
		}
		_, err := ValidateProductionProfile(profile, topology, nil, nil)
		return err
	}
	assertPolicy := func(name string, err error) {
		t.Helper()
		var policyErr *ProductionPolicyError
		if !errors.As(err, &policyErr) {
			t.Fatalf("%s: expected ProductionPolicyError, got %v", name, err)
		}
	}
	profileMutations := []struct {
		name   string
		mutate func(p map[string]any, _ map[string]any)
	}{
		{"unexpected", func(p map[string]any, _ map[string]any) { p["unexpected"] = 1 }},
		{"schema", func(p map[string]any, _ map[string]any) { p["schema"] = "wrong" }},
		{"version bool", func(p map[string]any, _ map[string]any) { p["version"] = true }},
		{"threshold extra", func(p map[string]any, _ map[string]any) { mustMap(t, p["threshold"])["extra"] = 1 }},
		{"threshold k 0", func(p map[string]any, _ map[string]any) { mustMap(t, p["threshold"])["k"] = 0 }},
		{"threshold k 4", func(p map[string]any, _ map[string]any) { mustMap(t, p["threshold"])["k"] = 4 }},
		{"threshold n 65", func(p map[string]any, _ map[string]any) { mustMap(t, p["threshold"])["n"] = 65 }},
		{"threshold k bool", func(p map[string]any, _ map[string]any) { mustMap(t, p["threshold"])["k"] = true }},
		{"caller too long", func(p map[string]any, _ map[string]any) {
			mustMap(t, p["broker"])["caller_allowlist"] = []any{strings.Repeat("x", 65)}
		}},
		{"broker extra", func(p map[string]any, _ map[string]any) { mustMap(t, p["broker"])["extra"] = "x" }},
		{"empty providers", func(p map[string]any, _ map[string]any) { p["providers"] = []any{} }},
	}
	for _, tc := range profileMutations {
		assertPolicy(tc.name, bad(tc.mutate, nil))
	}
	topologyMutations := []struct {
		name   string
		mutate func(topo map[string]any)
	}{
		{"version 0", func(topo map[string]any) { envelopeOf(t, topo)["version"] = 0 }},
		{"kdf md5", func(topo map[string]any) { envelopeOf(t, topo)["kdf"] = "md5" }},
		{"kdf floor", func(topo map[string]any) { envelopeOf(t, topo)["kdf_floor"] = 22 }},
		{"kdf ceiling", func(topo map[string]any) { envelopeOf(t, topo)["kdf_ceiling"] = 10_000_001 }},
		{"salt short", func(topo map[string]any) { envelopeOf(t, topo)["salt"] = strings.Repeat("11", 31) }},
		{"nonce short", func(topo map[string]any) { envelopeOf(t, topo)["nonce"] = strings.Repeat("a1", 11) }},
		{"salt uppercase", func(topo map[string]any) { envelopeOf(t, topo)["salt"] = strings.Repeat("AA", 32) }},
	}
	for _, tc := range topologyMutations {
		assertPolicy(tc.name, bad(nil, func(_ map[string]any, topology map[string]any) { tc.mutate(topology) }))
	}
	for _, badPath := range []string{"relative/key", "/etc/../key", "/etc//key"} {
		path := badPath
		assertPolicy("file path "+path, bad(func(p map[string]any, _ map[string]any) {
			files := mustList(t, p["files"])
			mustMap(t, files[0])["path"] = path
		}, nil))
	}
	assertPolicy("duplicate file", bad(func(p map[string]any, _ map[string]any) {
		files := mustList(t, p["files"])
		p["files"] = append(files, copyMap(mustMap(t, files[0])))
	}, nil))
	for _, badMode := range []any{[]any{}, map[string]any{}, []any{"production"}} {
		mode := badMode
		assertPolicy("deployment mode", bad(func(p map[string]any, _ map[string]any) {
			mustMap(t, p["deployment"])["mode"] = mode
		}, nil))
	}
	for _, badKey := range []string{"   ", "\n", "a\x00b", strings.Repeat("x", 65)} {
		key := badKey
		assertPolicy("anchor key "+key, bad(func(p map[string]any, _ map[string]any) {
			mustMap(t, p["anchor"])["key_id"] = key
		}, nil))
	}
	assertPolicy("duplicate optional controls", bad(func(p map[string]any, _ map[string]any) {
		p["optional_controls"] = []any{"tpm", "tpm"}
	}, nil))
	assertPolicy("optional controls string", bad(func(p map[string]any, _ map[string]any) {
		p["optional_controls"] = "tpm"
	}, nil))
	assertPolicy("verifier without hardware", bad(func(p map[string]any, _ map[string]any) {
		providers := mustList(t, p["providers"])
		mustMap(t, providers[0])["hardware_verifier"] = "attestor-without-hardware"
	}, nil))
}

func envelopeOf(t *testing.T, topology map[string]any) map[string]any {
	t.Helper()
	shares := mustList(t, topology["shares"])
	first := mustMap(t, shares[0])
	return mustMap(t, first["envelope"])
}

func TestProductionProfileOptionalControls(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	profile := cloneJSONMap(t, mustMap(t, P["profile"]))
	profile["optional_controls"] = []any{"os_keystore", "tpm"}
	report, err := ValidateProductionProfile(profile, P["topology"], nil, nil)
	if err != nil || !report.OK || len(report.Refusals) != 0 {
		t.Fatalf("optional controls rejected: %v %+v", err, report)
	}
	parsed, err := ProductionProfileFromMapping(profile)
	if err != nil {
		t.Fatalf("parse optional controls: %v", err)
	}
	assertStringsEqual(t, parsed.OptionalControls, []string{"os_keystore", "tpm"})
}

func TestProductionProfileEndpointShapes(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	profileMap := mustMap(t, P["profile"])
	auditReport := func(sink string) *ProductionReport {
		profile := cloneJSONMap(t, profileMap)
		mustMap(t, profile["audit"])["sink"] = sink
		report, err := ValidateProductionProfile(profile, P["topology"], nil, nil)
		if err != nil {
			t.Fatalf("sink %q: %v", sink, err)
		}
		return report
	}
	for _, badSink := range []string{"https://", "tls://", "https:///path", "unix://relative", "unix:///"} {
		report := auditReport(badSink)
		if report.OK {
			t.Fatalf("sink %q should be refused", badSink)
		}
		if !bpContainsString(report.Refusals, "audit_sink_invalid") {
			t.Fatalf("sink %q refusals %v missing audit_sink_invalid", badSink, report.Refusals)
		}
	}
	if report := auditReport("unix:///run/audit.sock"); !report.OK {
		t.Fatalf("unix sink refused: %v", report.Refusals)
	}
	if report := auditReport("tls://audit.example:8443/sink"); !report.OK {
		t.Fatalf("tls sink refused: %v", report.Refusals)
	}
}

func TestProductionProfileCLI(t *testing.T) {
	fx := loadCoreVectors(t)
	P := mustMap(t, fx["production_profile"])
	profileMap := mustMap(t, P["profile"])
	topologyMap := mustMap(t, P["topology"])
	dir := t.TempDir()
	profileFile := filepath.Join(dir, "profile.json")
	topologyFile := filepath.Join(dir, "topology.json")
	writeValue := func(path string, value any) {
		t.Helper()
		var data []byte
		switch v := value.(type) {
		case string:
			data = []byte(v)
		default:
			encoded, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			data = encoded
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	run := func(argv ...string) (int, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		code := ProductionProfileMainIO(argv, &buf)
		var payload map[string]any
		if err := json.Unmarshal(buf.Bytes(), &payload); err != nil {
			t.Fatalf("payload %q: %v", buf.String(), err)
		}
		return code, payload
	}
	containsRefusal := func(payload map[string]any, needle string) bool {
		refusals, _ := payload["refusals"].([]any)
		for _, item := range refusals {
			if s, ok := item.(string); ok && strings.Contains(s, needle) {
				return true
			}
		}
		return false
	}
	writeValue(profileFile, profileMap)
	writeValue(topologyFile, topologyMap)
	code, payload := run("--profile", profileFile, "--topology", topologyFile, "--json")
	if code != 0 || !mustBool(t, payload["ok"]) || len(mustList(t, payload["refusals"])) != 0 {
		t.Fatalf("valid CLI run: code=%d payload=%v", code, payload)
	}
	badProfile := cloneJSONMap(t, profileMap)
	mustMap(t, badProfile["audit"])["reachable"] = false
	writeValue(profileFile, badProfile)
	code, payload = run("--profile", profileFile, "--topology", topologyFile, "--json")
	if code != 1 || mustBool(t, payload["ok"]) || !containsRefusal(payload, "audit_unreachable") {
		t.Fatalf("refused CLI run: code=%d payload=%v", code, payload)
	}
	writeValue(profileFile, "{not json")
	code, payload = run("--profile", profileFile, "--topology", topologyFile, "--json")
	if code != 2 || mustBool(t, payload["ok"]) || len(mustList(t, payload["refusals"])) == 0 {
		t.Fatalf("bad JSON CLI run: code=%d payload=%v", code, payload)
	}
	encodedProfile, err := json.Marshal(profileMap)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	duplicate := strings.Replace(
		string(encodedProfile),
		`"schema":"bubble-production-profile-v1"`,
		`"schema":"bubble-production-profile-v1","schema":"bubble-production-profile-v1"`,
		1,
	)
	writeValue(profileFile, duplicate)
	code, payload = run("--profile", profileFile, "--topology", topologyFile, "--json")
	if code != 2 || mustBool(t, payload["ok"]) || !containsRefusal(payload, "duplicate JSON key") {
		t.Fatalf("duplicate key CLI run: code=%d payload=%v", code, payload)
	}
	code, payload = run("--json")
	if code != 2 || mustBool(t, payload["ok"]) {
		t.Fatalf("missing args CLI run: code=%d payload=%v", code, payload)
	}
}
