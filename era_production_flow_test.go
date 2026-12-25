// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func TestEraProductionFlowMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	F := mustMap(t, fx["era_production_flow"])
	PROFILE := mustMap(t, mustMap(t, fx["production_profile"])["profile"])
	report, err := RunEraFlow(PROFILE)
	if err != nil {
		t.Fatalf("run flow: %v", err)
	}
	assertCanonEqual(t, report.ToDict(), F["report"])
	if !report.OK {
		t.Fatal("expected flow ok")
	}
	if len(report.Checks) != 23 {
		t.Fatalf("checks=%d want 23", len(report.Checks))
	}
	if err := AssertEraFlow(report); err != nil {
		t.Fatalf("assert era flow: %v", err)
	}
}

func TestEraProductionFlowInputRefusals(t *testing.T) {
	fx := loadCoreVectors(t)
	F := mustMap(t, fx["era_production_flow"])
	errorsFixture := mustMap(t, F["errors"])
	PROFILE := mustMap(t, mustMap(t, fx["production_profile"])["profile"])
	expectFlowError := func(name string, err error, wantMessage string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error %q, got nil", name, wantMessage)
		}
		var target *EraFlowError
		if !errors.As(err, &target) {
			t.Fatalf("%s: expected EraFlowError, got %T %v", name, err, err)
		}
		if target.Message != wantMessage {
			t.Fatalf("%s: message=%q want %q", name, target.Message, wantMessage)
		}
	}
	_, err := RunEraFlow(PROFILE, EraFlowOptions{Habitat: []byte{}})
	expectFlowError("empty_habitat", err, mustString(t, errorsFixture["empty_habitat"]))
	_, err = RunEraFlow(PROFILE, EraFlowOptions{Payload: []byte{}})
	expectFlowError("empty_payload", err, mustString(t, errorsFixture["empty_payload"]))
	_, err = RunEraFlow(PROFILE, EraFlowOptions{Era: intPtr(0)})
	expectFlowError("era_zero", err, mustString(t, errorsFixture["era_zero"]))
	low := cloneJSONMap(t, PROFILE)
	low["threshold"] = map[string]any{"k": 1, "n": 2, "min_domains": 1}
	_, err = RunEraFlow(low)
	expectFlowError("threshold_below_two", err, mustString(t, errorsFixture["threshold_below_two"]))
	refused := cloneJSONMap(t, PROFILE)
	mustMap(t, refused["audit"])["reachable"] = false
	_, err = RunEraFlow(refused)
	if err == nil || !strings.HasPrefix(err.Error(), "production profile refused: ") {
		t.Fatalf("refused profile: %v", err)
	}
	var flowErr *EraFlowError
	if !errors.As(err, &flowErr) {
		t.Fatalf("refused profile error type: %T", err)
	}
	malformed := cloneJSONMap(t, PROFILE)
	malformed["extra"] = 1
	_, err = RunEraFlow(malformed)
	if err == nil || !strings.HasPrefix(err.Error(), "production profile refused: profile must have exactly") {
		t.Fatalf("malformed profile: %v", err)
	}
	var malformedFlowErr *EraFlowError
	if !errors.As(err, &malformedFlowErr) {
		t.Fatalf("malformed profile error type: %T", err)
	}
	_, err = RunEraFlow(PROFILE, EraFlowOptions{Era: intPtr(100_001)})
	if err == nil || !strings.Contains(err.Error(), "era exceeds supported maximum") {
		t.Fatalf("era max: %v", err)
	}
	typed, err := ProductionProfileFromMapping(PROFILE)
	if err != nil {
		t.Fatalf("profile parse: %v", err)
	}
	typed.Providers = nil
	_, err = RunEraFlow(typed)
	expectFlowError("typed_empty_providers", err, "production profile refused: providers must be a non-empty bounded list")
}

func TestEraProductionFlowAssertFailsClosed(t *testing.T) {
	fx := loadCoreVectors(t)
	F := mustMap(t, fx["era_production_flow"])
	PROFILE := mustMap(t, mustMap(t, fx["production_profile"])["profile"])
	err := AssertEraFlow(nil)
	var target *EraFlowError
	if !errors.As(err, &target) || target.Message != mustString(t, mustMap(t, F["errors"])["assert_invalid"]) {
		t.Fatalf("nil assert: %v", err)
	}
	report, err := RunEraFlow(PROFILE, EraFlowOptions{Era: intPtr(2)})
	if err != nil {
		t.Fatalf("run era 2: %v", err)
	}
	if report.InitialEra != 2 || report.RotatedEra != 3 || !report.OK {
		t.Fatalf("era 2 report: initial=%d rotated=%d ok=%v", report.InitialEra, report.RotatedEra, report.OK)
	}
	broken := cloneJSONMap(t, report.ToDict())
	broken["ok"] = false
	checks := mustList(t, broken["checks"])
	mustMap(t, checks[0])["ok"] = false
	err = AssertEraFlow(broken)
	if err == nil || !strings.Contains(err.Error(), "ERA production flow refused: production_profile_ready") {
		t.Fatalf("broken assert: %v", err)
	}
}

func TestEraProductionFlowTerminalCustodianPath(t *testing.T) {
	fx := loadCoreVectors(t)
	PROFILE := mustMap(t, mustMap(t, fx["production_profile"])["profile"])
	custodian, err := core.NewReferenceCustodian(core.ReferenceCustodianOptions{AllowInsecureSandbox: true})
	if err != nil {
		t.Fatalf("sandbox custodian: %v", err)
	}
	report, err := RunEraFlow(PROFILE, EraFlowOptions{TerminalCustodian: custodian})
	if err != nil {
		t.Fatalf("run terminal flow: %v", err)
	}
	if !report.OK {
		t.Fatal("expected terminal flow ok")
	}
	if len(report.Checks) != 26 {
		t.Fatalf("checks=%d want 26", len(report.Checks))
	}
	checks := map[string]bool{}
	for _, check := range report.Checks {
		checks[check.Name] = check.OK
	}
	for _, name := range []string{
		"terminal_era_custodian_round_trip",
		"terminal_era_destroy_refused",
		"terminal_era_backup_cannot_resurrect",
	} {
		ok, present := checks[name]
		if !present || !ok {
			t.Fatalf("terminal check %s present=%v ok=%v", name, present, ok)
		}
	}
	if err := AssertEraFlow(report); err != nil {
		t.Fatalf("assert terminal flow: %v", err)
	}
	_, err = RunEraFlow(PROFILE, EraFlowOptions{TerminalCustodian: struct{}{}})
	if err == nil {
		t.Fatal("expected invalid terminal custodian refusal")
	}
	var flowErr *EraFlowError
	if !errors.As(err, &flowErr) {
		t.Fatalf("invalid custodian error type %T", err)
	}
	if !strings.Contains(flowErr.Message, "terminal era flow refused") {
		t.Fatalf("invalid custodian message=%q", flowErr.Message)
	}
}
