// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func brlBaseEnv() map[string]any {
	return map[string]any{
		"BUBBLE_BROKER_KEY_FILE":            "/etc/bubble-broker/broker.key",
		"BUBBLE_BROKER_STATE":               "/var/lib/bubble-broker/broker-state.json",
		"BUBBLE_BROKER_AUDIT":               "/var/lib/bubble-broker/audit.jsonl",
		"BUBBLE_BROKER_SOCKET":              "/run/bubble-broker/broker.sock",
		"BUBBLE_BROKER_ALLOWED_UID":         "983",
		"BUBBLE_BROKER_CALLERS_FILE":        "/etc/bubble-broker/callers.json",
		"BUBBLE_WITNESS_ENDPOINT":           "witness.example:8443",
		"BUBBLE_WITNESS_SERVER_NAME":        "witness.example",
		"BUBBLE_WITNESS_CA_FILE":            "/etc/bubble-broker/tls/witness-ca.pem",
		"BUBBLE_WITNESS_CERTFILE":           "/etc/bubble-broker/tls/broker-client.pem",
		"BUBBLE_WITNESS_KEYFILE":            "/etc/bubble-broker/tls/broker-client.key",
		"BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE": "/etc/bubble-broker/tls/witness-anchor.json",
	}
}

func brlCloneEnv(base map[string]any) map[string]any {
	out := make(map[string]any, len(base))
	for key, value := range base {
		out[key] = value
	}
	return out
}

func TestBrokerLauncherParseConfigDefaultsAndRefusals(t *testing.T) {
	cfg, err := ParseBrokerConfig(brlCloneEnv(brlBaseEnv()))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	if cfg.AllowedUID != 983 || cfg.MaxRequestBytes != 65536 || !cfg.Memlock {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	if !strings.Contains(cfg.String(), "hidden") {
		t.Fatalf("String() hides nothing: %s", cfg.String())
	}
	for key := range brlBaseEnv() {
		if key == "BUBBLE_WITNESS_SERVER_NAME" {
			continue
		}
		bad := brlBaseEnv()
		bad[key] = ""
		if _, err := ParseBrokerConfig(bad); err == nil {
			t.Fatalf("%s empty accepted", key)
		} else {
			var launchErr *LauncherError
			if !errors.As(err, &launchErr) {
				t.Fatalf("%s wrong error type %T", key, err)
			}
		}
	}
	refuse := func(mutate map[string]any, fragment string) {
		t.Helper()
		env := brlBaseEnv()
		for key, value := range mutate {
			env[key] = value
		}
		_, err := ParseBrokerConfig(env)
		if err == nil || !strings.Contains(err.Error(), fragment) {
			t.Fatalf("mutate %v: expected %q, got %v", mutate, fragment, err)
		}
		var launchErr *LauncherError
		if !errors.As(err, &launchErr) {
			t.Fatalf("mutate %v: expected LauncherError, got %T", mutate, err)
		}
	}
	refuse(map[string]any{"BUBBLE_BROKER_ALLOWED_UID": "-1"}, "invalid UID or request bound")
	refuse(map[string]any{"BUBBLE_BROKER_MAX_REQUEST_BYTES": "0"}, "invalid UID or request bound")
	refuse(map[string]any{"BUBBLE_BROKER_MAX_REQUEST_BYTES": "65537"}, "invalid UID or request bound")
	refuse(map[string]any{"BUBBLE_BROKER_ALLOWED_UID": "abc"}, "invalid numeric configuration")
	refuse(map[string]any{"BUBBLE_BROKER_PKCS11_MODULE": "/usr/lib/pkcs11.so"}, "signer backend configuration is not wired in this launcher")
	refuse(map[string]any{"BUBBLE_BROKER_SIGNER_BACKEND": "pkcs11"}, "signer backend configuration is not wired in this launcher")
	cfg2, err := ParseBrokerConfig(brlCloneEnv(func() map[string]any {
		env := brlBaseEnv()
		env["BUBBLE_BROKER_SIGNER_BACKEND"] = "  "
		return env
	}()))
	if err != nil || cfg2.AllowedUID != 983 {
		t.Fatalf("empty signer backend: %v %#v", err, cfg2)
	}
}

func TestBrokerLauncherConfigMetricsMemlockAndEndpoint(t *testing.T) {
	env := brlBaseEnv()
	env["BUBBLE_BROKER_METRICS_HOST"] = "127.0.0.1"
	env["BUBBLE_BROKER_METRICS_PORT"] = "9100"
	env["BUBBLE_BROKER_MEMLOCK"] = "0"
	env["BUBBLE_BROKER_CALLER_ID"] = "custom-broker"
	env["BUBBLE_BROKER_MAX_REQUEST_BYTES"] = "4096"
	cfg, err := ParseBrokerConfig(env)
	if err != nil {
		t.Fatalf("metrics config: %v", err)
	}
	if cfg.MetricsHost != "127.0.0.1" || cfg.MetricsPort != 9100 || cfg.Memlock || cfg.CallerID != "custom-broker" || cfg.MaxRequestBytes != 4096 {
		t.Fatalf("config = %#v", cfg)
	}
	refuse := func(mutate map[string]any, fragment string) {
		t.Helper()
		bad := brlBaseEnv()
		for key, value := range mutate {
			bad[key] = value
		}
		_, err := ParseBrokerConfig(bad)
		if err == nil || !strings.Contains(err.Error(), fragment) {
			t.Fatalf("%v: expected %q, got %v", mutate, fragment, err)
		}
	}
	refuse(map[string]any{"BUBBLE_BROKER_METRICS_HOST": "127.0.0.1"}, "metrics host and port must be set together")
	refuse(map[string]any{"BUBBLE_BROKER_METRICS_PORT": "9100"}, "metrics host and port must be set together")
	refuse(map[string]any{"BUBBLE_BROKER_METRICS_HOST": "127.0.0.1", "BUBBLE_BROKER_METRICS_PORT": "abc"}, "metrics port must be numeric")
	refuse(map[string]any{"BUBBLE_BROKER_METRICS_HOST": "127.0.0.1", "BUBBLE_BROKER_METRICS_PORT": "0"}, "metrics port out of range")
	refuse(map[string]any{"BUBBLE_BROKER_METRICS_HOST": "127.0.0.1", "BUBBLE_BROKER_METRICS_PORT": "65536"}, "metrics port out of range")
	refuse(map[string]any{"BUBBLE_WITNESS_ENDPOINT": "host:abc"}, "witness endpoint must be host:port")
	refuse(map[string]any{"BUBBLE_WITNESS_ENDPOINT": "host:0"}, "witness port out of range")
	refuse(map[string]any{"BUBBLE_WITNESS_ENDPOINT": "host:70000"}, "witness port out of range")
	refuse(map[string]any{"BUBBLE_BROKER_CALLER_ID": "  "}, "caller id must not be empty")
	trimmed := brlBaseEnv()
	trimmed["BUBBLE_WITNESS_ENDPOINT"] = "  host:8443  "
	trimmedCfg, err := ParseBrokerConfig(trimmed)
	if err != nil || trimmedCfg.WitnessPort != 8443 {
		t.Fatalf("trimmed endpoint: %v %#v", err, trimmedCfg)
	}
}

func TestBrokerLauncherLoadCallersRoundTripAndRefusals(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	entry := map[string]any{
		"schema": "bubble-production-callers-v1",
		"callers": []any{map[string]any{
			"caller_id":            "app-a",
			"classical_public_hex": hex.EncodeToString(kp.Public().Classical),
			"pqc_public_hex":       hex.EncodeToString(kp.Public().PQC),
			"operations":           []any{"health", "sign"},
			"algorithms":           []any{"bubble-production-hybrid-v1"},
			"key_ids":              []any{"k1"},
		}},
	}
	writeJSON := func(value any) string {
		file := filepath.Join(dir, "callers.json")
		data := ceremonySortedJSON(value)
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatalf("write callers: %v", err)
		}
		return file
	}
	file := writeJSON(entry)
	loaded, err := LoadCallers(file)
	if err != nil {
		t.Fatalf("load callers: %v", err)
	}
	if len(loaded) != 1 || loaded["app-a"] == nil {
		t.Fatalf("loaded = %#v", loaded)
	}
	if len(loaded["app-a"].Operations) != 2 || loaded["app-a"].Operations[0] != "health" || loaded["app-a"].Operations[1] != "sign" {
		t.Fatalf("operations = %v", loaded["app-a"].Operations)
	}
	withExtra := brlCloneEnv(entry)
	withExtra["extra"] = 1
	writeJSON(withExtra)
	if _, err := LoadCallers(file); err == nil {
		t.Fatal("extra top-level field accepted")
	}
	mutations := []map[string]any{
		{"operations": map[string]any{"sign": 1}},
		{"algorithms": map[string]any{"a": 1}},
		{"algorithms": "a"},
	}
	for _, mutation := range mutations {
		bad := map[string]any{
			"schema": "bubble-production-callers-v1",
			"callers": []any{map[string]any{
				"caller_id":            "app-a",
				"classical_public_hex": hex.EncodeToString(kp.Public().Classical),
				"pqc_public_hex":       hex.EncodeToString(kp.Public().PQC),
				"operations":           []any{"health", "sign"},
				"algorithms":           []any{"bubble-production-hybrid-v1"},
				"key_ids":              []any{"k1"},
			}},
		}
		callerEntry := bad["callers"].([]any)[0].(map[string]any)
		for key, value := range mutation {
			callerEntry[key] = value
		}
		writeJSON(bad)
		if _, err := LoadCallers(file); err == nil {
			t.Fatalf("mutation %v accepted", mutation)
		}
	}
	if _, err := LoadCallers(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing file accepted")
	}
	duplicate := map[string]any{
		"schema": "bubble-production-callers-v1",
		"callers": []any{
			map[string]any{
				"caller_id":            "app-a",
				"classical_public_hex": hex.EncodeToString(kp.Public().Classical),
				"pqc_public_hex":       hex.EncodeToString(kp.Public().PQC),
				"operations":           []any{"health", "sign"},
				"algorithms":           []any{"bubble-production-hybrid-v1"},
				"key_ids":              []any{"k1"},
			},
			map[string]any{
				"caller_id":            "app-a",
				"classical_public_hex": hex.EncodeToString(kp.Public().Classical),
				"pqc_public_hex":       hex.EncodeToString(kp.Public().PQC),
				"operations":           []any{"health", "sign"},
				"algorithms":           []any{"bubble-production-hybrid-v1"},
				"key_ids":              []any{"k1"},
			},
		},
	}
	writeJSON(duplicate)
	if _, err := LoadCallers(file); err == nil || !strings.Contains(err.Error(), "duplicate caller_id") {
		t.Fatalf("duplicate error = %v", err)
	}
	writeJSON(map[string]any{"schema": "other", "callers": []any{}})
	if _, err := LoadCallers(file); err == nil || !strings.Contains(err.Error(), "schema is not supported") {
		t.Fatalf("wrong schema error = %v", err)
	}
	if err := os.WriteFile(file, []byte("not json"), 0o600); err != nil {
		t.Fatalf("write not json: %v", err)
	}
	if _, err := LoadCallers(file); err == nil || !strings.Contains(err.Error(), "unreadable or malformed") {
		t.Fatalf("not json error = %v", err)
	}
}

func TestBrokerLauncherAnchorLoaderAndEndpointValidation(t *testing.T) {
	dir := t.TempDir()
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	anchor := filepath.Join(dir, "anchor.json")
	anchorData := map[string]any{
		"schema":               "bubble-production-anchor-public-v1",
		"classical_public_hex": hex.EncodeToString(kp.Public().Classical),
		"pqc_public_hex":       hex.EncodeToString(kp.Public().PQC),
	}
	if err := os.WriteFile(anchor, []byte(ceremonySortedJSON(anchorData)), 0o600); err != nil {
		t.Fatalf("write anchor: %v", err)
	}
	loaded, err := LoadAnchorPublic(anchor)
	if err != nil {
		t.Fatalf("load anchor: %v", err)
	}
	if string(loaded.Classical) != string(kp.Public().Classical) || string(loaded.PQC) != string(kp.Public().PQC) {
		t.Fatal("anchor public bytes mismatch")
	}
	for _, bad := range []string{
		"not json",
		`{"schema":"wrong"}`,
		"{}",
	} {
		if err := os.WriteFile(anchor, []byte(bad), 0o600); err != nil {
			t.Fatalf("write bad anchor: %v", err)
		}
		if _, err := LoadAnchorPublic(anchor); err == nil {
			t.Fatalf("bad anchor accepted: %s", bad)
		} else {
			var launchErr *LauncherError
			if !errors.As(err, &launchErr) {
				t.Fatalf("bad anchor error type = %T", err)
			}
		}
	}
	if _, err := LoadAnchorPublic(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing anchor accepted")
	}
	if runtime.GOOS != "windows" {
		// Restore valid anchor before linking.
		if err := os.WriteFile(anchor, []byte(ceremonySortedJSON(anchorData)), 0o600); err != nil {
			t.Fatalf("restore anchor: %v", err)
		}
		link := filepath.Join(dir, "anchor-link.json")
		if err := os.Symlink(anchor, link); err == nil {
			if _, err := LoadAnchorPublic(link); err == nil {
				t.Fatal("symlinked anchor accepted")
			}
		}
	}
	badEndpoints := []string{
		"no-port",
		"host:0",
		"host:70000",
		":8443",
		"host:abc",
		"host:²",
		"*:8443",
		"0.0.0.0:8443",
		"[::]:8443",
		"[0:0:0:0:0:0:0:0]:8443",
		"[::ffff:0.0.0.0]:8443",
		"host:1:2",
		"::1",
		"host :8443",
	}
	for _, endpoint := range badEndpoints {
		env := brlBaseEnv()
		env["BUBBLE_WITNESS_ENDPOINT"] = endpoint
		if _, err := ParseBrokerConfig(env); err == nil {
			t.Fatalf("bad endpoint accepted: %q", endpoint)
		} else {
			var launchErr *LauncherError
			if !errors.As(err, &launchErr) {
				t.Fatalf("bad endpoint %q error type = %T", endpoint, err)
			}
		}
	}
	env := brlBaseEnv()
	env["BUBBLE_WITNESS_ENDPOINT"] = "  host:8443  "
	cfg, err := ParseBrokerConfig(env)
	if err != nil || cfg.WitnessPort != 8443 {
		t.Fatalf("trimmed endpoint = %#v, %v", cfg, err)
	}
	good := brlBaseEnv()
	good["BUBBLE_WITNESS_ENDPOINT"] = "[::1]:8443"
	delete(good, "BUBBLE_WITNESS_SERVER_NAME")
	cfg, err = ParseBrokerConfig(good)
	if err != nil || cfg.WitnessHost != "::1" || cfg.WitnessServerName != "::1" {
		t.Fatalf("ipv6 endpoint = %#v, %v", cfg, err)
	}
	canonical := brlBaseEnv()
	canonical["BUBBLE_WITNESS_ENDPOINT"] = "[0:0:0:0:0:0:0:1]:8443"
	cfg, err = ParseBrokerConfig(canonical)
	if err != nil || cfg.WitnessHost != "::1" {
		t.Fatalf("canonical endpoint = %#v, %v", cfg, err)
	}
	named := brlBaseEnv()
	named["BUBBLE_WITNESS_ENDPOINT"] = "witness.example:8443"
	cfg, err = ParseBrokerConfig(named)
	if err != nil || cfg.WitnessHost != "witness.example" || cfg.WitnessServerName != "witness.example" || cfg.WitnessPort != 8443 {
		t.Fatalf("named endpoint = %#v, %v", cfg, err)
	}
}

func TestBrokerLauncherMainConfigRefusals(t *testing.T) {
	var code int
	out, _ := celCapture(func() { code = BrokerMain(map[string]any{}) })
	if code != 2 {
		t.Fatalf("missing config rc = %d out=%s", code, out)
	}
	if !strings.Contains(out, "missing configuration") {
		t.Fatalf("missing config output = %s", out)
	}
	bad := brlBaseEnv()
	bad["BUBBLE_BROKER_SIGNER_BACKEND"] = "pkcs11"
	out, _ = celCapture(func() { code = BrokerMain(bad) })
	if code != 2 || !strings.Contains(out, "signer backend configuration is not wired") {
		t.Fatalf("signer backend rc=%d out=%s", code, out)
	}
	out, _ = celCapture(func() { code = BrokerMain([]any{"not", "a", "map"}) })
	if code != 2 || !strings.Contains(out, "environment must be a mapping") {
		t.Fatalf("env type rc=%d out=%s", code, out)
	}
}

func TestBrokerLauncherBuildMetricsRefusal(t *testing.T) {
	dir := t.TempDir()
	cfg := &BrokerConfig{
		KeyFile: filepath.Join(dir, "missing.key"), StatePath: filepath.Join(dir, "state.json"),
		AuditPath: filepath.Join(dir, "audit.jsonl"), SocketPath: filepath.Join(dir, "broker.sock"),
		CallersFile: filepath.Join(dir, "callers.json"), WitnessAnchorFile: filepath.Join(dir, "anchor.json"),
	}
	if _, err := BuildBrokerServer(cfg, map[string]any{}); err == nil {
		t.Fatal("invalid metrics accepted")
	} else {
		var launchErr *LauncherError
		if !errors.As(err, &launchErr) || err.Error() != "metrics must be a ProductionMetrics" {
			t.Fatalf("metrics error = %T %v", err, err)
		}
	}
}
