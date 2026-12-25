// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type wlTestRevocation struct{}

func (wlTestRevocation) CheckPeerCertificate([]byte, time.Duration) error { return nil }

func wlFixturesDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("test", "fixtures", "tls"))
	if err != nil {
		t.Fatalf("abs tls: %v", err)
	}
	return dir
}

func wlKeyPath(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join(wlFixturesDir(t), name)
	if !strings.HasSuffix(name, ".key") || runtime.GOOS == "windows" {
		return src
	}
	dst := filepath.Join(t.TempDir(), name)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return dst
}

func wlFixturePath(name string) string {
	return filepath.Join("test", "fixtures", "tls", name)
}

func wlBaseEnv() map[string]any {
	return map[string]any{
		"BUBBLE_WITNESS_KEY_FILE":        "/etc/bubble-witness/witness.key",
		"BUBBLE_WITNESS_STATE_PATH":      "/var/lib/bubble-witness/witness.json",
		"BUBBLE_WITNESS_HOST":            "witness-host",
		"BUBBLE_WITNESS_BROKER_HOST":     "broker-host",
		"BUBBLE_WITNESS_BIND_HOST":       "0.0.0.0",
		"BUBBLE_WITNESS_PORT":            "8443",
		"BUBBLE_WITNESS_CERTFILE":        "/etc/bubble-witness/tls/server.pem",
		"BUBBLE_WITNESS_KEYFILE":         "/etc/bubble-witness/tls/server.key",
		"BUBBLE_WITNESS_CLIENT_CA_FILE":  "/etc/bubble-witness/tls/client-ca.pem",
		"BUBBLE_WITNESS_ALLOWED_CALLERS": "app-a, app-b",
		"BUBBLE_WITNESS_STREAM_GRANTS":   "app-a:broker-audit, app-b:broker-audit",
	}
}

func wlCopyEnv(base map[string]any) map[string]any {
	out := make(map[string]any, len(base))
	for k, v := range base {
		out[k] = v
	}
	return out
}

func wlCaptureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return string(data)
}

func TestWitnessLauncherParseConfig(t *testing.T) {
	cfg, err := ParseConfig(wlBaseEnv())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Port != 8443 {
		t.Fatalf("port: %d", cfg.Port)
	}
	assertStringsEqual(t, cfg.AllowedCallers, []string{"app-a", "app-b"})
	if cfg.RequestTimeout != 5.0 || cfg.MaxConnections != 16 || !cfg.Memlock {
		t.Fatalf("defaults wrong: timeout=%v maxConn=%d memlock=%v", cfg.RequestTimeout, cfg.MaxConnections, cfg.Memlock)
	}
	if !strings.Contains(cfg.String(), "hidden") {
		t.Fatalf("string: %s", cfg.String())
	}
	if len(cfg.StreamGrants) != 2 {
		t.Fatalf("grants length: %d", len(cfg.StreamGrants))
	}
	if cfg.StreamGrants[0][0] != "app-a" || cfg.StreamGrants[1][0] != "app-b" {
		t.Fatalf("grant callers wrong: %v", cfg.StreamGrants)
	}
	s0, _ := cfg.StreamGrants[0][1].([]string)
	s1, _ := cfg.StreamGrants[1][1].([]string)
	if len(s0) != 1 || s0[0] != "broker-audit" || len(s1) != 1 || s1[0] != "broker-audit" {
		t.Fatalf("grant streams wrong: %v %v", s0, s1)
	}
}

func TestWitnessLauncherParseConfigRefusesBadValues(t *testing.T) {
	base := wlBaseEnv()
	for key := range base {
		bad := wlCopyEnv(base)
		bad[key] = ""
		if _, err := ParseConfig(bad); err == nil {
			t.Fatalf("expected LauncherError for empty %s", key)
		} else {
			var launcherErr *LauncherError
			if !errors.As(err, &launcherErr) {
				t.Fatalf("expected LauncherError for %s, got %T", key, err)
			}
		}
	}
	cases := []struct {
		key   string
		value string
		want  string
	}{
		{"BUBBLE_WITNESS_PORT", "not-a-port", "invalid numeric configuration"},
		{"BUBBLE_WITNESS_PORT", "-1", "witness port out of range"},
		{"BUBBLE_WITNESS_PORT", "65536", "witness port out of range"},
		{"BUBBLE_WITNESS_REQUEST_TIMEOUT", "0", "request timeout must be a positive finite number"},
		{"BUBBLE_WITNESS_REQUEST_TIMEOUT", "inf", "request timeout must be a positive finite number"},
		{"BUBBLE_WITNESS_MAX_CONNECTIONS", "0", "max connections out of range"},
		{"BUBBLE_WITNESS_MAX_CONNECTIONS", "129", "max connections out of range"},
		{"BUBBLE_WITNESS_ALLOWED_CALLERS", " , ", "allowed callers must not be empty"},
		{"BUBBLE_WITNESS_STREAM_GRANTS", "ghost:broker-audit", "stream grant names an unknown caller or stream"},
		{"BUBBLE_WITNESS_STREAM_GRANTS", "app-a-broker-audit", "stream grants must be caller:stream pairs"},
		{"BUBBLE_WITNESS_METRICS_HOST", "127.0.0.1", "metrics host and port must be set together"},
	}
	for _, c := range cases {
		bad := wlCopyEnv(base)
		bad[c.key] = c.value
		if _, err := ParseConfig(bad); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("case %s=%q: expected %q, got %v", c.key, c.value, c.want, err)
		}
	}
	if _, err := ParseConfig([]any{}); err == nil || !strings.Contains(err.Error(), "environment must be a mapping") {
		t.Fatalf("expected mapping error, got %v", err)
	}
	withMetrics := wlCopyEnv(base)
	withMetrics["BUBBLE_WITNESS_METRICS_HOST"] = "127.0.0.1"
	withMetrics["BUBBLE_WITNESS_METRICS_PORT"] = "9102"
	cfg, err := ParseConfig(withMetrics)
	if err != nil || cfg.MetricsPort != 9102 {
		t.Fatalf("metrics parse: %v %v", cfg, err)
	}
	badMetrics := wlCopyEnv(withMetrics)
	badMetrics["BUBBLE_WITNESS_METRICS_PORT"] = "0"
	if _, err := ParseConfig(badMetrics); err == nil || !strings.Contains(err.Error(), "metrics port out of range") {
		t.Fatalf("metrics port error: %v", err)
	}
}

func TestWitnessLauncherMainStopsMetricsWhenServerStartFails(t *testing.T) {
	dir := t.TempDir()
	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocked: %v", err)
	}
	defer blocked.Close()
	busyPort := blocked.Addr().(*net.TCPAddr).Port
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	metricsPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	realDefault := DefaultRevocationPolicyForCA
	DefaultRevocationPolicyForCA = func(string) (WitnessRevocationChecker, error) {
		return wlTestRevocation{}, nil
	}
	defer func() { DefaultRevocationPolicyForCA = realDefault }()

	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	keyPath := filepath.Join(dir, "witness.key")
	if err := SaveHybridKeypair(kp, keyPath); err != nil {
		t.Fatalf("save key: %v", err)
	}
	env := wlBaseEnv()
	env["BUBBLE_WITNESS_KEY_FILE"] = keyPath
	env["BUBBLE_WITNESS_STATE_PATH"] = filepath.Join(dir, "witness.json")
	env["BUBBLE_WITNESS_HOST"] = "witness.test"
	env["BUBBLE_WITNESS_BROKER_HOST"] = "broker.test"
	env["BUBBLE_WITNESS_BIND_HOST"] = "127.0.0.1"
	env["BUBBLE_WITNESS_PORT"] = itoa(busyPort)
	absTLS, _ := filepath.Abs(filepath.Join("test", "fixtures", "tls"))
	env["BUBBLE_WITNESS_CERTFILE"] = filepath.Join(absTLS, "server.pem")
	env["BUBBLE_WITNESS_KEYFILE"] = wlKeyPath(t, "server.key")
	env["BUBBLE_WITNESS_CLIENT_CA_FILE"] = filepath.Join(absTLS, "ca.pem")
	env["BUBBLE_WITNESS_ALLOWED_CALLERS"] = "app-a"
	env["BUBBLE_WITNESS_STREAM_GRANTS"] = "app-a:broker-audit"
	env["BUBBLE_WITNESS_MEMLOCK"] = "0"
	env["BUBBLE_WITNESS_METRICS_HOST"] = "127.0.0.1"
	env["BUBBLE_WITNESS_METRICS_PORT"] = itoa(metricsPort)

	var code int
	out := wlCaptureStdout(t, func() { code = Main(env) })
	if code != 3 {
		t.Fatalf("expected code 3, got %d (output %s)", code, out)
	}
	if !strings.Contains(out, `"error": "witness startup failed"`) {
		t.Fatalf("unexpected output: %s", out)
	}
	rebind, err := net.Listen("tcp", "127.0.0.1:"+itoa(metricsPort))
	if err != nil {
		t.Fatalf("metrics port not freed: %v", err)
	}
	_ = rebind.Close()
}

func TestWitnessLauncherLockMemory(t *testing.T) {
	// README "Deviations" documents that the Go port does not invoke mlockall
	// and LockMemory is an explicit POSIX fail-closed stub matching the TS
	// port. This pins that documented fail-closed contract, not host capability;
	// a future mlockall implementation should replace it with a capability probe.
	err := LockMemory()
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatalf("expected no-op, got %v", err)
		}
		return
	}
	var launcherErr *LauncherError
	if !errors.As(err, &launcherErr) {
		t.Fatalf("POSIX LockMemory must fail closed with LauncherError, got %v", err)
	}
}

func TestWitnessLauncherMainMissingConfigurationCLIContract(t *testing.T) {
	var code int
	out := wlCaptureStdout(t, func() { code = Main(map[string]any{}) })
	if code != 2 {
		t.Fatalf("expected code 2, got %d", code)
	}
	if !strings.Contains(strings.ToLower(out), "missing configuration") {
		t.Fatalf("unexpected output: %s", out)
	}
	if !strings.Contains(out, `"ok": false`) {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestWitnessLauncherBuildValidatesMetrics(t *testing.T) {
	cfg, err := ParseConfig(wlBaseEnv())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := BuildWitnessServer(cfg, map[string]any{}); err == nil || !strings.Contains(err.Error(), "metrics must be a ProductionMetrics") {
		t.Fatalf("expected metrics error, got %v", err)
	}
	if _, err := BuildWitnessServer(cfg, NewProductionMetrics()); err == nil || !strings.Contains(err.Error(), "key file is missing or unsafe") {
		t.Fatalf("expected key file error, got %v", err)
	}
	_ = wlFixturePath("ca.pem")
}
