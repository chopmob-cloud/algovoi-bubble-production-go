// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// WitnessRequiredEnv lists the required witness launcher environment names.
var WitnessRequiredEnv = []string{
	"BUBBLE_WITNESS_KEY_FILE",
	"BUBBLE_WITNESS_STATE_PATH",
	"BUBBLE_WITNESS_HOST",
	"BUBBLE_WITNESS_BROKER_HOST",
	"BUBBLE_WITNESS_BIND_HOST",
	"BUBBLE_WITNESS_PORT",
	"BUBBLE_WITNESS_CERTFILE",
	"BUBBLE_WITNESS_KEYFILE",
	"BUBBLE_WITNESS_CLIENT_CA_FILE",
	"BUBBLE_WITNESS_ALLOWED_CALLERS",
	"BUBBLE_WITNESS_STREAM_GRANTS",
}

// LauncherError reports witness launcher configuration or startup refusal.
type LauncherError struct{ Message string }

func (e *LauncherError) Error() string { return e.Message }

// WitnessConfig is the parsed witness launcher configuration.
type WitnessConfig struct {
	KeyFile        string
	StatePath      string
	Host           string
	BrokerHost     string
	BindHost       string
	Port           int
	CertFile       string
	KeyFileTLS     string
	ClientCAFile   string
	AllowedCallers []string
	StreamGrants   [][2]any // caller string -> []string
	KeyID          string
	RequestTimeout float64
	MaxConnections int
	Memlock        bool
	MetricsHost    string
	MetricsPort    int
}

// Alias-free convenience accessors mirroring the reference field names.
func (c *WitnessConfig) TLSKeyFile() string { return c.KeyFileTLS }

func (c *WitnessConfig) String() string {
	return "WitnessConfig(<paths, key material and environment hidden>)"
}

func wlEnvMap(environ any) (map[string]any, bool) {
	switch value := environ.(type) {
	case map[string]any:
		if value == nil {
			return nil, false
		}
		return value, true
	case map[string]string:
		if value == nil {
			return nil, false
		}
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = item
		}
		return out, true
	}
	return nil, false
}

func wlParseIntStrict(value any) (int, bool) {
	text, ok := value.(string)
	if !ok {
		return 0, false
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return 0, false
	}
	start := 0
	if trimmed[0] == '+' || trimmed[0] == '-' {
		start = 1
	}
	if start >= len(trimmed) {
		return 0, false
	}
	for i := start; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	if parsed > 9007199254740991 || parsed < -9007199254740991 {
		return 0, false
	}
	return int(parsed), true
}

func wlParseFloatLoose(value any) (float64, bool) {
	text, ok := value.(string)
	if !ok {
		return 0, false
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return 0, false
	}
	lower := strings.ToLower(trimmed)
	sign := 1.0
	body := lower
	if strings.HasPrefix(body, "+") {
		body = body[1:]
	} else if strings.HasPrefix(body, "-") {
		sign = -1.0
		body = body[1:]
	}
	switch body {
	case "inf", "infinity":
		return sign * math.Inf(1), true
	case "nan":
		return math.NaN(), true
	}
	// Validate decimal float syntax.
	valid := false
	rest := body
	if rest != "" {
		dotSeen := false
		digitBefore := false
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			digitBefore = true
			i++
		}
		if i < len(rest) && rest[i] == '.' {
			dotSeen = true
			i++
		}
		digitAfter := false
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			digitAfter = true
			i++
		}
		if digitBefore || digitAfter || dotSeen {
			if i == len(rest) {
				valid = true
			} else if rest[i] == 'e' && (digitBefore || digitAfter) {
				i++
				if i < len(rest) && (rest[i] == '+' || rest[i] == '-') {
					i++
				}
				expDigits := false
				for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
					expDigits = true
					i++
				}
				if expDigits && i == len(rest) {
					valid = true
				}
			}
		}
	}
	if !valid {
		return 0, false
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil && !math.IsInf(parsed, 0) {
		return 0, false
	}
	return parsed, true
}

func wlASCIIDigits(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// ParseConfig parses and validates the witness launcher environment.
func ParseConfig(environ any) (*WitnessConfig, error) {
	env, ok := wlEnvMap(environ)
	if !ok {
		return nil, &LauncherError{Message: "environment must be a mapping"}
	}
	for _, name := range WitnessRequiredEnv {
		value, ok := env[name].(string)
		if !ok || strings.TrimSpace(value) == "" {
			return nil, &LauncherError{Message: "missing configuration: " + name}
		}
	}
	port, okPort := wlParseIntStrict(env["BUBBLE_WITNESS_PORT"])
	timeoutRaw := any("5.0")
	if value, exists := env["BUBBLE_WITNESS_REQUEST_TIMEOUT"]; exists {
		timeoutRaw = value
	}
	timeout, okTimeout := wlParseFloatLoose(timeoutRaw)
	maxConnRaw := any("16")
	if value, exists := env["BUBBLE_WITNESS_MAX_CONNECTIONS"]; exists {
		maxConnRaw = value
	}
	maxConn, okMaxConn := wlParseIntStrict(maxConnRaw)
	if !okPort || !okTimeout || !okMaxConn {
		return nil, &LauncherError{Message: "invalid numeric configuration"}
	}
	if port < 0 || port > 65535 {
		return nil, &LauncherError{Message: "witness port out of range"}
	}
	if math.IsNaN(timeout) || math.IsInf(timeout, 0) || timeout <= 0 {
		return nil, &LauncherError{Message: "request timeout must be a positive finite number"}
	}
	if maxConn < 1 || maxConn > 128 {
		return nil, &LauncherError{Message: "max connections out of range"}
	}
	memlock := true
	if raw, exists := env["BUBBLE_WITNESS_MEMLOCK"]; exists {
		if value, ok := raw.(string); ok {
			memlock = !(value == "0" || value == "false" || value == "False")
		}
	}
	metricsHostRaw := any("")
	if value, exists := env["BUBBLE_WITNESS_METRICS_HOST"]; exists {
		metricsHostRaw = value
	}
	metricsPortRaw := any("")
	if value, exists := env["BUBBLE_WITNESS_METRICS_PORT"]; exists {
		metricsPortRaw = value
	}
	metricsHostText, okHost := metricsHostRaw.(string)
	metricsPortTextRaw, okPortText := metricsPortRaw.(string)
	if !okHost || !okPortText {
		return nil, &LauncherError{Message: "metrics host and port must be set together"}
	}
	metricsHost := strings.TrimSpace(metricsHostText)
	metricsPortText := strings.TrimSpace(metricsPortTextRaw)
	metricsPort := 0
	if metricsHost != "" || metricsPortText != "" {
		if metricsHost == "" || metricsPortText == "" {
			return nil, &LauncherError{Message: "metrics host and port must be set together"}
		}
		if !wlASCIIDigits(metricsPortText) {
			return nil, &LauncherError{Message: "metrics port must be numeric"}
		}
		parsedPort, err := strconv.ParseInt(metricsPortText, 10, 64)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, &LauncherError{Message: "metrics port out of range"}
		}
		metricsPort = int(parsedPort)
	}
	callersRaw := env["BUBBLE_WITNESS_ALLOWED_CALLERS"].(string)
	callers := make([]string, 0)
	for _, part := range strings.Split(callersRaw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			callers = append(callers, trimmed)
		}
	}
	if len(callers) == 0 {
		return nil, &LauncherError{Message: "allowed callers must not be empty"}
	}
	grantsRaw := env["BUBBLE_WITNESS_STREAM_GRANTS"].(string)
	grants := map[string][]string{}
	callerOrder := make([]string, 0)
	for _, part := range strings.Split(grantsRaw, ",") {
		pair := strings.TrimSpace(part)
		if pair == "" {
			continue
		}
		colon := strings.Index(pair, ":")
		if colon < 0 {
			return nil, &LauncherError{Message: "stream grants must be caller:stream pairs"}
		}
		caller := strings.TrimSpace(pair[:colon])
		stream := strings.TrimSpace(pair[colon+1:])
		if caller == "" || stream == "" || !bpContainsString(callers, caller) {
			return nil, &LauncherError{Message: "stream grant names an unknown caller or stream"}
		}
		if _, exists := grants[caller]; !exists {
			callerOrder = append(callerOrder, caller)
		}
		if !bpContainsString(grants[caller], stream) {
			grants[caller] = append(grants[caller], stream)
		}
	}
	if len(grants) == 0 {
		return nil, &LauncherError{Message: "stream grants must not be empty"}
	}
	sort.Strings(callerOrder)
	streamGrants := make([][2]any, 0, len(callerOrder))
	for _, caller := range callerOrder {
		streamGrants = append(streamGrants, [2]any{caller, append([]string(nil), grants[caller]...)})
	}
	keyIDRaw := any("witness-1")
	if value, exists := env["BUBBLE_WITNESS_KEY_ID"]; exists {
		keyIDRaw = value
	}
	keyIDText, okKeyID := keyIDRaw.(string)
	if !okKeyID {
		return nil, &LauncherError{Message: "invalid numeric configuration"}
	}
	keyID := strings.TrimSpace(keyIDText)
	if keyID == "" {
		keyID = "witness-1"
	}
	return &WitnessConfig{
		KeyFile:        strings.TrimSpace(env["BUBBLE_WITNESS_KEY_FILE"].(string)),
		StatePath:      strings.TrimSpace(env["BUBBLE_WITNESS_STATE_PATH"].(string)),
		Host:           strings.TrimSpace(env["BUBBLE_WITNESS_HOST"].(string)),
		BrokerHost:     strings.TrimSpace(env["BUBBLE_WITNESS_BROKER_HOST"].(string)),
		BindHost:       strings.TrimSpace(env["BUBBLE_WITNESS_BIND_HOST"].(string)),
		Port:           port,
		CertFile:       strings.TrimSpace(env["BUBBLE_WITNESS_CERTFILE"].(string)),
		KeyFileTLS:     strings.TrimSpace(env["BUBBLE_WITNESS_KEYFILE"].(string)),
		ClientCAFile:   strings.TrimSpace(env["BUBBLE_WITNESS_CLIENT_CA_FILE"].(string)),
		AllowedCallers: callers,
		StreamGrants:   streamGrants,
		KeyID:          keyID,
		RequestTimeout: timeout,
		MaxConnections: maxConn,
		Memlock:        memlock,
		MetricsHost:    metricsHost,
		MetricsPort:    metricsPort,
	}, nil
}

// LockMemory fails closed on POSIX and is a no-op on Windows.
func LockMemory() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return &LauncherError{Message: "memory locking failed; refusing to start"}
}

// BuildWitnessServer constructs a WitnessTLSServer from a parsed config.
func BuildWitnessServer(config *WitnessConfig, metrics any) (*WitnessTLSServer, error) {
	if config == nil {
		return nil, &LauncherError{Message: "config is required"}
	}
	var resolved *ProductionMetrics
	switch value := metrics.(type) {
	case nil:
		resolved = NewProductionMetrics()
	case *ProductionMetrics:
		if value == nil {
			resolved = NewProductionMetrics()
		} else {
			resolved = value
		}
	default:
		return nil, &LauncherError{Message: "metrics must be a ProductionMetrics"}
	}
	keypair, err := LoadHybridKeypair(config.KeyFile)
	if err != nil {
		return nil, err
	}
	witness, err := NewWitness(keypair, config.StatePath, WitnessOptions{
		Host:       config.Host,
		BrokerHost: config.BrokerHost,
		KeyID:      config.KeyID,
		Metrics:    resolved,
	})
	if err != nil {
		return nil, err
	}
	grants := make(map[string][]string, len(config.StreamGrants))
	for _, entry := range config.StreamGrants {
		caller, _ := entry[0].(string)
		streams, _ := entry[1].([]string)
		grants[caller] = append([]string(nil), streams...)
	}
	server, err := NewWitnessTLSServer(witness, config.BindHost, config.Port, WitnessTLSServerInit{
		CertFile:       config.CertFile,
		KeyFile:        config.KeyFileTLS,
		ClientCAFile:   config.ClientCAFile,
		AllowedCallers: config.AllowedCallers,
		StreamGrants:   grants,
		RequestTimeout: config.RequestTimeout,
		MaxConnections: config.MaxConnections,
	})
	if err != nil {
		return nil, err
	}
	server.Metrics = resolved
	return server, nil
}

// DumpSorted renders a value with sorted object keys and JSON quoting.
func DumpSorted(value any) string {
	switch typed := value.(type) {
	case nil:
		return "null"
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case string:
		return rotJSONString(typed)
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		data, _ := json.Marshal(typed)
		return string(data)
	case []any:
		parts := make([]string, len(typed))
		for i, item := range typed {
			parts[i] = DumpSorted(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []string:
		parts := make([]string, len(typed))
		for i, item := range typed {
			parts[i] = DumpSorted(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]any:
		keys := bpSortedKeys(typed)
		parts := make([]string, len(keys))
		for i, key := range keys {
			parts[i] = rotJSONString(key) + ": " + DumpSorted(typed[key])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		data, err := json.Marshal(typed)
		if err != nil {
			return rotJSONString(fmt.Sprint(typed))
		}
		return string(data)
	}
}

// Main runs the witness launcher and returns the process exit code.
func Main(environ map[string]any) int {
	err := runWitnessMain(environ)
	if err == nil {
		return 0
	}
	var launcherErr *LauncherError
	if errors.As(err, &launcherErr) {
		fmt.Println(DumpSorted(map[string]any{"ok": false, "error": launcherErr.Message}))
		return 2
	}
	fmt.Println(DumpSorted(map[string]any{"ok": false, "error": "witness startup failed"}))
	return 3
}

func runWitnessMain(environ map[string]any) error {
	config, err := ParseConfig(environ)
	if err != nil {
		return err
	}
	if config.Memlock {
		if err := LockMemory(); err != nil {
			return err
		}
	}
	server, err := BuildWitnessServer(config, nil)
	if err != nil {
		return err
	}
	var metricsServer *MetricsHTTPServer
	if config.MetricsHost != "" {
		metricsServer, err = NewMetricsHTTPServer(server.Metrics, config.MetricsHost, config.MetricsPort)
		if err != nil {
			return err
		}
		if err := metricsServer.Start(); err != nil {
			return err
		}
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	if err := server.Start(); err != nil {
		_ = server.Stop()
		if metricsServer != nil {
			_ = metricsServer.Stop()
		}
		return err
	}
	<-signals
	if err := server.Stop(); err != nil {
		if metricsServer != nil {
			_ = metricsServer.Stop()
		}
		return err
	}
	if metricsServer != nil {
		if err := metricsServer.Stop(); err != nil {
			return err
		}
	}
	return nil
}

// RunWitnessCLI builds the environment map from os.Environ and runs Main.
func RunWitnessCLI() int {
	env := map[string]any{}
	for _, entry := range os.Environ() {
		idx := strings.Index(entry, "=")
		if idx < 0 {
			continue
		}
		env[entry[:idx]] = entry[idx+1:]
	}
	return Main(env)
}
