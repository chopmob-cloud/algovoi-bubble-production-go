// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Reference broker launcher configuration helpers.
// Port of broker_launcher.ts / broker_launcher.py (algovoi-bubble-production
// 0.1.0).

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// BrokerLauncherRequiredEnv lists mandatory broker launcher environment keys.
var BrokerLauncherRequiredEnv = []string{
	"BUBBLE_BROKER_KEY_FILE",
	"BUBBLE_BROKER_STATE",
	"BUBBLE_BROKER_AUDIT",
	"BUBBLE_BROKER_SOCKET",
	"BUBBLE_BROKER_ALLOWED_UID",
	"BUBBLE_BROKER_CALLERS_FILE",
	"BUBBLE_WITNESS_ENDPOINT",
	"BUBBLE_WITNESS_CA_FILE",
	"BUBBLE_WITNESS_CERTFILE",
	"BUBBLE_WITNESS_KEYFILE",
	"BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
}

// BrokerConfig is the parsed broker launcher configuration.
type BrokerConfig struct {
	KeyFile           string
	StatePath         string
	AuditPath         string
	SocketPath        string
	AllowedUID        int
	CallersFile       string
	WitnessHost       string
	WitnessPort       int
	WitnessServerName string
	WitnessCAFile     string
	WitnessCertFile   string
	WitnessKeyFile    string
	WitnessAnchorFile string
	CallerID          string
	MaxRequestBytes   int
	Memlock           bool
	MetricsHost       string
	MetricsPort       int
}

// Alias-free convenience accessors mirroring the reference field names.
func (c *BrokerConfig) KeyFileAlias() string            { return c.KeyFile }
func (c *BrokerConfig) WitnessCertfile() string         { return c.WitnessCertFile }
func (c *BrokerConfig) WitnessKeyfile() string          { return c.WitnessKeyFile }
func (c *BrokerConfig) WitnessAnchorPublicFile() string { return c.WitnessAnchorFile }

func (c *BrokerConfig) String() string {
	return "BrokerConfig(<paths, key material and environment hidden>)"
}

func brlParsePyInt(value any) (int, bool) {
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

func brlAsciiDigits(text string) bool {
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

func brlHasWhitespace(text string) bool {
	return strings.IndexFunc(text, unicode.IsSpace) >= 0
}

func brlParseIPv4(text string) ([]int, bool) {
	parts := strings.Split(text, ".")
	if len(parts) != 4 {
		return nil, false
	}
	out := make([]int, 0, 4)
	for _, part := range parts {
		if part == "" || len(part) > 3 {
			return nil, false
		}
		if len(part) > 1 && part[0] == '0' {
			return nil, false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return nil, false
			}
		}
		value := 0
		for i := 0; i < len(part); i++ {
			value = value*10 + int(part[i]-'0')
		}
		if value > 255 {
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

func brlParseIPv6Side(side string, allowIPv4Tail bool) ([]int, bool) {
	if side == "" {
		return []int{}, true
	}
	groups := strings.Split(side, ":")
	out := []int{}
	for i, group := range groups {
		if strings.Contains(group, ".") {
			if !allowIPv4Tail || i != len(groups)-1 {
				return nil, false
			}
			v4, ok := brlParseIPv4(group)
			if !ok {
				return nil, false
			}
			out = append(out, (v4[0]<<8)|v4[1], (v4[2]<<8)|v4[3])
			continue
		}
		if len(group) < 1 || len(group) > 4 {
			return nil, false
		}
		value := 0
		for j := 0; j < len(group); j++ {
			c := group[j]
			var digit int
			switch {
			case c >= '0' && c <= '9':
				digit = int(c - '0')
			case c >= 'a' && c <= 'f':
				digit = int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				digit = int(c-'A') + 10
			default:
				return nil, false
			}
			value = value*16 + digit
		}
		out = append(out, value)
	}
	return out, true
}

func brlParseIPv6(text string) ([]int, bool) {
	doubleColon := strings.Index(text, "::")
	if doubleColon >= 0 && strings.Index(text[doubleColon+2:], "::") >= 0 {
		return nil, false
	}
	if doubleColon < 0 {
		all, ok := brlParseIPv6Side(text, true)
		if !ok || len(all) != 8 {
			return nil, false
		}
		out := make([]int, 0, 16)
		for _, group := range all {
			out = append(out, group>>8, group&0xff)
		}
		return out, true
	}
	left, okLeft := brlParseIPv6Side(text[:doubleColon], false)
	right, okRight := brlParseIPv6Side(text[doubleColon+2:], true)
	if !okLeft || !okRight {
		return nil, false
	}
	if len(left)+len(right) >= 8 {
		return nil, false
	}
	groups := make([]int, 0, 8)
	groups = append(groups, left...)
	for i := 0; i < 8-len(left)-len(right); i++ {
		groups = append(groups, 0)
	}
	groups = append(groups, right...)
	if len(groups) != 8 {
		return nil, false
	}
	out := make([]int, 0, 16)
	for _, group := range groups {
		out = append(out, group>>8, group&0xff)
	}
	return out, true
}

func brlIPv6ToString(bytes []int) string {
	if len(bytes) != 16 {
		return ""
	}
	allZero := true
	for i := 0; i < 10; i++ {
		if bytes[i] != 0 {
			allZero = false
		}
	}
	if allZero && bytes[10] == 0xff && bytes[11] == 0xff {
		return fmt.Sprintf("::ffff:%d.%d.%d.%d", bytes[12], bytes[13], bytes[14], bytes[15])
	}
	groups := make([]int, 0, 8)
	for i := 0; i < 16; i += 2 {
		groups = append(groups, (bytes[i]<<8)|bytes[i+1])
	}
	bestStart := -1
	bestLen := 0
	start := -1
	for i := 0; i <= len(groups); i++ {
		if i < len(groups) && groups[i] == 0 {
			if start == -1 {
				start = i
			}
		} else if start != -1 {
			length := i - start
			if length > bestLen {
				bestStart = start
				bestLen = length
			}
			start = -1
		}
	}
	hexGroups := make([]string, len(groups))
	for i, group := range groups {
		hexGroups[i] = fmt.Sprintf("%x", group)
	}
	if bestLen < 2 {
		return strings.Join(hexGroups, ":")
	}
	head := strings.Join(hexGroups[:bestStart], ":")
	tail := strings.Join(hexGroups[bestStart+bestLen:], ":")
	return head + "::" + tail
}

// ParseBrokerConfig validates launcher environment configuration.
func ParseBrokerConfig(environ any) (*BrokerConfig, error) {
	env, ok := wlEnvMap(environ)
	if !ok {
		return nil, &LauncherError{Message: "environment must be a mapping"}
	}
	for _, name := range BrokerLauncherRequiredEnv {
		value, exists := env[name]
		text, isString := value.(string)
		if !exists || !isString || strings.TrimSpace(text) == "" {
			return nil, &LauncherError{Message: "missing configuration: " + name}
		}
	}
	for key, value := range env {
		if strings.HasPrefix(key, "BUBBLE_BROKER_PKCS11_") || key == "BUBBLE_BROKER_SIGNER_BACKEND" {
			if text, okString := value.(string); okString && strings.TrimSpace(text) != "" {
				return nil, &LauncherError{Message: "signer backend configuration is not wired in this launcher"}
			}
		}
	}
	uid, okUID := brlParsePyInt(env["BUBBLE_BROKER_ALLOWED_UID"])
	maxRaw := any("65536")
	if value, exists := env["BUBBLE_BROKER_MAX_REQUEST_BYTES"]; exists && value != nil {
		maxRaw = value
	}
	maxBytes, okMax := brlParsePyInt(maxRaw)
	if !okUID || !okMax {
		return nil, &LauncherError{Message: "invalid numeric configuration"}
	}
	if uid < 0 || maxBytes <= 0 || maxBytes > BrokerMaxRequestBytes {
		return nil, &LauncherError{Message: "invalid UID or request bound"}
	}
	endpoint := strings.TrimSpace(env["BUBBLE_WITNESS_ENDPOINT"].(string))
	if endpoint == "" || brlHasWhitespace(endpoint) {
		return nil, &LauncherError{Message: "witness endpoint must not contain whitespace"}
	}
	var host, portText string
	bracketed := strings.HasPrefix(endpoint, "[")
	if bracketed {
		closeIdx := strings.Index(endpoint[1:], "]")
		if closeIdx < 0 {
			return nil, &LauncherError{Message: "witness endpoint must be host:port"}
		}
		closeIdx++
		host = endpoint[1:closeIdx]
		rest := endpoint[closeIdx+1:]
		if !strings.HasPrefix(rest, ":") {
			return nil, &LauncherError{Message: "witness endpoint must be host:port"}
		}
		portText = rest[1:]
		if host == "" || !strings.Contains(host, ":") {
			return nil, &LauncherError{Message: "bracketed endpoint must be an IPv6 address"}
		}
	} else {
		colon := strings.LastIndex(endpoint, ":")
		if colon <= 0 {
			return nil, &LauncherError{Message: "witness endpoint must be host:port"}
		}
		host = endpoint[:colon]
		portText = endpoint[colon+1:]
		if host == "" || strings.ContainsAny(host, ":[]") {
			return nil, &LauncherError{Message: "witness endpoint must be host:port"}
		}
	}
	if !brlAsciiDigits(portText) {
		return nil, &LauncherError{Message: "witness endpoint must be host:port"}
	}
	wport, portErr := strconv.ParseInt(portText, 10, 64)
	if portErr != nil || wport < 1 || wport > 65535 {
		return nil, &LauncherError{Message: "witness port out of range"}
	}
	if host == "*" || host == "0.0.0.0" || host == "::" {
		return nil, &LauncherError{Message: "wildcard witness endpoints are not allowed"}
	}
	if bracketed {
		bytes, okIPv6 := brlParseIPv6(host)
		if !okIPv6 {
			return nil, &LauncherError{Message: "bracketed endpoint must be an IPv6 address"}
		}
		unspecified := true
		for _, b := range bytes {
			if b != 0 {
				unspecified = false
				break
			}
		}
		mappedUnspecified := true
		for i := 0; i < 10; i++ {
			if bytes[i] != 0 {
				mappedUnspecified = false
				break
			}
		}
		if bytes[10] != 0xff || bytes[11] != 0xff {
			mappedUnspecified = false
		}
		for i := 12; i < 16; i++ {
			if bytes[i] != 0 {
				mappedUnspecified = false
				break
			}
		}
		if unspecified || mappedUnspecified {
			return nil, &LauncherError{Message: "wildcard witness endpoints are not allowed"}
		}
		host = brlIPv6ToString(bytes)
	} else if v4, okV4 := brlParseIPv4(host); okV4 {
		allZero := true
		for _, b := range v4 {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return nil, &LauncherError{Message: "wildcard witness endpoints are not allowed"}
		}
		parts := make([]string, 0, 4)
		for _, b := range v4 {
			parts = append(parts, fmt.Sprintf("%d", b))
		}
		host = strings.Join(parts, ".")
	}
	if brlHasWhitespace(host) {
		return nil, &LauncherError{Message: "witness host must not contain whitespace"}
	}
	serverName := host
	if raw, exists := env["BUBBLE_WITNESS_SERVER_NAME"]; exists {
		if text, okString := raw.(string); okString {
			trimmed := strings.TrimSpace(text)
			if trimmed != "" {
				serverName = trimmed
			}
		}
	}
	callerID := "bubble-broker"
	if raw, exists := env["BUBBLE_BROKER_CALLER_ID"]; exists {
		if text, okString := raw.(string); okString {
			callerID = strings.TrimSpace(text)
		}
	}
	if callerID == "" {
		return nil, &LauncherError{Message: "caller id must not be empty"}
	}
	metricsHostRaw := any("")
	if value, exists := env["BUBBLE_BROKER_METRICS_HOST"]; exists && value != nil {
		metricsHostRaw = value
	}
	metricsPortRaw := any("")
	if value, exists := env["BUBBLE_BROKER_METRICS_PORT"]; exists && value != nil {
		metricsPortRaw = value
	}
	metricsHostText, okHost := metricsHostRaw.(string)
	metricsPortText, okPort := metricsPortRaw.(string)
	if !okHost || !okPort {
		return nil, &LauncherError{Message: "metrics host and port must be set together"}
	}
	metricsHost := strings.TrimSpace(metricsHostText)
	metricsPortStr := strings.TrimSpace(metricsPortText)
	metricsPort := 0
	if metricsHost != "" || metricsPortStr != "" {
		if metricsHost == "" || metricsPortStr == "" {
			return nil, &LauncherError{Message: "metrics host and port must be set together"}
		}
		if !brlAsciiDigits(metricsPortStr) {
			return nil, &LauncherError{Message: "metrics port must be numeric"}
		}
		parsed, err := strconv.ParseInt(metricsPortStr, 10, 64)
		if err != nil || parsed < 1 || parsed > 65535 {
			return nil, &LauncherError{Message: "metrics port out of range"}
		}
		metricsPort = int(parsed)
	}
	memlockRaw := any("1")
	if value, exists := env["BUBBLE_BROKER_MEMLOCK"]; exists && value != nil {
		memlockRaw = value
	}
	memlock := true
	if text, okString := memlockRaw.(string); okString {
		if text == "0" || text == "false" || text == "False" {
			memlock = false
		}
	}
	return &BrokerConfig{
		KeyFile:           strings.TrimSpace(env["BUBBLE_BROKER_KEY_FILE"].(string)),
		StatePath:         strings.TrimSpace(env["BUBBLE_BROKER_STATE"].(string)),
		AuditPath:         strings.TrimSpace(env["BUBBLE_BROKER_AUDIT"].(string)),
		SocketPath:        strings.TrimSpace(env["BUBBLE_BROKER_SOCKET"].(string)),
		AllowedUID:        uid,
		CallersFile:       strings.TrimSpace(env["BUBBLE_BROKER_CALLERS_FILE"].(string)),
		WitnessHost:       host,
		WitnessPort:       int(wport),
		WitnessServerName: serverName,
		WitnessCAFile:     strings.TrimSpace(env["BUBBLE_WITNESS_CA_FILE"].(string)),
		WitnessCertFile:   strings.TrimSpace(env["BUBBLE_WITNESS_CERTFILE"].(string)),
		WitnessKeyFile:    strings.TrimSpace(env["BUBBLE_WITNESS_KEYFILE"].(string)),
		WitnessAnchorFile: strings.TrimSpace(env["BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"].(string)),
		CallerID:          callerID,
		MaxRequestBytes:   maxBytes,
		Memlock:           memlock,
		MetricsHost:       metricsHost,
		MetricsPort:       metricsPort,
	}, nil
}

func brlLstatRegularNotSymlink(filePath string, missingMessage string) (os.FileInfo, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, &LauncherError{Message: missingMessage}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, &LauncherError{Message: missingMessage}
	}
	return info, nil
}

// LoadAnchorPublic reads and validates the pinned witness anchor public key.
func LoadAnchorPublic(filePath string) (*HybridPublicKey, error) {
	_, err := brlLstatRegularNotSymlink(filePath, "anchor public file is missing or unsafe")
	if err != nil {
		return nil, err
	}
	data, readErr := os.ReadFile(filePath)
	if readErr != nil || !utf8.Valid(data) {
		return nil, &LauncherError{Message: "anchor public file is invalid"}
	}
	raw, parseErr := brokerParseJSONAny(data)
	if parseErr != nil {
		return nil, &LauncherError{Message: "anchor public file is invalid"}
	}
	obj, isObj := raw.(map[string]any)
	if !isObj || obj == nil {
		return nil, &LauncherError{Message: "anchor public file has unexpected fields"}
	}
	if len(obj) != 3 {
		return nil, &LauncherError{Message: "anchor public file has unexpected fields"}
	}
	for _, key := range []string{"schema", "classical_public_hex", "pqc_public_hex"} {
		if _, exists := obj[key]; !exists {
			return nil, &LauncherError{Message: "anchor public file has unexpected fields"}
		}
	}
	if schema, _ := obj["schema"].(string); schema != "bubble-production-anchor-public-v1" {
		return nil, &LauncherError{Message: "anchor public file schema is not supported"}
	}
	classicalHex, okClassical := obj["classical_public_hex"].(string)
	pqcHex, okPQC := obj["pqc_public_hex"].(string)
	if !okClassical || !okPQC {
		return nil, &LauncherError{Message: "anchor public file is invalid"}
	}
	classical, errClassical := core.HexToBytes(classicalHex)
	pqc, errPQC := core.HexToBytes(pqcHex)
	if errClassical != nil || errPQC != nil {
		return nil, &LauncherError{Message: "anchor public file is invalid"}
	}
	publicKey, keyErr := NewHybridPublicKey(classical, pqc)
	if keyErr != nil {
		return nil, &LauncherError{Message: "anchor public file is invalid"}
	}
	return publicKey, nil
}

// LoadCallers reads and validates the callers policy file.
func LoadCallers(filePath string) (map[string]*CallerPolicy, error) {
	_, err := brlLstatRegularNotSymlink(filePath, "callers file is missing or unsafe")
	if err != nil {
		return nil, err
	}
	data, readErr := os.ReadFile(filePath)
	if readErr != nil || !utf8.Valid(data) {
		return nil, &LauncherError{Message: "callers file is unreadable or malformed"}
	}
	raw, parseErr := brokerParseJSONAny(data)
	if parseErr != nil {
		return nil, &LauncherError{Message: "callers file is unreadable or malformed"}
	}
	obj, isObj := raw.(map[string]any)
	if !isObj || obj == nil {
		return nil, &LauncherError{Message: "callers file has unexpected fields"}
	}
	if len(obj) != 2 {
		return nil, &LauncherError{Message: "callers file has unexpected fields"}
	}
	if _, exists := obj["schema"]; !exists {
		return nil, &LauncherError{Message: "callers file has unexpected fields"}
	}
	if _, exists := obj["callers"]; !exists {
		return nil, &LauncherError{Message: "callers file has unexpected fields"}
	}
	if schema, _ := obj["schema"].(string); schema != "bubble-production-callers-v1" {
		return nil, &LauncherError{Message: "callers file schema is not supported"}
	}
	callersRaw, okList := bpAsList(obj["callers"])
	if !okList || len(callersRaw) == 0 {
		return nil, &LauncherError{Message: "callers must be a non-empty list"}
	}
	entryKeys := []string{
		"caller_id", "classical_public_hex", "pqc_public_hex",
		"operations", "algorithms", "key_ids",
	}
	result := map[string]*CallerPolicy{}
	for _, item := range callersRaw {
		entry, okEntry := item.(map[string]any)
		if !okEntry || entry == nil {
			return nil, &LauncherError{Message: "caller entry has unexpected fields"}
		}
		if !brokerHasExactKeys(entry, entryKeys) {
			return nil, &LauncherError{Message: "caller entry has unexpected fields"}
		}
		ops, okOps := brokerStringListStrict(entry["operations"])
		algs, okAlgs := brokerStringListStrict(entry["algorithms"])
		keyIDs, okKeys := brokerStringListStrict(entry["key_ids"])
		if !okOps || !okAlgs || !okKeys {
			return nil, &LauncherError{Message: "caller entry has unexpected fields"}
		}
		classicalHex, okClassical := entry["classical_public_hex"].(string)
		pqcHex, okPQC := entry["pqc_public_hex"].(string)
		if !okClassical || !okPQC {
			return nil, &LauncherError{Message: "caller entry is invalid"}
		}
		classical, errClassical := core.HexToBytes(classicalHex)
		pqc, errPQC := core.HexToBytes(pqcHex)
		if errClassical != nil || errPQC != nil {
			return nil, &LauncherError{Message: "caller entry is invalid"}
		}
		publicKey, keyErr := NewHybridPublicKey(classical, pqc)
		if keyErr != nil {
			return nil, &LauncherError{Message: "caller entry is invalid"}
		}
		callerPolicy, policyErr := NewCallerPolicy(CallerPolicyInit{
			CallerID:   entry["caller_id"],
			PublicKey:  publicKey,
			Operations: ops,
			Algorithms: algs,
			KeyIDs:     keyIDs,
		})
		if policyErr != nil {
			return nil, &LauncherError{Message: "caller entry is invalid"}
		}
		if _, duplicate := result[callerPolicy.CallerID]; duplicate {
			return nil, &LauncherError{Message: "duplicate caller_id"}
		}
		result[callerPolicy.CallerID] = callerPolicy
	}
	return result, nil
}

func brokerStringListStrict(value any) ([]string, bool) {
	items, ok := bpAsList(value)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, okString := item.(string)
		if !okString {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

// BuildBrokerServer constructs a broker Unix socket server from config.
func BuildBrokerServer(config *BrokerConfig, metrics any) (*BrokerUnixServer, error) {
	if config == nil {
		return nil, &LauncherError{Message: "config is required"}
	}
	resolvedMetrics := NewProductionMetrics()
	if metrics != nil {
		value, ok := metrics.(*ProductionMetrics)
		if !ok || value == nil {
			return nil, &LauncherError{Message: "metrics must be a ProductionMetrics"}
		}
		resolvedMetrics = value
	}
	keypair, err := LoadHybridKeypair(config.KeyFile)
	if err != nil {
		return nil, err
	}
	callers, err := LoadCallers(config.CallersFile)
	if err != nil {
		return nil, err
	}
	anchorPublic, err := LoadAnchorPublic(config.WitnessAnchorFile)
	if err != nil {
		return nil, err
	}
	client, err := NewWitnessClient(config.WitnessHost, config.WitnessPort, WitnessClientInit{
		ServerName:   config.WitnessServerName,
		CAFile:       config.WitnessCAFile,
		CertFile:     config.WitnessCertFile,
		KeyFile:      config.WitnessKeyFile,
		AnchorPublic: anchorPublic,
		CallerID:     config.CallerID,
	})
	if err != nil {
		return nil, err
	}
	anchor := func(streamID string, sequence int, digest string) (any, error) {
		return client.Anchor(streamID, sequence, digest)
	}
	audit, err := NewAuditLog(config.AuditPath, keypair, AuditLogOptions{
		Anchor:       anchor,
		AnchorPublic: anchorPublic,
		Metrics:      resolvedMetrics,
	})
	if err != nil {
		return nil, err
	}
	callerList := make([]*CallerPolicy, 0, len(callers))
	keys := make([]string, 0, len(callers))
	for callerID := range callers {
		keys = append(keys, callerID)
	}
	sortStrings(keys)
	for _, callerID := range keys {
		callerList = append(callerList, callers[callerID])
	}
	auditValue := audit
	engine, err := NewBrokerEngine(keypair, callerList, BrokerEngineOptions{
		Audit:     auditValue,
		StatePath: config.StatePath,
		Metrics:   resolvedMetrics,
	})
	if err != nil {
		return nil, err
	}
	server, err := NewBrokerUnixServer(engine, config.SocketPath, BrokerUnixServerOptions{
		AllowedUIDs:     map[int]bool{config.AllowedUID: true},
		MaxRequestBytes: config.MaxRequestBytes,
	})
	if err != nil {
		var policyErr *BrokerPolicyError
		if errors.As(err, &policyErr) {
			return nil, &LauncherError{Message: policyErr.Message}
		}
		return nil, err
	}
	server.Metrics = resolvedMetrics
	return server, nil
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

// BrokerMain runs the broker launcher and returns the process exit code.
func BrokerMain(environ any) int {
	var env any = environ
	if environ == nil {
		env = envMapFromOS()
	}
	err := runBrokerMain(env)
	if err == nil {
		return 0
	}
	var launcherErr *LauncherError
	if errors.As(err, &launcherErr) {
		fmt.Println(DumpSorted(map[string]any{"ok": false, "error": launcherErr.Message}))
		return 2
	}
	fmt.Println(DumpSorted(map[string]any{"ok": false, "error": "broker startup failed"}))
	return 3
}

// RunBrokerCLI runs the broker launcher using the process environment.
func RunBrokerCLI() int { return BrokerMain(nil) }

// BrokerLauncherMain is an alias for BrokerMain.
func BrokerLauncherMain(environ any) int { return BrokerMain(environ) }

func envMapFromOS() map[string]any {
	out := map[string]any{}
	for _, entry := range os.Environ() {
		idx := strings.IndexByte(entry, '=')
		if idx < 0 {
			continue
		}
		out[entry[:idx]] = entry[idx+1:]
	}
	return out
}

func runBrokerMain(environ any) error {
	config, err := ParseBrokerConfig(environ)
	if err != nil {
		return err
	}
	if config.Memlock {
		if err := LockMemory(); err != nil {
			return err
		}
	}
	server, err := BuildBrokerServer(config, nil)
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
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	startErr := server.Start()
	if startErr != nil {
		_ = server.Stop()
		if metricsServer != nil {
			_ = metricsServer.Stop()
		}
		return startErr
	}
	<-signals
	stopErr := server.Stop()
	if metricsServer != nil {
		_ = metricsServer.Stop()
	}
	return stopErr
}
