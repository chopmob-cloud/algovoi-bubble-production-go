// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	WitnessRPCSchema        = "bubble-production-witness-rpc-v1"
	MaxWitnessResponseBytes = 32768
	MaxWitnessRequestBytes  = 4096
	MaxWitnessConnections   = 128
)

// WitnessRevocationChecker checks a peer certificate against a revocation policy.
type WitnessRevocationChecker interface {
	CheckPeerCertificate(der []byte, timeout time.Duration) error
}

// DefaultRevocationPolicyForCA derives the default policy from a CA file. It is
// optional so the transport can be exercised before the TLS revocation module is
// wired in; when nil, a missing explicit policy fails closed.
var DefaultRevocationPolicyForCA func(caFile string) (WitnessRevocationChecker, error)

// WitnessClientError reports witness client configuration or transport failure.
type WitnessClientError struct{ Message string }

func (e *WitnessClientError) Error() string { return e.Message }

func (e *WitnessClientError) Unwrap() error { return &WitnessError{Message: e.Message} }

func wtRequireExactStr(value any, name string) (string, string) {
	s, ok := value.(string)
	if !ok || s == "" || len([]rune(s)) > 255 || s != strings.TrimSpace(s) {
		return "", name + " must be a bounded string without control characters"
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", name + " must be a bounded string without control characters"
		}
	}
	return s, ""
}

func wtRequireToken(value any, name string) (string, string) {
	s, ok := value.(string)
	if !ok || !auditTokenRe.MatchString(s) {
		return "", name + " must be a bounded token"
	}
	return s, ""
}

func wtRequirePath(value any, name string) (string, string) {
	s, ok := value.(string)
	if !ok || s == "" {
		return "", name + " must name an existing file"
	}
	info, err := os.Lstat(s)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", name + " must name an existing file"
	}
	return s, ""
}

func wtPrivateKeyModeOK(keyPath string) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	info, err := os.Lstat(keyPath)
	if err != nil {
		return false
	}
	return info.Mode().Perm()&0o077 == 0
}

func wtRequirePrivateKeyPath(value any, name string) (string, string) {
	path, msg := wtRequirePath(value, name)
	if msg != "" {
		return "", msg
	}
	if !wtPrivateKeyModeOK(path) {
		return "", name + " must be owner-only"
	}
	return path, ""
}

func wtRequirePort(value any, name string, allowZero bool) (int, string) {
	port, ok := bpIntFromAny(value)
	if !ok {
		return 0, name + " must be an integer"
	}
	lower := 1
	if allowZero {
		lower = 0
	}
	if port < lower || port > 65535 {
		return 0, name + " is out of range"
	}
	return port, ""
}

func wtRequireTimeout(value any, name string) (float64, string) {
	timeout, ok := bpFiniteNumber(value)
	if !ok || timeout <= 0 {
		return 0, name + " must be a positive finite number"
	}
	return timeout, ""
}

func wtRequireIntBound(value any, name string, lower, upper int) (int, string) {
	parsed, ok := bpIntFromAny(value)
	if !ok || parsed < lower || parsed > upper {
		return 0, name + " is out of range"
	}
	return parsed, ""
}

func wtExactKeys(value map[string]any, expected []string) bool {
	if len(value) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}

func wtSortedKeys(value map[string]any) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func wtResolveRevocationForCA(value any, caFile string) (WitnessRevocationChecker, error) {
	if value == nil || csIsNilValue(value) {
		if DefaultRevocationPolicyForCA == nil {
			return nil, errors.New("revocation policy unavailable")
		}
		checker, err := DefaultRevocationPolicyForCA(caFile)
		if err != nil || checker == nil || csIsNilValue(checker) {
			return nil, errors.New("revocation policy unavailable")
		}
		return checker, nil
	}
	checker, ok := value.(WitnessRevocationChecker)
	if !ok || checker == nil || csIsNilValue(checker) {
		return nil, errors.New("revocation must implement WitnessRevocationChecker")
	}
	return checker, nil
}

// DecodeWitnessResponse validates a raw witness response line.
func DecodeWitnessResponse(raw []byte) (map[string]any, error) {
	if len(raw) > MaxWitnessResponseBytes {
		return nil, &WitnessClientError{Message: "witness response is too large"}
	}
	line := raw
	if idx := bytes.IndexByte(raw, 0x0a); idx >= 0 {
		line = raw[:idx]
	}
	if len(line) == 0 {
		return nil, &WitnessClientError{Message: "witness returned no response"}
	}
	if !utf8.Valid(line) {
		return nil, &WitnessClientError{Message: "witness response is not JSON"}
	}
	var probe any
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil, &WitnessClientError{Message: "witness response is not JSON"}
	}
	if _, ok := probe.(map[string]any); !ok {
		return nil, &WitnessClientError{Message: "witness response is not an object"}
	}
	response, err := core.Loads(string(line))
	if err != nil || response == nil {
		return nil, &WitnessClientError{Message: "witness response is not JSON"}
	}
	schema, _ := response["schema"].(string)
	if schema != WitnessRPCSchema {
		return nil, &WitnessClientError{Message: "witness response schema is invalid"}
	}
	okValue, okBool := response["ok"].(bool)
	if !okBool {
		return nil, &WitnessClientError{Message: "witness response outcome is invalid"}
	}
	if okValue {
		if !wtExactKeys(response, []string{"schema", "ok", "receipt"}) {
			return nil, &WitnessClientError{Message: "witness response has an unexpected shape"}
		}
		receipt := response["receipt"]
		if receipt != nil {
			if _, ok := receipt.(map[string]any); !ok {
				return nil, &WitnessClientError{Message: "witness receipt is not an object"}
			}
		}
		return response, nil
	}
	if !wtExactKeys(response, []string{"schema", "ok", "error"}) {
		return nil, &WitnessClientError{Message: "witness response has an unexpected shape"}
	}
	errorText, okError := response["error"].(string)
	if !okError || errorText == "" || len([]rune(errorText)) > 255 {
		return nil, &WitnessClientError{Message: "witness error is invalid"}
	}
	return nil, &WitnessClientError{Message: "witness refused request"}
}

// WitnessClientInit configures NewWitnessClient.
type WitnessClientInit struct {
	ServerName   any
	CAFile       any
	CertFile     any
	KeyFile      any
	AnchorPublic any
	CallerID     any
	Timeout      any
	Revocation   any
}

// WitnessClient is an authenticated TLS client pinned to one witness key.
type WitnessClient struct {
	host         string
	port         int
	serverName   string
	caFile       string
	certFile     string
	keyFile      string
	callerID     string
	anchorPublic *HybridPublicKey
	timeout      float64
	revocation   WitnessRevocationChecker
	tlsConfig    *tls.Config
}

// NewWitnessClient validates configuration and loads the client certificate.
func NewWitnessClient(host any, port any, init WitnessClientInit) (*WitnessClient, error) {
	hostValue, msg := wtRequireExactStr(host, "host")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	portValue, msg := wtRequirePort(port, "port", false)
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	serverName := hostValue
	if init.ServerName != nil {
		value, errMsg := wtRequireExactStr(init.ServerName, "server_name")
		if errMsg != "" {
			return nil, &WitnessClientError{Message: errMsg}
		}
		serverName = value
	}
	caFile, msg := wtRequirePath(init.CAFile, "ca_file")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	certFile, msg := wtRequirePath(init.CertFile, "certfile")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	keyFile, msg := wtRequirePrivateKeyPath(init.KeyFile, "keyfile")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	anchorPublic, ok := init.AnchorPublic.(*HybridPublicKey)
	if !ok || anchorPublic == nil {
		return nil, &WitnessClientError{Message: "anchor_public must be a HybridPublicKey"}
	}
	callerID, msg := wtRequireToken(init.CallerID, "caller_id")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	timeoutValue := init.Timeout
	if timeoutValue == nil {
		timeoutValue = 5.0
	}
	timeout, msg := wtRequireTimeout(timeoutValue, "timeout")
	if msg != "" {
		return nil, &WitnessClientError{Message: msg}
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS client configuration failed"}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, &WitnessClientError{Message: "witness TLS client configuration failed"}
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS client configuration failed"}
	}
	revocation, err := wtResolveRevocationForCA(init.Revocation, caFile)
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS client revocation configuration failed"}
	}
	config := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{certificate},
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	return &WitnessClient{
		host:         hostValue,
		port:         portValue,
		serverName:   serverName,
		caFile:       caFile,
		certFile:     certFile,
		keyFile:      keyFile,
		callerID:     callerID,
		anchorPublic: anchorPublic,
		timeout:      timeout,
		revocation:   revocation,
		tlsConfig:    config,
	}, nil
}

// AnchorPublic returns the pinned witness public key.
func (c *WitnessClient) AnchorPublic() *HybridPublicKey { return c.anchorPublic }

func timeRemaining(deadline time.Time) (time.Duration, error) {
	left := time.Until(deadline)
	if left <= 0 {
		return 0, errors.New("witness deadline exceeded")
	}
	return left, nil
}

func (c *WitnessClient) exchangeRaw(request map[string]any) ([]byte, error) {
	payload, err := core.CanonicalBytes(request)
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	data := append(append([]byte(nil), payload...), 0x0a)
	deadline := time.Now().Add(time.Duration(c.timeout * float64(time.Second)))
	address := net.JoinHostPort(c.host, itoa(c.port))
	rawConn, err := net.DialTimeout("tcp", address, time.Duration(c.timeout*float64(time.Second)))
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(deadline)
	conn := tls.Client(rawConn, c.tlsConfig.Clone())
	if err := conn.Handshake(); err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	left, err := timeRemaining(deadline)
	if err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	if err := c.revocation.CheckPeerCertificate(state.PeerCertificates[0].Raw, left); err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	if _, err := conn.Write(data); err != nil {
		return nil, &WitnessClientError{Message: "witness TLS transport failed"}
	}
	var raw []byte
	buf := make([]byte, 4096)
	for len(raw) <= MaxWitnessResponseBytes {
		left, err := timeRemaining(deadline)
		if err != nil {
			return nil, &WitnessClientError{Message: "witness TLS transport failed"}
		}
		_ = conn.SetReadDeadline(time.Now().Add(left))
		n, readErr := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			raw = append(raw, chunk...)
			if bytes.IndexByte(chunk, 0x0a) >= 0 {
				break
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, &WitnessClientError{Message: "witness TLS transport failed"}
		}
	}
	return raw, nil
}

func (c *WitnessClient) exchange(request map[string]any) (map[string]any, error) {
	raw, err := c.exchangeRaw(request)
	if err != nil {
		return nil, err
	}
	return DecodeWitnessResponse(raw)
}

func (c *WitnessClient) verifyReceipt(receipt any, streamID string, sequence *int, digest *string) (map[string]any, error) {
	r, ok := bpAsMap(receipt)
	if !ok || r == nil {
		return nil, &WitnessClientError{Message: "witness receipt is not an object"}
	}
	if !VerifyReceipt(r, c.anchorPublic) {
		return nil, &WitnessClientError{Message: "witness receipt is invalid"}
	}
	if value, _ := r["stream_id"].(string); value != streamID {
		return nil, &WitnessClientError{Message: "witness receipt does not bind request"}
	}
	if sequence != nil {
		if value, ok := bpIntFromAny(r["sequence"]); !ok || value != *sequence {
			return nil, &WitnessClientError{Message: "witness receipt does not bind request"}
		}
	}
	if digest != nil {
		if value, _ := r["digest"].(string); value != *digest {
			return nil, &WitnessClientError{Message: "witness receipt does not bind request"}
		}
	}
	return r, nil
}

// Anchor submits an anchor RPC and verifies the receipt binding.
func (c *WitnessClient) Anchor(streamID string, sequence int, digest string) (map[string]any, error) {
	response, err := c.exchange(map[string]any{
		"schema":    WitnessRPCSchema,
		"operation": "anchor",
		"caller_id": c.callerID,
		"stream_id": streamID,
		"sequence":  sequence,
		"digest":    digest,
	})
	if err != nil {
		return nil, err
	}
	return c.verifyReceipt(response["receipt"], streamID, &sequence, &digest)
}

// Checkpoint fetches the current stream receipt, or nil when absent.
func (c *WitnessClient) Checkpoint(streamID string) (map[string]any, error) {
	response, err := c.exchange(map[string]any{
		"schema":    WitnessRPCSchema,
		"operation": "checkpoint",
		"caller_id": c.callerID,
		"stream_id": streamID,
	})
	if err != nil {
		return nil, err
	}
	receipt := response["receipt"]
	if receipt == nil {
		return nil, nil
	}
	return c.verifyReceipt(receipt, streamID, nil, nil)
}
