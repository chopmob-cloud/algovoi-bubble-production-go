// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Phase 2 signed broker client with pinned broker key and response binding.
// Port of broker_client.ts / broker_client.py (algovoi-bubble-production
// 0.1.0).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"time"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const MaxBrokerResponseBytes = 131072

// BrokerClientError is the base error for local client configuration or
// transport failures. It extends BrokerError.
type BrokerClientError struct{ Message string }

func (e *BrokerClientError) Error() string { return e.Message }

func (e *BrokerClientError) Unwrap() error { return &BrokerError{Message: e.Message} }

// BrokerAuthError reports a broker response that failed pinning or signed
// binding checks. It extends BrokerClientError.
type BrokerAuthError struct{ Message string }

func (e *BrokerAuthError) Error() string { return e.Message }

func (e *BrokerAuthError) Unwrap() error { return &BrokerClientError{Message: e.Message} }

// BrokerTransport exchanges one canonical request mapping for a response.
type BrokerTransport interface {
	Exchange(request map[string]any) (map[string]any, error)
}

// DirectTransport is the in-process transport used by unit tests.
type DirectTransport struct {
	engine *BrokerEngine
}

// NewDirectTransport validates and constructs an in-process transport.
func NewDirectTransport(engine any) (*DirectTransport, error) {
	value, ok := engine.(*BrokerEngine)
	if !ok || value == nil {
		return nil, &BrokerClientError{Message: "direct transport requires a BrokerEngine"}
	}
	return &DirectTransport{engine: value}, nil
}

// Exchange forwards a request to the broker engine.
func (t *DirectTransport) Exchange(request map[string]any) (map[string]any, error) {
	return t.engine.HandleRequest(request)
}

// UnixTransportOptions configures NewUnixTransport.
type UnixTransportOptions struct {
	Timeout any
}

// UnixTransport talks to a broker over an AF_UNIX socket.
type UnixTransport struct {
	path    string
	timeout float64
}

// NewUnixTransport validates configuration and constructs a socket transport.
func NewUnixTransport(socketPath string, options ...UnixTransportOptions) (*UnixTransport, error) {
	if runtime.GOOS == "windows" {
		return nil, &BrokerClientError{Message: "AF_UNIX is unavailable on this platform"}
	}
	timeout := 5.0
	if len(options) > 0 && options[0].Timeout != nil {
		value, ok := bpFiniteNumber(options[0].Timeout)
		if !ok || value <= 0 {
			return nil, &BrokerClientError{Message: "timeout must be a positive finite number"}
		}
		timeout = value
	}
	return &UnixTransport{path: socketPath, timeout: timeout}, nil
}

func brokerDecodeClientResponse(raw []byte) (map[string]any, error) {
	if len(raw) > MaxBrokerResponseBytes {
		return nil, &BrokerAuthError{Message: "broker response is too large"}
	}
	line := raw
	if idx := bytes.IndexByte(raw, 0x0a); idx >= 0 {
		line = raw[:idx]
	}
	if len(line) == 0 {
		return nil, &BrokerAuthError{Message: "broker returned no response"}
	}
	if !utf8.Valid(line) {
		return nil, &BrokerAuthError{Message: "broker response is not JSON"}
	}
	var probe any
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil, &BrokerAuthError{Message: "broker response is not JSON"}
	}
	if _, ok := probe.(map[string]any); !ok {
		return nil, &BrokerAuthError{Message: "broker response is not an object"}
	}
	response, err := core.Loads(string(line))
	if err != nil || response == nil {
		return nil, &BrokerAuthError{Message: "broker response is not JSON"}
	}
	return response, nil
}

// Exchange sends a canonical request over the Unix socket.
func (t *UnixTransport) Exchange(request map[string]any) (map[string]any, error) {
	payload, err := core.CanonicalBytes(request)
	if err != nil {
		return nil, &BrokerClientError{Message: "broker transport failed"}
	}
	data := append(append([]byte(nil), payload...), 0x0a)
	deadline := time.Now().Add(time.Duration(t.timeout * float64(time.Second)))
	conn, err := net.DialTimeout("unix", t.path, time.Duration(t.timeout*float64(time.Second)))
	if err != nil {
		return nil, &BrokerClientError{Message: "broker transport failed"}
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	offset := 0
	for offset < len(data) {
		n, writeErr := conn.Write(data[offset:])
		if writeErr != nil || n <= 0 {
			return nil, &BrokerClientError{Message: "broker transport failed"}
		}
		offset += n
	}
	raw := []byte{}
	buf := make([]byte, 4096)
	for {
		n, readErr := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			raw = append(raw, chunk...)
			if bytes.IndexByte(chunk, 0x0a) >= 0 || len(raw) > MaxBrokerResponseBytes {
				break
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, &BrokerClientError{Message: "broker transport failed"}
		}
	}
	return brokerDecodeClientResponse(raw)
}

// BrokerClientOptions configures NewBrokerClient.
type BrokerClientOptions struct {
	CallerID          any
	CallerKeypair     any
	BrokerPublic      any
	PinnedFingerprint any
	Transport         BrokerTransport
	Endpoint          any
	Clock             func() int64
	NonceFactory      func() string
}

// BrokerClient is a pinned signed broker client.
type BrokerClient struct {
	callerID          string
	callerKeypair     *HybridKeyPair
	brokerPublic      *HybridPublicKey
	pinnedFingerprint string
	transport         BrokerTransport
	clock             func() int64
	nonceFactory      func() string
}

func brokerDefaultNonce() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	return core.BytesToHex(raw)
}

// NewBrokerClient validates configuration and constructs a broker client.
func NewBrokerClient(options BrokerClientOptions) (*BrokerClient, error) {
	callerID, ok := options.CallerID.(string)
	if !ok || !auditTokenRe.MatchString(callerID) {
		return nil, &BrokerClientError{Message: "caller_id must be a bounded token"}
	}
	callerKeypair, ok := options.CallerKeypair.(*HybridKeyPair)
	if !ok || callerKeypair == nil || callerKeypair.public == nil {
		return nil, &BrokerClientError{Message: "caller_keypair must be a HybridKeyPair"}
	}
	brokerPublic, ok := options.BrokerPublic.(*HybridPublicKey)
	if !ok || brokerPublic == nil {
		return nil, &BrokerClientError{Message: "broker_public must be a HybridPublicKey"}
	}
	pinned, ok := options.PinnedFingerprint.(string)
	if !ok || !auditHex64Re.MatchString(pinned) {
		return nil, &BrokerClientError{Message: "pinned fingerprint must be 64 lowercase hex"}
	}
	fingerprint, err := KeyFingerprint(brokerPublic)
	if err != nil || fingerprint != pinned {
		return nil, &BrokerClientError{Message: "pinned broker key fingerprint mismatch"}
	}
	var transport BrokerTransport
	if options.Transport == nil || csIsNilValue(options.Transport) {
		endpoint, ok := options.Endpoint.(string)
		if !ok || len(endpoint) < len("unix://") || endpoint[:len("unix://")] != "unix://" {
			return nil, &BrokerClientError{Message: "a unix:// endpoint or transport is required"}
		}
		unixTransport, err := NewUnixTransport(endpoint[len("unix://"):])
		if err != nil {
			return nil, err
		}
		transport = unixTransport
	} else {
		transport = options.Transport
	}
	if transport == nil || csIsNilValue(transport) {
		return nil, &BrokerClientError{Message: "transport must provide exchange(request)"}
	}
	clock := options.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	nonceFactory := options.NonceFactory
	if nonceFactory == nil {
		nonceFactory = brokerDefaultNonce
	}
	return &BrokerClient{
		callerID:          callerID,
		callerKeypair:     callerKeypair,
		brokerPublic:      brokerPublic,
		pinnedFingerprint: pinned,
		transport:         transport,
		clock:             clock,
		nonceFactory:      nonceFactory,
	}, nil
}

// BrokerRequestOptions configures BrokerClient.Request.
type BrokerRequestOptions struct {
	KeyID     any
	Body      any
	Algorithm any
}

// Request builds, signs and sends one broker operation request.
func (c *BrokerClient) Request(operation any, options BrokerRequestOptions) (map[string]any, error) {
	operationText, ok := operation.(string)
	if !ok || !auditTokenRe.MatchString(operationText) {
		return nil, &BrokerClientError{Message: "operation must be a bounded token"}
	}
	keyID, ok := options.KeyID.(string)
	if !ok || !auditTokenRe.MatchString(keyID) {
		return nil, &BrokerClientError{Message: "key_id must be a bounded token"}
	}
	algorithm := SignAlgorithm
	if options.Algorithm != nil {
		value, ok := options.Algorithm.(string)
		if !ok || !auditTokenRe.MatchString(value) {
			return nil, &BrokerClientError{Message: "algorithm must be a bounded token"}
		}
		algorithm = value
	}
	body, ok := bpAsMap(options.Body)
	if !ok || body == nil {
		return nil, &BrokerClientError{Message: "body must be a dict"}
	}
	bodyBytes, err := core.CanonicalBytes(body)
	if err != nil {
		return nil, &BrokerClientError{Message: "body is not canonicalizable"}
	}
	if len(bodyBytes) > BrokerMaxBodyBytes {
		return nil, &BrokerClientError{Message: "body is too large"}
	}
	nonce := c.nonceFactory()
	if !auditHex64Re.MatchString(nonce) {
		return nil, &BrokerClientError{Message: "nonce must be 64 lowercase hex"}
	}
	bodySum := sha256.Sum256(bodyBytes)
	payload := map[string]any{
		"protocol":    BrokerProtocol,
		"caller_id":   c.callerID,
		"operation":   operationText,
		"key_id":      keyID,
		"algorithm":   algorithm,
		"nonce":       nonce,
		"created_at":  c.clock(),
		"body":        body,
		"body_digest": core.BytesToHex(bodySum[:]),
	}
	request, err := SignPayload(c.callerKeypair, payload, SignOptions{Era: 0})
	if err != nil {
		return nil, &BrokerClientError{Message: "broker transport failed"}
	}
	response, exchangeErr := c.transport.Exchange(request)
	if exchangeErr != nil {
		var clientErr *BrokerClientError
		if errors.As(exchangeErr, &clientErr) {
			return nil, exchangeErr
		}
		return nil, &BrokerClientError{Message: "broker transport failed"}
	}
	if !brokerHasExactKeys(response, brokerStatementKeys) {
		return nil, &BrokerAuthError{Message: "broker response has an unexpected shape"}
	}
	if !VerifySignedStatement(response, c.brokerPublic, VerifyOptions{ExpectedEra: 0}) {
		return nil, &BrokerAuthError{Message: "broker response signature is invalid"}
	}
	responsePayloadRaw, exists := response["payload"]
	if !exists {
		return nil, &BrokerAuthError{Message: "broker response payload has an unexpected shape"}
	}
	if !brokerHasExactKeys(responsePayloadRaw, brokerResponsePayloadKeys) {
		return nil, &BrokerAuthError{Message: "broker response payload has an unexpected shape"}
	}
	responsePayload, _ := bpAsMap(responsePayloadRaw)
	if protocol, _ := responsePayload["protocol"].(string); protocol != BrokerProtocol {
		return nil, &BrokerAuthError{Message: "broker response protocol mismatch"}
	}
	expectedDigest, digestErr := PayloadDigest(payload)
	if digestErr != nil {
		return nil, &BrokerAuthError{Message: "broker response does not bind this request"}
	}
	if requestDigest, _ := responsePayload["request_digest"].(string); requestDigest != expectedDigest {
		return nil, &BrokerAuthError{Message: "broker response does not bind this request"}
	}
	if _, ok := responsePayload["ok"].(bool); !ok {
		return nil, &BrokerAuthError{Message: "broker response ok is not boolean"}
	}
	if result, ok := bpAsMap(responsePayload["result"]); !ok || result == nil {
		return nil, &BrokerAuthError{Message: "broker response result is not an object"}
	}
	if _, ok := responsePayload["error"].(string); !ok {
		return nil, &BrokerAuthError{Message: "broker response error is not a string"}
	}
	if _, ok := bpIntFromAny(responsePayload["created_at"]); !ok {
		return nil, &BrokerAuthError{Message: "broker response timestamp is invalid"}
	}
	return responsePayload, nil
}

// CallerID returns the configured caller identifier.
func (c *BrokerClient) CallerID() string { return c.callerID }

// PinnedFingerprint returns the configured broker key fingerprint.
func (c *BrokerClient) PinnedFingerprint() string { return c.pinnedFingerprint }
