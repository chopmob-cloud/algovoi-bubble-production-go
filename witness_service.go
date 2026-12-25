// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// WitnessServiceError reports witness service configuration or lifecycle failure.
type WitnessServiceError struct{ Message string }

func (e *WitnessServiceError) Error() string { return e.Message }

func (e *WitnessServiceError) Unwrap() error { return &WitnessError{Message: e.Message} }

// DecodedWitnessRequest is one validated witness RPC request.
type DecodedWitnessRequest struct {
	Schema    string
	Operation string
	CallerID  string
	StreamID  string
	Sequence  int
	Digest    string
}

// DecodeWitnessRequest validates a raw request line and caller binding.
func DecodeWitnessRequest(raw []byte, peerCommonName string) *DecodedWitnessRequest {
	if len(raw) > MaxWitnessRequestBytes {
		return nil
	}
	line := raw
	if idx := bytes.IndexByte(raw, 0x0a); idx >= 0 {
		line = raw[:idx]
	}
	if len(line) == 0 || !utf8.Valid(line) {
		return nil
	}
	var probe any
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil
	}
	if _, ok := probe.(map[string]any); !ok {
		return nil
	}
	request, err := core.Loads(string(line))
	if err != nil || request == nil {
		return nil
	}
	if schema, _ := request["schema"].(string); schema != WitnessRPCSchema {
		return nil
	}
	operation, _ := request["operation"].(string)
	callerID, _ := request["caller_id"].(string)
	streamID, _ := request["stream_id"].(string)
	if operation != "anchor" && operation != "checkpoint" {
		return nil
	}
	if !auditTokenRe.MatchString(callerID) || callerID != peerCommonName {
		return nil
	}
	if !auditTokenRe.MatchString(streamID) {
		return nil
	}
	if operation == "anchor" {
		if !wtExactKeys(request, []string{"schema", "operation", "caller_id", "stream_id", "sequence", "digest"}) {
			return nil
		}
		sequence, okSeq := bpIntFromAny(request["sequence"])
		digest, _ := request["digest"].(string)
		if !okSeq || sequence < 1 {
			return nil
		}
		if !witHex64Re.MatchString(digest) {
			return nil
		}
		return &DecodedWitnessRequest{
			Schema:    WitnessRPCSchema,
			Operation: operation,
			CallerID:  callerID,
			StreamID:  streamID,
			Sequence:  sequence,
			Digest:    digest,
		}
	}
	if !wtExactKeys(request, []string{"schema", "operation", "caller_id", "stream_id"}) {
		return nil
	}
	return &DecodedWitnessRequest{
		Schema:    WitnessRPCSchema,
		Operation: operation,
		CallerID:  callerID,
		StreamID:  streamID,
	}
}

// WitnessTLSServerInit configures NewWitnessTLSServer.
type WitnessTLSServerInit struct {
	CertFile        any
	KeyFile         any
	ClientCAFile    any
	AllowedCallers  any
	StreamGrants    any
	MaxRequestBytes any
	RequestTimeout  any
	MaxConnections  any
	Revocation      any
}

// WitnessTLSServer is a TLS 1.3 mutual-auth listener over one Witness store.
type WitnessTLSServer struct {
	Metrics *ProductionMetrics

	witness         *Witness
	host            string
	port            int
	tlsConfig       *tls.Config
	allowedCallers  map[string]bool
	streamGrants    map[string]map[string]bool
	maxRequestBytes int
	requestTimeout  time.Duration
	maxConnections  int
	revocation      WitnessRevocationChecker

	mu         sync.Mutex
	witnessMu  sync.Mutex
	listener   net.Listener
	actualPort *int
	stopping   bool
	slots      int
	conns      map[net.Conn]struct{}
	wg         sync.WaitGroup
	acceptDone chan struct{}
}

type wsGrantEntry struct {
	caller  string
	streams any
}

func wsGrantEntries(raw any) ([]wsGrantEntry, bool) {
	switch value := raw.(type) {
	case map[string]any:
		if value == nil {
			return nil, false
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		entries := make([]wsGrantEntry, 0, len(keys))
		for _, key := range keys {
			entries = append(entries, wsGrantEntry{caller: key, streams: value[key]})
		}
		return entries, true
	case map[string][]string:
		if value == nil {
			return nil, false
		}
		entries := make([]wsGrantEntry, 0, len(value))
		for key, streams := range value {
			entries = append(entries, wsGrantEntry{caller: key, streams: streams})
		}
		return entries, true
	case map[string][]any:
		if value == nil {
			return nil, false
		}
		entries := make([]wsGrantEntry, 0, len(value))
		for key, streams := range value {
			entries = append(entries, wsGrantEntry{caller: key, streams: streams})
		}
		return entries, true
	}
	return nil, false
}

func wsStreamCollection(value any) ([]any, bool) {
	if value == nil {
		return nil, false
	}
	switch value.(type) {
	case string, []byte:
		return nil, false
	}
	return bpAsList(value)
}

// NewWitnessTLSServer validates configuration and loads TLS material.
func NewWitnessTLSServer(witness *Witness, host any, port any, init WitnessTLSServerInit) (*WitnessTLSServer, error) {
	if witness == nil {
		return nil, &WitnessServiceError{Message: "witness must be a Witness"}
	}
	hostValue, msg := wtRequireExactStr(host, "host")
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	portValue, msg := wtRequirePort(port, "port", true)
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	certPath, msg := wtRequirePath(init.CertFile, "certfile")
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	keyPath, msg := wtRequirePrivateKeyPath(init.KeyFile, "keyfile")
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	clientCAPath, msg := wtRequirePath(init.ClientCAFile, "client_ca_file")
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	if _, isString := init.AllowedCallers.(string); isString {
		return nil, &WitnessServiceError{Message: "allowed_callers must be a collection of tokens"}
	}
	if _, isBytes := init.AllowedCallers.([]byte); isBytes {
		return nil, &WitnessServiceError{Message: "allowed_callers must be a collection of tokens"}
	}
	callerList, ok := bpAsList(init.AllowedCallers)
	if !ok {
		return nil, &WitnessServiceError{Message: "allowed_callers must be a collection of tokens"}
	}
	if len(callerList) == 0 {
		return nil, &WitnessServiceError{Message: "allowed_callers must not be empty"}
	}
	allowedCallers := map[string]bool{}
	for _, rawCaller := range callerList {
		caller, errMsg := wtRequireToken(rawCaller, "allowed_callers")
		if errMsg != "" {
			return nil, &WitnessServiceError{Message: errMsg}
		}
		allowedCallers[caller] = true
	}
	grants := map[string]map[string]bool{}
	if init.StreamGrants != nil {
		entries, ok := wsGrantEntries(init.StreamGrants)
		if !ok {
			return nil, &WitnessServiceError{Message: "stream_grants must be a mapping"}
		}
		for _, entry := range entries {
			callerToken, errMsg := wtRequireToken(entry.caller, "stream_grants")
			if errMsg != "" {
				return nil, &WitnessServiceError{Message: errMsg}
			}
			streams, ok := wsStreamCollection(entry.streams)
			if !ok {
				return nil, &WitnessServiceError{Message: "stream_grants values must be collections"}
			}
			if !allowedCallers[callerToken] {
				return nil, &WitnessServiceError{Message: "stream_grants caller is not allowed"}
			}
			set := map[string]bool{}
			for _, rawStream := range streams {
				stream, errMsg := wtRequireToken(rawStream, "stream_grants")
				if errMsg != "" {
					return nil, &WitnessServiceError{Message: errMsg}
				}
				set[stream] = true
			}
			grants[callerToken] = set
		}
	}
	maxRequestValue := init.MaxRequestBytes
	if maxRequestValue == nil {
		maxRequestValue = MaxWitnessRequestBytes
	}
	maxRequestBytes, msg := wtRequireIntBound(maxRequestValue, "max_request_bytes", 1, MaxWitnessRequestBytes)
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	timeoutValue := init.RequestTimeout
	if timeoutValue == nil {
		timeoutValue = 5.0
	}
	requestTimeout, msg := wtRequireTimeout(timeoutValue, "request_timeout")
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	maxConnValue := init.MaxConnections
	if maxConnValue == nil {
		maxConnValue = 16
	}
	maxConnections, msg := wtRequireIntBound(maxConnValue, "max_connections", 1, MaxWitnessConnections)
	if msg != "" {
		return nil, &WitnessServiceError{Message: msg}
	}
	caPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, &WitnessServiceError{Message: "witness TLS server configuration failed"}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, &WitnessServiceError{Message: "witness TLS server configuration failed"}
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, &WitnessServiceError{Message: "witness TLS server configuration failed"}
	}
	revocation, err := wtResolveRevocationForCA(init.Revocation, clientCAPath)
	if err != nil {
		return nil, &WitnessServiceError{Message: "witness TLS server revocation configuration failed"}
	}
	config := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		ClientCAs:              pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	return &WitnessTLSServer{
		witness:         witness,
		host:            hostValue,
		port:            portValue,
		tlsConfig:       config,
		allowedCallers:  allowedCallers,
		streamGrants:    grants,
		maxRequestBytes: maxRequestBytes,
		requestTimeout:  time.Duration(requestTimeout * float64(time.Second)),
		maxConnections:  maxConnections,
		revocation:      revocation,
		conns:           map[net.Conn]struct{}{},
	}, nil
}

// Port returns the bound port, or an error when not started.
func (s *WitnessTLSServer) Port() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.actualPort == nil {
		return 0, &WitnessServiceError{Message: "witness TLS server is not started"}
	}
	return *s.actualPort, nil
}

func wsErrorResponse() map[string]any {
	return map[string]any{
		"schema": WitnessRPCSchema,
		"ok":     false,
		"error":  "witness refused request",
	}
}

func wsEncodeResponse(response map[string]any) ([]byte, error) {
	payload, err := core.CanonicalBytes(response)
	if err != nil {
		return nil, err
	}
	if len(payload)+1 > MaxWitnessResponseBytes {
		payload, err = core.CanonicalBytes(wsErrorResponse())
		if err != nil {
			return nil, err
		}
	}
	return append(append([]byte(nil), payload...), 0x0a), nil
}

func wsPeerCommonName(cert *x509.Certificate) (string, bool) {
	if cert == nil {
		return "", false
	}
	cnOID := asn1.ObjectIdentifier{2, 5, 4, 3}
	names := make([]string, 0)
	for _, atv := range cert.Subject.Names {
		if atv.Type.Equal(cnOID) {
			value, ok := atv.Value.(string)
			if !ok {
				return "", false
			}
			names = append(names, value)
		}
	}
	if len(names) != 1 || names[0] == "" {
		return "", false
	}
	return names[0], true
}

func (s *WitnessTLSServer) readRequest(conn net.Conn, deadline time.Time) ([]byte, bool) {
	var data []byte
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			data = append(data, chunk...)
			if bytes.IndexByte(chunk, 0x0a) >= 0 {
				if len(data) > s.maxRequestBytes {
					return nil, false
				}
				return data, true
			}
			if len(data) > s.maxRequestBytes {
				return nil, false
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(data) > s.maxRequestBytes {
					return nil, false
				}
				return data, true
			}
			return nil, false
		}
	}
}

func (s *WitnessTLSServer) sendResponse(conn net.Conn, response map[string]any, deadline time.Time) {
	data, err := wsEncodeResponse(response)
	if err != nil {
		return
	}
	left := time.Until(deadline)
	if left <= 0 {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(left))
	offset := 0
	for offset < len(data) {
		n, writeErr := conn.Write(data[offset:])
		if writeErr != nil || n <= 0 {
			return
		}
		offset += n
	}
}

func (s *WitnessTLSServer) handle(raw net.Conn) {
	deadline := time.Now().Add(s.requestTimeout)
	_ = raw.SetDeadline(deadline)
	tlsConn := tls.Server(raw, s.tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}
	left := time.Until(deadline)
	if left <= 0 {
		return
	}
	if err := s.revocation.CheckPeerCertificate(state.PeerCertificates[0].Raw, left); err != nil {
		return
	}
	peerCN, ok := wsPeerCommonName(state.PeerCertificates[0])
	if !ok || !s.allowedCallers[peerCN] {
		return
	}
	data, ok := s.readRequest(tlsConn, deadline)
	if !ok {
		return
	}
	request := DecodeWitnessRequest(data, peerCN)
	if request == nil {
		return
	}
	granted := s.streamGrants[request.CallerID]
	if granted == nil || !granted[request.StreamID] {
		s.sendResponse(tlsConn, wsErrorResponse(), deadline)
		return
	}
	s.witnessMu.Lock()
	var receipt any
	var opErr error
	if request.Operation == "anchor" {
		receipt, opErr = s.witness.Anchor(request.StreamID, request.Sequence, request.Digest)
	} else {
		var head map[string]any
		head, opErr = s.witness.Head(request.StreamID)
		if head != nil {
			receipt = head["receipt"]
		}
	}
	s.witnessMu.Unlock()
	var response map[string]any
	if opErr != nil {
		response = wsErrorResponse()
	} else {
		response = map[string]any{
			"schema":  WitnessRPCSchema,
			"ok":      true,
			"receipt": receipt,
		}
	}
	s.sendResponse(tlsConn, response, deadline)
}

// Start begins listening on the configured address.
func (s *WitnessTLSServer) Start() error {
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		return &WitnessServiceError{Message: "witness TLS server already started"}
	}
	address := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		s.mu.Unlock()
		return &WitnessServiceError{Message: "witness TLS listener failed"}
	}
	actualPort := 0
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		actualPort = tcpAddr.Port
	} else {
		actualPort = s.port
	}
	done := make(chan struct{})
	s.listener = listener
	s.actualPort = &actualPort
	s.stopping = false
	s.slots = 0
	s.acceptDone = done
	s.mu.Unlock()
	go s.acceptLoop(listener, done)
	return nil
}

func (s *WitnessTLSServer) acceptLoop(listener net.Listener, done chan struct{}) {
	defer close(done)
	for {
		conn, err := listener.Accept()
		if err != nil {
			s.mu.Lock()
			stopping := s.stopping
			s.mu.Unlock()
			if stopping || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		if s.stopping || s.slots >= s.maxConnections {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.slots++
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				if s.slots > 0 {
					s.slots--
				}
				s.mu.Unlock()
				s.wg.Done()
			}()
			s.handle(c)
		}(conn)
	}
}

// Stop closes the listener and active connections; it is idempotent.
func (s *WitnessTLSServer) Stop() error {
	s.mu.Lock()
	s.stopping = true
	listener := s.listener
	done := s.acceptDone
	s.listener = nil
	s.acceptDone = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	waitDone := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(s.requestTimeout + time.Second):
	}
	s.mu.Lock()
	s.actualPort = nil
	s.slots = 0
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	return nil
}
