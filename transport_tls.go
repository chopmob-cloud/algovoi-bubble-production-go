// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// TLS mutual-authentication broker transport.
//
// Port of transport_tls.ts / transport_tls.py (algovoi-bubble-production
// 0.1.0). The broker engine stays transport independent; this module adds a
// TLS 1.3 mTLS channel for the signed broker request/response protocol.
//
// Deviations from the TypeScript reference:
// - The broker engine seam is the `BrokerTLSRequestHandler` interface (the real
//   *BrokerEngine implements it). Errors are unified with the broker types:
//   configuration failures use BrokerTLSConfigError (a BrokerError),
//   malformed responses use BrokerAuthError (a BrokerClientError), transport
//   failures use BrokerClientError, lifecycle failures use BrokerError, and an
//   invalid engine uses BrokerPolicyError. BrokerTLSClientError/BrokerTLSAuthError/
//   BrokerTLSError are compatibility aliases for those broker types.
// - TLS 1.3 session tickets are disabled with tls.Config.SessionTicketsDisabled
//   (the reference sets num_tickets = 0 / SSL_OP_NO_TICKET).
// - The private key/certificate pairing is checked eagerly by
//   tls.LoadX509KeyPair, matching the reference configuration failure.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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

// Broker TLS size bounds mirror broker_service.ts / broker_client.ts.
const (
	BrokerTLSMaxRequestBytes  = 65_536
	BrokerTLSMaxResponseBytes = 131_072
)

// BrokerTLSConfigError reports TLS transport configuration or certificate
// loading failure. It extends BrokerError.
type BrokerTLSConfigError struct{ Message string }

func (e *BrokerTLSConfigError) Error() string { return e.Message }

func (e *BrokerTLSConfigError) Unwrap() error { return &BrokerError{Message: e.Message} }

// Compatibility aliases for the broker error hierarchy.
type BrokerTLSError = BrokerError
type BrokerTLSClientError = BrokerClientError
type BrokerTLSAuthError = BrokerAuthError

func btlConfigErr(message string) error { return &BrokerTLSConfigError{Message: message} }

func btlRequireExactStr(value any, name string) (string, error) {
	text, msg := wtRequireExactStr(value, name)
	if msg != "" {
		return "", btlConfigErr(msg)
	}
	return text, nil
}

func btlRequirePath(value any, name string) (string, error) {
	path, msg := wtRequirePath(value, name)
	if msg != "" {
		return "", btlConfigErr(msg)
	}
	return path, nil
}

func btlRequirePrivateKeyPath(value any, name string) (string, error) {
	path, msg := wtRequirePrivateKeyPath(value, name)
	if msg != "" {
		return "", btlConfigErr(msg)
	}
	return path, nil
}

func btlRequirePort(value any, name string, allowZero bool) (int, error) {
	port, msg := wtRequirePort(value, name, allowZero)
	if msg != "" {
		return 0, btlConfigErr(msg)
	}
	return port, nil
}

func btlRequireIntBound(value any, name string, lower, upper int) (int, error) {
	parsed, msg := wtRequireIntBound(value, name, lower, upper)
	if msg != "" {
		return 0, btlConfigErr(msg)
	}
	return parsed, nil
}

func btlRequireTimeout(value any, name string) (float64, error) {
	timeout, msg := wtRequireTimeout(value, name)
	if msg != "" {
		return 0, btlConfigErr(msg)
	}
	return timeout, nil
}

func btlResolveRevocation(value any, caFile string, label string) (WitnessRevocationChecker, error) {
	if value == nil || csIsNilValue(value) {
		if DefaultRevocationPolicyForCA == nil {
			return nil, btlConfigErr(label)
		}
		checker, err := DefaultRevocationPolicyForCA(caFile)
		if err != nil || checker == nil || csIsNilValue(checker) {
			return nil, btlConfigErr(label)
		}
		return checker, nil
	}
	checker, ok := value.(WitnessRevocationChecker)
	if !ok || checker == nil || csIsNilValue(checker) {
		return nil, btlConfigErr(label)
	}
	return checker, nil
}

func btlLoadClientTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	if err := AssertCertKeyMatch(certPEM, keyPEM); err != nil {
		return nil, btlConfigErr("TLS client configuration failed")
	}
	return &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}, nil
}

func btlDecodeResponse(raw []byte) (map[string]any, error) {
	if len(raw) > BrokerTLSMaxResponseBytes {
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

func btlRequestCallerMatches(request any, peerCommonName string) bool {
	req, ok := request.(map[string]any)
	if !ok {
		return false
	}
	payload, ok := bpAsMap(req["payload"])
	if !ok {
		return false
	}
	callerID, ok := payload["caller_id"].(string)
	if !ok || callerID == "" {
		return false
	}
	return callerID == peerCommonName
}

// BrokerTLSClientInit configures NewBrokerTLSClientTransport.
type BrokerTLSClientInit struct {
	ServerName any
	CAFile     any
	CertFile   any
	KeyFile    any
	Timeout    any
	Revocation any
}

// BrokerTLSClientTransport is a length-bounded newline-framed broker client
// over TLS 1.3 mutual authentication.
type BrokerTLSClientTransport struct {
	host       string
	port       int
	serverName string
	caFile     string
	certFile   string
	keyFile    string
	timeout    float64
	revocation WitnessRevocationChecker
}

// NewBrokerTLSClientTransport validates configuration and loads TLS material.
func NewBrokerTLSClientTransport(host any, port any, init BrokerTLSClientInit) (*BrokerTLSClientTransport, error) {
	hostValue, err := btlRequireExactStr(host, "host")
	if err != nil {
		return nil, err
	}
	portValue, err := btlRequirePort(port, "port", false)
	if err != nil {
		return nil, err
	}
	serverName := hostValue
	if init.ServerName != nil {
		serverName, err = btlRequireExactStr(init.ServerName, "server_name")
		if err != nil {
			return nil, err
		}
	}
	caFile, err := btlRequirePath(init.CAFile, "ca_file")
	if err != nil {
		return nil, err
	}
	certFile, err := btlRequirePath(init.CertFile, "certfile")
	if err != nil {
		return nil, err
	}
	keyFile, err := btlRequirePrivateKeyPath(init.KeyFile, "keyfile")
	if err != nil {
		return nil, err
	}
	timeoutValue := init.Timeout
	if timeoutValue == nil {
		timeoutValue = 5.0
	}
	timeout, err := btlRequireTimeout(timeoutValue, "timeout")
	if err != nil {
		return nil, err
	}
	if _, err := btlLoadClientTLS(caFile, certFile, keyFile); err != nil {
		return nil, err
	}
	revocation, err := btlResolveRevocation(init.Revocation, caFile, "TLS client revocation configuration failed")
	if err != nil {
		return nil, err
	}
	return &BrokerTLSClientTransport{
		host:       hostValue,
		port:       portValue,
		serverName: serverName,
		caFile:     caFile,
		certFile:   certFile,
		keyFile:    keyFile,
		timeout:    timeout,
		revocation: revocation,
	}, nil
}

// Exchange sends a canonical broker request and returns the decoded response.
func (t *BrokerTLSClientTransport) Exchange(request map[string]any) (map[string]any, error) {
	payload, err := core.CanonicalBytes(request)
	if err != nil {
		return nil, &BrokerClientError{Message: "broker TLS transport failed"}
	}
	data := append(append([]byte(nil), payload...), 0x0a)
	raw, err := TLSExchange(TLSClientChannelConfig{
		Host:             t.host,
		Port:             t.port,
		ServerName:       t.serverName,
		CAFile:           t.caFile,
		CertFile:         t.certFile,
		KeyFile:          t.keyFile,
		Timeout:          t.timeout,
		MaxResponseBytes: BrokerTLSMaxResponseBytes,
		StopAtNewline:    true,
	}, data, t.revocation)
	if err != nil {
		return nil, &BrokerClientError{Message: "broker TLS transport failed"}
	}
	return btlDecodeResponse(raw)
}

// BrokerTLSRequestHandler is the transport-independent broker engine seam.
type BrokerTLSRequestHandler interface {
	HandleRequest(request map[string]any) (map[string]any, error)
}

// BrokerTLSServerInit configures NewBrokerTLSServer.
type BrokerTLSServerInit struct {
	CertFile        any
	KeyFile         any
	ClientCAFile    any
	MaxRequestBytes any
	RequestTimeout  any
	MaxConnections  any
	Revocation      any
}

// BrokerTLSServer is a TLS 1.3 mutual-auth broker listener.
type BrokerTLSServer struct {
	handler         BrokerTLSRequestHandler
	host            string
	port            int
	tlsConfig       *tls.Config
	maxRequestBytes int
	requestTimeout  time.Duration
	maxConnections  int
	revocation      WitnessRevocationChecker

	mu         sync.Mutex
	engineMu   sync.Mutex
	listener   net.Listener
	actualPort *int
	stopping   bool
	slots      int
	conns      map[net.Conn]struct{}
	wg         sync.WaitGroup
	acceptDone chan struct{}
}

// NewBrokerTLSServer validates configuration and loads TLS material.
func NewBrokerTLSServer(engine any, host any, port any, init BrokerTLSServerInit) (*BrokerTLSServer, error) {
	handler, ok := engine.(BrokerTLSRequestHandler)
	if !ok || engine == nil || csIsNilValue(engine) {
		return nil, &BrokerPolicyError{Message: "engine must be a BrokerEngine"}
	}
	hostValue, err := btlRequireExactStr(host, "host")
	if err != nil {
		return nil, err
	}
	portValue, err := btlRequirePort(port, "port", true)
	if err != nil {
		return nil, err
	}
	certPath, err := btlRequirePath(init.CertFile, "certfile")
	if err != nil {
		return nil, err
	}
	keyPath, err := btlRequirePrivateKeyPath(init.KeyFile, "keyfile")
	if err != nil {
		return nil, err
	}
	clientCAPath, err := btlRequirePath(init.ClientCAFile, "client_ca_file")
	if err != nil {
		return nil, err
	}
	maxRequestValue := init.MaxRequestBytes
	if maxRequestValue == nil {
		maxRequestValue = BrokerTLSMaxRequestBytes
	}
	maxRequestBytes, err := btlRequireIntBound(maxRequestValue, "max_request_bytes", 1, BrokerTLSMaxRequestBytes)
	if err != nil {
		return nil, err
	}
	timeoutValue := init.RequestTimeout
	if timeoutValue == nil {
		timeoutValue = 5.0
	}
	requestTimeout, err := btlRequireTimeout(timeoutValue, "request_timeout")
	if err != nil {
		return nil, err
	}
	maxConnectionsValue := init.MaxConnections
	if maxConnectionsValue == nil {
		maxConnectionsValue = 16
	}
	maxConnections, err := btlRequireIntBound(maxConnectionsValue, "max_connections", 1, 128)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	clientCAPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(clientCAPEM) {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	if err := AssertCertKeyMatch(certPEM, keyPEM); err != nil {
		return nil, btlConfigErr("TLS server configuration failed")
	}
	revocation, err := btlResolveRevocation(init.Revocation, clientCAPath, "TLS server revocation configuration failed")
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		ClientCAs:              pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	return &BrokerTLSServer{
		handler:         handler,
		host:            hostValue,
		port:            portValue,
		tlsConfig:       tlsConfig,
		maxRequestBytes: maxRequestBytes,
		requestTimeout:  time.Duration(requestTimeout * float64(time.Second)),
		maxConnections:  maxConnections,
		revocation:      revocation,
		conns:           map[net.Conn]struct{}{},
	}, nil
}

// Port returns the bound port, or an error when the server is not started.
func (s *BrokerTLSServer) Port() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.actualPort == nil {
		return 0, &BrokerError{Message: "broker TLS server is not started"}
	}
	return *s.actualPort, nil
}

func (s *BrokerTLSServer) readRequest(conn net.Conn, deadline time.Time) ([]byte, bool) {
	data := []byte{}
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

func (s *BrokerTLSServer) handle(raw net.Conn) {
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
	peerCommonName, ok := CommonNameFromDER(state.PeerCertificates[0].Raw)
	if !ok {
		return
	}
	data, ok := s.readRequest(tlsConn, deadline)
	if !ok {
		return
	}
	line := data
	if idx := bytes.IndexByte(line, 0x0a); idx >= 0 {
		line = line[:idx]
	}
	if len(line) == 0 || !utf8.Valid(line) {
		return
	}
	var probe any
	if err := json.Unmarshal(line, &probe); err != nil {
		return
	}
	if _, ok := probe.(map[string]any); !ok {
		return
	}
	request, err := core.Loads(string(line))
	if err != nil || request == nil {
		return
	}
	if !btlRequestCallerMatches(request, peerCommonName) {
		return
	}
	s.engineMu.Lock()
	response, err := s.handler.HandleRequest(request)
	s.engineMu.Unlock()
	if err != nil || response == nil {
		return
	}
	payload, err := core.CanonicalBytes(response)
	if err != nil {
		return
	}
	out := append(append([]byte(nil), payload...), 0x0a)
	if time.Until(deadline) <= 0 {
		return
	}
	_ = tlsConn.SetWriteDeadline(deadline)
	offset := 0
	for offset < len(out) {
		n, writeErr := tlsConn.Write(out[offset:])
		if writeErr != nil || n <= 0 {
			return
		}
		offset += n
	}
}

// Start begins listening on the configured address.
func (s *BrokerTLSServer) Start() error {
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		return &BrokerError{Message: "broker TLS server already started"}
	}
	address := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		s.mu.Unlock()
		return &BrokerError{Message: "broker TLS listener failed"}
	}
	actualPort := s.port
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		actualPort = tcpAddr.Port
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

func (s *BrokerTLSServer) acceptLoop(listener net.Listener, done chan struct{}) {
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
				s.mu.Lock()
				delete(s.conns, c)
				if s.slots > 0 {
					s.slots--
				}
				s.mu.Unlock()
				_ = c.Close()
				s.wg.Done()
			}()
			s.handle(c)
		}(conn)
	}
}

// Stop closes the listener and active connections; it is idempotent.
func (s *BrokerTLSServer) Stop() error {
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
