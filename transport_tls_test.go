// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

type btlTestHandler struct {
	mu    sync.Mutex
	calls int
	last  map[string]any
}

func (h *btlTestHandler) HandleRequest(request map[string]any) (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	h.last = request
	return map[string]any{
		"ok":      true,
		"error":   "",
		"payload": map[string]any{"ok": true},
	}, nil
}

func (h *btlTestHandler) Calls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

func btlPolicy(t *testing.T, mutate ...func(*TLSRevocationPolicyInit)) *TLSRevocationPolicy {
	t.Helper()
	return tlsPolicy(t, "crl-good.pem", mutate...)
}

func btlMakeServer(t *testing.T, handler BrokerTLSRequestHandler, mutate func(*BrokerTLSServerInit)) *BrokerTLSServer {
	t.Helper()
	init := BrokerTLSServerInit{
		CertFile:     wtsFixture("server.pem"),
		KeyFile:      wlKeyPath(t, "server.key"),
		ClientCAFile: wtsFixture("ca.pem"),
		Revocation:   btlPolicy(t),
	}
	if mutate != nil {
		mutate(&init)
	}
	server, err := NewBrokerTLSServer(handler, "127.0.0.1", 0, init)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	return server
}

func btlMakeTransport(t *testing.T, port int, mutate func(*BrokerTLSClientInit)) *BrokerTLSClientTransport {
	t.Helper()
	init := BrokerTLSClientInit{
		CAFile:     wtsFixture("ca.pem"),
		CertFile:   wtsFixture("client.pem"),
		KeyFile:    wlKeyPath(t, "client.key"),
		Revocation: btlPolicy(t),
	}
	if mutate != nil {
		mutate(&init)
	}
	transport, err := NewBrokerTLSClientTransport("127.0.0.1", port, init)
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	return transport
}

func btlRequest(callerID, body string) map[string]any {
	return map[string]any{
		"protocol": "bubble-production-broker-v1",
		"payload": map[string]any{
			"caller_id": callerID,
			"operation": "sign",
			"key_id":    "k1",
			"body":      map[string]any{"message_hex": fmt.Sprintf("%x", []byte(body))},
		},
	}
}

func btlClientPool(t *testing.T) *x509.CertPool {
	t.Helper()
	caPEM, err := os.ReadFile(wtsFixture("ca.pem"))
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("ca pool")
	}
	return pool
}

func btlServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(wtsFixture("server.pem"), wlKeyPath(t, "server.key"))
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	return cert
}

func btlClientCert(t *testing.T, certName, keyName string) tls.Certificate {
	t.Helper()
	if certName == "" {
		certName = "client.pem"
	}
	if keyName == "" {
		keyName = "client.key"
	}
	certPEM, err := os.ReadFile(wtsFixture(certName))
	if err != nil {
		t.Fatalf("read cert %s: %v", certName, err)
	}
	keyPEM, err := os.ReadFile(wlKeyPath(t, keyName))
	if err != nil {
		t.Fatalf("read key %s: %v", keyName, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair %s/%s: %v", certName, keyName, err)
	}
	return cert
}

type btlRawOpts struct {
	clientCert   string
	clientKey    string
	timeout      time.Duration
	sendFalse    bool
	trickleEvery time.Duration
}

func btlRawTLS(t *testing.T, port int, payload []byte, opts btlRawOpts) []byte {
	t.Helper()
	timeout := opts.timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	config := &tls.Config{
		RootCAs:    btlClientPool(t),
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	}
	if opts.clientCert != "none" {
		config.Certificates = []tls.Certificate{btlClientCert(t, opts.clientCert, opts.clientKey)}
	}
	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(rawConn, config)
	if err := conn.Handshake(); err != nil {
		return nil
	}
	stop := make(chan struct{})
	if opts.trickleEvery > 0 {
		if len(payload) > 0 {
			_, _ = conn.Write(payload)
		}
		go func() {
			ticker := time.NewTicker(opts.trickleEvery)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					_, _ = conn.Write(payload)
				}
			}
		}()
	} else if !opts.sendFalse {
		_, _ = conn.Write(append(append([]byte(nil), payload...), 0x0a))
	}
	out := []byte{}
	buf := make([]byte, 4096)
	for {
		n, readErr := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if readErr != nil {
			break
		}
	}
	close(stop)
	_ = conn.Close()
	return out
}

func btlRawPlaintext(t *testing.T, port int, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write(append(append([]byte(nil), payload...), 0x0a))
	out := []byte{}
	buf := make([]byte, 4096)
	for {
		n, readErr := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if readErr != nil {
			break
		}
	}
	return out
}

func btlRespondingServer(t *testing.T, response []byte) int {
	t.Helper()
	config := &tls.Config{
		Certificates: []tls.Certificate{btlServerCert(t)},
		ClientCAs:    btlClientPool(t),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 4096)
				data := []byte{}
				for {
					n, err := c.Read(buf)
					if n > 0 {
						data = append(data, buf[:n]...)
						if bytes.IndexByte(data, 0x0a) >= 0 {
							break
						}
					}
					if err != nil {
						return
					}
				}
				if len(response) > 0 {
					_, _ = c.Write(response)
				}
			}(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func btlSilentServer(t *testing.T) int {
	t.Helper()
	config := &tls.Config{
		Certificates: []tls.Certificate{btlServerCert(t)},
		ClientCAs:    btlClientPool(t),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func btlExpectClientFailure(t *testing.T, err error, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected transport refusal", label)
	}
	var clientErr *BrokerTLSClientError
	if !errors.As(err, &clientErr) {
		t.Fatalf("%s: expected BrokerTLSClientError, got %T %v", label, err, err)
	}
}

func TestBrokerTLSRoundTrip(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if _, err := server.Port(); err == nil || !strings.Contains(err.Error(), "broker TLS server is not started") {
		t.Fatalf("expected not-started error, got %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	port, err := server.Port()
	if err != nil || port <= 0 {
		t.Fatalf("port: %d %v", port, err)
	}
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "broker TLS server already started") {
		t.Fatalf("expected already-started error, got %v", err)
	}
	transport := btlMakeTransport(t, port, nil)
	response, err := transport.Exchange(btlRequest("app-a", "hello"))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if response["ok"] != true || response["error"] != "" {
		t.Fatalf("unexpected response: %v", response)
	}
	if handler.Calls() != 1 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	if _, err := server.Port(); err == nil || !strings.Contains(err.Error(), "broker TLS server is not started") {
		t.Fatalf("expected not-started error after stop, got %v", err)
	}
}

func TestBrokerTLSRefusesPlaintextMissingAndUntrustedClientCert(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	payload, err := core.CanonicalBytes(btlRequest("app-a", "hello"))
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	answer := btlRawPlaintext(t, port, payload)
	if len(answer) != 0 && answer[0] != 0x15 {
		t.Fatalf("plaintext answer = %x", answer)
	}
	noCert := btlRawTLS(t, port, payload, btlRawOpts{clientCert: "none"})
	if len(noCert) != 0 {
		t.Fatalf("missing client cert answer = %x", noCert)
	}
	untrusted := btlRawTLS(t, port, payload, btlRawOpts{clientCert: "wrong-client.pem", clientKey: "wrong-client.key"})
	if len(untrusted) != 0 {
		t.Fatalf("untrusted client cert answer = %x", untrusted)
	}
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
	live, err := btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "probe"))
	if err != nil || live["ok"] != true {
		t.Fatalf("live exchange: %v %v", live, err)
	}
}

func TestBrokerTLSRefusesBadClientCertCNEKUDupAndExpiry(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	payload, _ := core.CanonicalBytes(btlRequest("app-a", "hello"))
	pairs := [][2]string{
		{"client-wrong-eku.pem", "client-wrong-eku.key"},
		{"client-expired.pem", "client-expired.key"},
		{"client-no-cn.pem", "client-no-cn.key"},
		{"client-dup-cn.pem", "client-dup-cn.key"},
		{"client-wrong-cn.pem", "client-wrong-cn.key"},
	}
	for _, pair := range pairs {
		transport := btlMakeTransport(t, port, func(init *BrokerTLSClientInit) {
			init.CertFile = wtsFixture(pair[0])
			init.KeyFile = wlKeyPath(t, pair[1])
		})
		_, err := transport.Exchange(btlRequest("app-a", "hello"))
		btlExpectClientFailure(t, err, pair[0])
		raw := btlRawTLS(t, port, payload, btlRawOpts{clientCert: pair[0], clientKey: pair[1]})
		if len(raw) != 0 {
			t.Fatalf("%s: raw answer = %x", pair[0], raw)
		}
	}
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
	live, err := btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "probe"))
	if err != nil || live["ok"] != true {
		t.Fatalf("live exchange: %v %v", live, err)
	}
}

func TestBrokerTLSCallerMustMatchPeerCommonName(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	payload, _ := core.CanonicalBytes(btlRequest("app-a", "hello"))
	raw := btlRawTLS(t, port, payload, btlRawOpts{clientCert: "client-wrong-cn.pem", clientKey: "client-wrong-cn.key"})
	if len(raw) != 0 {
		t.Fatalf("wrong CN answer = %x", raw)
	}
	spoofed, _ := core.CanonicalBytes(btlRequest("app-b", "hello"))
	answer := btlRawTLS(t, port, spoofed, btlRawOpts{})
	if len(answer) != 0 {
		t.Fatalf("spoofed caller answer = %x", answer)
	}
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
	live, err := btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "probe"))
	if err != nil || live["ok"] != true {
		t.Fatalf("live exchange: %v %v", live, err)
	}
}

func TestBrokerTLSRefusesMalformedAndOversizedRequests(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
		init.MaxRequestBytes = 256
	})
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	cases := []string{
		"not json",
		"[]",
		`{"payload":"not-an-object"}`,
		`{"payload":{}}`,
		`{"payload":{"caller_id":""}}`,
		`{"payload":{"caller_id":5}}`,
		`{"unrelated":true}`,
	}
	for _, bad := range cases {
		answer := btlRawTLS(t, port, []byte(bad), btlRawOpts{})
		label := bad
		if len(label) > 60 {
			label = label[:60]
		}
		if len(answer) != 0 {
			t.Fatalf("%s: answer = %x", label, answer)
		}
	}
	big := btlRequest("app-a", strings.Repeat("a", 400))
	canonical, err := core.CanonicalBytes(big)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if len(canonical) <= 256 {
		t.Fatalf("valid request not oversized: %d", len(canonical))
	}
	if answer := btlRawTLS(t, port, canonical, btlRawOpts{}); len(answer) != 0 {
		t.Fatalf("oversized answer = %x", answer)
	}
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
}

func TestBrokerTLSRefusesRevokedServerAndClientCertificates(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	port, _ := server.Port()
	revokedServer := btlMakeTransport(t, port, func(init *BrokerTLSClientInit) {
		init.Revocation = btlPolicy(t, func(p *TLSRevocationPolicyInit) { p.CRLFile = wtsFixture("crl-revoked.pem") })
	})
	_, err := revokedServer.Exchange(btlRequest("app-a", "hello"))
	btlExpectClientFailure(t, err, "revoked server")
	if err := server.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}

	second := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
		init.Revocation = btlPolicy(t, func(p *TLSRevocationPolicyInit) { p.CRLFile = wtsFixture("crl-revoked-client.pem") })
	})
	if err := second.Start(); err != nil {
		t.Fatalf("second start: %v", err)
	}
	defer second.Stop()
	secondPort, _ := second.Port()
	client := btlMakeTransport(t, secondPort, nil)
	_, err = client.Exchange(btlRequest("app-a", "hello"))
	btlExpectClientFailure(t, err, "revoked client")
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
}

func TestBrokerTLSRefusesBadPeerCertificatesAndTLS12(t *testing.T) {
	handler := &btlTestHandler{}
	pairs := [][2]string{
		{"server-wrong-san.pem", "server-wrong-san.key"},
		{"server-wrong-eku.pem", "server-wrong-eku.key"},
		{"server-expired.pem", "server-expired.key"},
	}
	for _, pair := range pairs {
		server := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
			init.CertFile = wtsFixture(pair[0])
			init.KeyFile = wlKeyPath(t, pair[1])
		})
		if err := server.Start(); err != nil {
			t.Fatalf("%s start: %v", pair[0], err)
		}
		port, _ := server.Port()
		_, err := btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "hello"))
		btlExpectClientFailure(t, err, pair[0])
		if err := server.Stop(); err != nil {
			t.Fatalf("%s stop: %v", pair[0], err)
		}
	}

	config := &tls.Config{
		Certificates: []tls.Certificate{btlServerCert(t)},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatalf("tls12 listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	handshakeErrs := make(chan error, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tlsConn, ok := c.(*tls.Conn); ok {
					hsErr := tlsConn.Handshake()
					select {
					case handshakeErrs <- hsErr:
					default:
					}
				}
			}(conn)
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	_, err = btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "hello"))
	btlExpectClientFailure(t, err, "tls12 server")
	select {
	case hsErr := <-handshakeErrs:
		if hsErr == nil {
			t.Fatal("tls12 server handshake succeeded: client did not enforce TLS 1.3")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tls12 server did not report its handshake result")
	}
	if handler.Calls() != 0 {
		t.Fatalf("handler calls = %d", handler.Calls())
	}
}

func TestBrokerTLSRefusesBadResponseShapes(t *testing.T) {
	cases := []struct {
		response []byte
		want     string
	}{
		{[]byte("not json\n"), "broker response is not JSON"},
		{[]byte("[1,2]\n"), "broker response is not an object"},
		{[]byte(""), "broker returned no response"},
		{[]byte(strings.Repeat("a", BrokerTLSMaxResponseBytes+1)), "broker response is too large"},
	}
	for _, c := range cases {
		port := btlRespondingServer(t, c.response)
		transport := btlMakeTransport(t, port, nil)
		_, err := transport.Exchange(map[string]any{"x": 1})
		if err == nil {
			t.Fatalf("%s: expected error", c.want)
		}
		var authErr *BrokerTLSAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("%s: expected BrokerTLSAuthError, got %T %v", c.want, err, err)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("error %q does not contain %q", err.Error(), c.want)
		}
	}
}

func TestBrokerTLSExchangeEnforcesDeadlineAgainstTrickledBytes(t *testing.T) {
	config := &tls.Config{
		Certificates: []tls.Certificate{btlServerCert(t)},
		ClientCAs:    btlClientPool(t),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				sent := 0
				_, _ = c.Write([]byte("x"))
				for sent < 30 {
					time.Sleep(50 * time.Millisecond)
					if _, err := c.Write([]byte("x")); err != nil {
						return
					}
					sent++
				}
			}(conn)
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	cfg := TLSClientChannelConfig{
		Host:             "127.0.0.1",
		Port:             port,
		ServerName:       "127.0.0.1",
		CAFile:           wtsFixture("ca.pem"),
		CertFile:         wtsFixture("client.pem"),
		KeyFile:          wlKeyPath(t, "client.key"),
		Timeout:          0.5,
		MaxResponseBytes: 4096,
		StopAtNewline:    true,
	}
	started := time.Now()
	_, err = TLSExchange(cfg, []byte("x"), btlPolicy(t))
	if err == nil {
		t.Fatal("expected deadline failure")
	}
	var channelErr *TLSChannelError
	if !errors.As(err, &channelErr) {
		t.Fatalf("expected TLSChannelError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 1200*time.Millisecond {
		t.Fatalf("deadline not enforced: %s", elapsed)
	}
}

func TestBrokerTLSClientAndServerEnforceDeadlines(t *testing.T) {
	silentPort := btlSilentServer(t)
	client := btlMakeTransport(t, silentPort, func(init *BrokerTLSClientInit) { init.Timeout = 0.6 })
	started := time.Now()
	_, err := client.Exchange(btlRequest("app-a", "hello"))
	if err == nil || !strings.Contains(err.Error(), "broker TLS transport failed") {
		t.Fatalf("expected transport failure, got %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 5*time.Second {
		t.Fatalf("client deadline not enforced: %s", elapsed)
	}

	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
		init.RequestTimeout = 0.5
	})
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	started = time.Now()
	raw := btlRawTLS(t, port, nil, btlRawOpts{sendFalse: true, timeout: 5 * time.Second})
	if elapsed := time.Since(started); elapsed >= 4*time.Second {
		t.Fatalf("server request deadline not enforced: %s", elapsed)
	}
	if len(raw) != 0 {
		t.Fatalf("idle answer = %x", raw)
	}
	started = time.Now()
	trickled := btlRawTLS(t, port, []byte("x"), btlRawOpts{trickleEvery: 50 * time.Millisecond, timeout: 2500 * time.Millisecond})
	if len(trickled) != 0 {
		t.Fatalf("trickled answer = %x", trickled)
	}
	if elapsed := time.Since(started); elapsed >= 1500*time.Millisecond {
		t.Fatalf("trickled bytes extended the deadline: %s", elapsed)
	}
}

func TestBrokerTLSHostileConfigurationRefused(t *testing.T) {
	dir := t.TempDir()
	baseClient := func() BrokerTLSClientInit {
		return BrokerTLSClientInit{
			CAFile:     wtsFixture("ca.pem"),
			CertFile:   wtsFixture("client.pem"),
			KeyFile:    wlKeyPath(t, "client.key"),
			Revocation: btlPolicy(t),
		}
	}
	clientError := func(host any, port any, mutate func(*BrokerTLSClientInit), want string) {
		t.Helper()
		init := baseClient()
		if mutate != nil {
			mutate(&init)
		}
		_, err := NewBrokerTLSClientTransport(host, port, init)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var cfgErr *BrokerTLSConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected BrokerTLSConfigError, got %T", err)
		}
	}
	clientError("bad\thost", 443, nil, "host must be a bounded string without control characters")
	clientError("127.0.0.1", 0, nil, "port is out of range")
	clientError("127.0.0.1", "443", nil, "port must be an integer")
	clientError("127.0.0.1", 70000, nil, "port is out of range")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.ServerName = " bad" }, "server_name must be a bounded string")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.CAFile = wtsFixture("missing.pem") }, "ca_file must name an existing file")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.CertFile = wtsFixture("missing.pem") }, "certfile must name an existing file")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.KeyFile = wtsFixture("missing.pem") }, "keyfile must name an existing file")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.Timeout = 0 }, "timeout must be a positive finite number")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.Revocation = map[string]any{} }, "TLS client revocation configuration failed")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.Revocation = nil }, "TLS client revocation configuration failed")
	clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.KeyFile = wlKeyPath(t, "server.key") }, "TLS client configuration failed")

	handler := &btlTestHandler{}
	baseServer := func() BrokerTLSServerInit {
		return BrokerTLSServerInit{
			CertFile:     wtsFixture("server.pem"),
			KeyFile:      wlKeyPath(t, "server.key"),
			ClientCAFile: wtsFixture("ca.pem"),
			Revocation:   btlPolicy(t),
		}
	}
	serverError := func(engine any, host any, port any, mutate func(*BrokerTLSServerInit), want string) {
		t.Helper()
		init := baseServer()
		if mutate != nil {
			mutate(&init)
		}
		_, err := NewBrokerTLSServer(engine, host, port, init)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var cfgErr *BrokerTLSConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected BrokerTLSConfigError, got %T", err)
		}
	}
	policyError := func(engine any, want string) {
		t.Helper()
		_, err := NewBrokerTLSServer(engine, "127.0.0.1", 0, baseServer())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var policyErr *BrokerPolicyError
		if !errors.As(err, &policyErr) {
			t.Fatalf("expected BrokerPolicyError, got %T", err)
		}
	}
	policyError(map[string]any{}, "engine must be a BrokerEngine")
	policyError(nil, "engine must be a BrokerEngine")
	serverError(handler, "bad	host", 0, nil, "host must be a bounded string without control characters")
	serverError(handler, "127.0.0.1", -1, nil, "port is out of range")
	serverError(handler, "127.0.0.1", 70000, nil, "port is out of range")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.CertFile = wtsFixture("missing.pem") }, "certfile must name an existing file")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.KeyFile = wtsFixture("missing.pem") }, "keyfile must name an existing file")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.ClientCAFile = wtsFixture("missing.pem") }, "client_ca_file must name an existing file")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.MaxRequestBytes = 0 }, "max_request_bytes is out of range")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.MaxRequestBytes = BrokerTLSMaxRequestBytes + 1 }, "max_request_bytes is out of range")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.RequestTimeout = 0 }, "request_timeout must be a positive finite number")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.MaxConnections = 0 }, "max_connections is out of range")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.MaxConnections = 129 }, "max_connections is out of range")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.Revocation = map[string]any{} }, "TLS server revocation configuration failed")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.Revocation = nil }, "TLS server revocation configuration failed")
	serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.KeyFile = wlKeyPath(t, "client.key") }, "TLS server configuration failed")

	if runtime.GOOS != "windows" {
		looseKey := filepath.Join(dir, "loose-server.key")
		data, err := os.ReadFile(wtsFixture("server.key"))
		if err != nil {
			t.Fatalf("read key: %v", err)
		}
		if err := os.WriteFile(looseKey, data, 0o644); err != nil {
			t.Fatalf("write loose key: %v", err)
		}
		_ = os.Chmod(looseKey, 0o644)
		serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.KeyFile = looseKey }, "keyfile must be owner-only")
		clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.KeyFile = looseKey }, "keyfile must be owner-only")
		caLink := filepath.Join(dir, "ca-link.pem")
		if trySymlink(wtsFixture("ca.pem"), caLink) {
			clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.CAFile = caLink }, "ca_file must name an existing file")
		}
		keyLink := filepath.Join(dir, "key-link.pem")
		if trySymlink(wlKeyPath(t, "client.key"), keyLink) {
			clientError("127.0.0.1", 443, func(i *BrokerTLSClientInit) { i.KeyFile = keyLink }, "keyfile must name an existing file")
		}
		certLink := filepath.Join(dir, "cert-link.pem")
		if trySymlink(wtsFixture("server.pem"), certLink) {
			serverError(handler, "127.0.0.1", 0, func(i *BrokerTLSServerInit) { i.CertFile = certLink }, "certfile must name an existing file")
		}
	}
}

func TestBrokerTLSReleasesConnectionSlots(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
		init.MaxConnections = 1
		init.RequestTimeout = 0.3
	})
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	valid, _ := core.CanonicalBytes(btlRequest("app-a", "hello"))
	ok := btlRawTLS(t, port, valid, btlRawOpts{timeout: 4 * time.Second})
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(ok), &parsed); err != nil || parsed["ok"] != true {
		t.Fatalf("valid raw exchange: %q %v", ok, err)
	}
	bad := btlRawTLS(t, port, []byte("not json"), btlRawOpts{timeout: 3 * time.Second})
	if len(bad) != 0 {
		t.Fatalf("bad answer = %x", bad)
	}
	idle := btlRawTLS(t, port, nil, btlRawOpts{sendFalse: true, timeout: 2 * time.Second})
	if len(idle) != 0 {
		t.Fatalf("idle answer = %x", idle)
	}
	response, err := btlMakeTransport(t, port, nil).Exchange(btlRequest("app-a", "slot-release"))
	if err != nil || response["ok"] != true {
		t.Fatalf("live exchange after slot release: %v %v", response, err)
	}
}

func TestBrokerTLSRefusedConnectionsHoldSlots(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, func(init *BrokerTLSServerInit) {
		init.MaxConnections = 1
		init.RequestTimeout = 5.0
	})
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	var sockets []net.Conn
	connectRaw := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("raw connect: %v", err)
		}
		sockets = append(sockets, conn)
		return conn
	}
	waitClosed := func(conn net.Conn) bool {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 1)
		_, err := conn.Read(buf)
		if err == nil {
			return false
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return false
		}
		return true
	}
	defer func() {
		for _, conn := range sockets {
			_ = conn.Close()
		}
	}()
	first := connectRaw()
	time.Sleep(50 * time.Millisecond)
	if waitClosed(first) {
		t.Fatal("first connection should remain open and hold the slot")
	}
	second := connectRaw()
	time.Sleep(50 * time.Millisecond)
	if !waitClosed(second) {
		t.Fatal("second connection should be refused")
	}
	third := connectRaw()
	time.Sleep(50 * time.Millisecond)
	if !waitClosed(third) {
		t.Fatal("third connection should be refused")
	}
}

func TestBrokerTLSServerPinsTLS13AndDisablesSessionTickets(t *testing.T) {
	handler := &btlTestHandler{}
	server := btlMakeServer(t, handler, nil)
	if !server.tlsConfig.SessionTicketsDisabled {
		t.Fatal("session tickets should be disabled")
	}
	if server.tlsConfig.MinVersion != tls.VersionTLS13 || server.tlsConfig.MaxVersion != tls.VersionTLS13 {
		t.Fatal("server should pin TLS 1.3")
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	port, _ := server.Port()
	cache := tls.NewLRUClientSessionCache(8)
	connect := func() (uint16, bool) {
		t.Helper()
		config := &tls.Config{
			RootCAs:            btlClientPool(t),
			Certificates:       []tls.Certificate{btlClientCert(t, "", "")},
			ServerName:         "127.0.0.1",
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			ClientSessionCache: cache,
		}
		rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
		conn := tls.Client(rawConn, config)
		if err := conn.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		state := conn.ConnectionState()
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		_ = conn.Close()
		return state.Version, state.DidResume
	}
	version, resumed := connect()
	if version != tls.VersionTLS13 || resumed {
		t.Fatalf("first connection: version=%x resumed=%v", version, resumed)
	}
	version, resumed = connect()
	if version != tls.VersionTLS13 || resumed {
		t.Fatalf("second connection: version=%x resumed=%v", version, resumed)
	}
}

func TestTLSChannelConfigAndHelpers(t *testing.T) {
	ca, server, client := tlsFixtureDER(t, "ca.pem"), tlsFixtureDER(t, "server.pem"), tlsFixtureDER(t, "client.pem")
	_ = ca
	_ = server
	key := tlsFixtureDER(t, "client.key")
	if err := AssertCertKeyMatch(client, key); err != nil {
		t.Fatalf("matching key rejected: %v", err)
	}
	serverKey := tlsFixtureDER(t, "server.key")
	err := AssertCertKeyMatch(client, serverKey)
	if err == nil || !strings.Contains(err.Error(), "private key does not match certificate") {
		t.Fatalf("mismatched key error: %v", err)
	}
	policy := btlPolicy(t)
	if _, err := TLSExchange(TLSClientChannelConfig{
		Host: "127.0.0.1", Port: 1, ServerName: "127.0.0.1",
		CAFile: wtsFixture("missing.pem"), CertFile: wtsFixture("client.pem"),
		KeyFile: wlKeyPath(t, "client.key"), Timeout: 1, MaxResponseBytes: 1024, StopAtNewline: true,
	}, []byte("x"), policy); err == nil || !strings.Contains(err.Error(), "TLS client configuration failed") {
		t.Fatalf("missing ca error: %v", err)
	}
	if _, err := TLSExchange(TLSClientChannelConfig{
		Host: "127.0.0.1", Port: 1, ServerName: "127.0.0.1",
		CAFile: wtsFixture("ca.pem"), CertFile: wtsFixture("client.pem"),
		KeyFile: wlKeyPath(t, "client.key"), Timeout: 1, MaxResponseBytes: 1024, StopAtNewline: true,
	}, []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "TLS client configuration failed") {
		t.Fatalf("nil revocation error: %v", err)
	}
}

func tlsPEMFixtureDER(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(wtsFixture(name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	der, ok := tlsPEMToDER(data, "CERTIFICATE")
	if !ok {
		t.Fatalf("decode pem %s", name)
	}
	return der
}

func TestTLSCommonNameFromDER(t *testing.T) {
	cases := []struct {
		fixture string
		pem     bool
		want    string
		ok      bool
	}{
		{"server.der", false, "broker.test", true},
		{"client.der", false, "app-a", true},
		{"client-wrong-cn.pem", true, "app-b", true},
		{"client-no-cn.pem", true, "", false},
		{"client-dup-cn.pem", true, "", false},
	}
	for _, c := range cases {
		var der []byte
		if c.pem {
			der = tlsPEMFixtureDER(t, c.fixture)
		} else {
			der = tlsFixtureDER(t, c.fixture)
		}
		name, ok := CommonNameFromDER(der)
		if ok != c.ok || name != c.want {
			t.Fatalf("%s: got (%q,%v), want (%q,%v)", c.fixture, name, ok, c.want, c.ok)
		}
	}
	if name, ok := CommonNameFromDER([]byte{1, 2, 3}); ok || name != "" {
		t.Fatalf("malformed DER accepted: %q", name)
	}
}
