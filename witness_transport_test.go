// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	wtsD1 = "1111111111111111111111111111111111111111111111111111111111111111"
	wtsD2 = "2222222222222222222222222222222222222222222222222222222222222222"
)

func wtsFixture(name string) string {
	abs, _ := filepath.Abs(filepath.Join("test", "fixtures", "tls", name))
	return abs
}

func wtsWitnessKeypair(t *testing.T) *HybridKeyPair {
	t.Helper()
	fx := loadCoreVectors(t)
	return opsKeypair(t, fx)
}

func wtsGrants() map[string][]string {
	return map[string][]string{
		"app-a": {"broker-audit", "stream-" + strings.Repeat("a", 40), "other-stream"},
	}
}

type wtsRunning struct {
	server *WitnessTLSServer
	port   int
	public *HybridPublicKey
	stop   func()
}

func wtsStart(t *testing.T, dir string, mutate func(*WitnessTLSServerInit)) *wtsRunning {
	t.Helper()
	kp := wtsWitnessKeypair(t)
	witness, err := NewWitness(kp, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	init := WitnessTLSServerInit{
		CertFile:       wtsFixture("server.pem"),
		KeyFile:        wlKeyPath(t, "server.key"),
		ClientCAFile:   wtsFixture("ca.pem"),
		AllowedCallers: []string{"app-a"},
		StreamGrants:   wtsGrants(),
		Revocation:     wlTestRevocation{},
		RequestTimeout: 5.0,
		MaxConnections: 16,
	}
	if mutate != nil {
		mutate(&init)
	}
	server, err := NewWitnessTLSServer(witness, "127.0.0.1", 0, init)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	port, err := server.Port()
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	running := &wtsRunning{server: server, port: port, public: witness.Public()}
	running.stop = func() { _ = server.Stop() }
	t.Cleanup(running.stop)
	return running
}

func wtsClient(t *testing.T, port int, public *HybridPublicKey, mutate func(*WitnessClientInit)) *WitnessClient {
	t.Helper()
	init := WitnessClientInit{
		CAFile:       wtsFixture("ca.pem"),
		CertFile:     wtsFixture("client.pem"),
		KeyFile:      wlKeyPath(t, "client.key"),
		AnchorPublic: public,
		CallerID:     "app-a",
		Revocation:   wlTestRevocation{},
	}
	if mutate != nil {
		mutate(&init)
	}
	client, err := NewWitnessClient("127.0.0.1", port, init)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	return client
}

func wtsRawRequest(op string, overrides map[string]any) map[string]any {
	request := map[string]any{
		"schema":    WitnessRPCSchema,
		"operation": op,
		"caller_id": "app-a",
		"stream_id": "broker-audit",
	}
	if overrides != nil {
		for key, value := range overrides {
			if value == nil {
				delete(request, key)
			} else {
				request[key] = value
			}
		}
	}
	if op == "anchor" {
		if _, ok := request["sequence"]; !ok {
			request["sequence"] = 1
		}
		if _, ok := request["digest"]; !ok {
			request["digest"] = wtsD1
		}
	}
	return request
}

func wtsCanonicalBytes(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := core.CanonicalBytes(value)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	return encoded
}

type wtsAttempt struct {
	ClientCert string
	ClientKey  string
	NoCert     bool
	ServerName string
	Timeout    time.Duration
	TrickleMs  int
	NoSend     bool
	Terminate  bool
}

func wtsRawTLS(t *testing.T, port int, payload []byte, opts wtsAttempt) []byte {
	t.Helper()
	caPEM, err := os.ReadFile(wtsFixture("ca.pem"))
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	if opts.ServerName != "" {
		config.ServerName = opts.ServerName
	} else {
		config.ServerName = "127.0.0.1"
	}
	if !opts.NoCert {
		certFile := opts.ClientCert
		if certFile == "" {
			certFile = "client.pem"
		}
		keyName := "client.key"
		if opts.ClientKey != "" {
			keyName = opts.ClientKey
		}
		cert, err := tls.LoadX509KeyPair(wtsFixture(certFile), wlKeyPath(t, keyName))
		if err != nil {
			t.Fatalf("client keypair: %v", err)
		}
		config.Certificates = []tls.Certificate{cert}
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 4 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		return nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(rawConn, config)
	if err := conn.Handshake(); err != nil {
		return nil
	}
	if opts.ServerName == "" && opts.ClientCert == "" {
		// connection verified by IP SAN
	}
	if !opts.NoSend {
		wire := payload
		if !opts.Terminate && (len(wire) == 0 || wire[len(wire)-1] != 0x0a) {
			wire = append(append([]byte(nil), wire...), 0x0a)
		}
		if opts.TrickleMs > 0 {
			for _, b := range wire {
				if _, err := conn.Write([]byte{b}); err != nil {
					break
				}
				time.Sleep(time.Duration(opts.TrickleMs) * time.Millisecond)
			}
		} else {
			_, _ = conn.Write(wire)
		}
	}
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return out
}

type wtsOneshotOpts struct {
	CertFile    string
	KeyFile     string
	MinVersion  uint16
	MaxVersion  uint16
	Silent      bool
	RequireCert bool
	KeepAlive   time.Duration
}

func wtsOneshot(t *testing.T, response []byte, options wtsOneshotOpts) (int, func()) {
	t.Helper()
	certFile := options.CertFile
	if certFile == "" {
		certFile = "server.pem"
	}
	keyName := options.KeyFile
	if keyName == "" {
		keyName = "server.key"
	}
	cert, err := tls.LoadX509KeyPair(wtsFixture(certFile), wlKeyPath(t, keyName))
	if err != nil {
		t.Fatalf("oneshot keypair: %v", err)
	}
	caPEM, err := os.ReadFile(wtsFixture("ca.pem"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	minVersion := options.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS13
	}
	maxVersion := options.MaxVersion
	if maxVersion == 0 {
		maxVersion = tls.VersionTLS13
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("oneshot listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	done := make(chan struct{})
	var activeMu chan struct{} = make(chan struct{}, 1)
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		activeMu <- struct{}{}
		conn := tls.Server(raw, config)
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.Handshake(); err != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, readErr := conn.Read(buf)
			if n > 0 && bytes.IndexByte(buf[:n], 0x0a) >= 0 {
				break
			}
			if readErr != nil {
				break
			}
		}
		if options.Silent {
			time.Sleep(6 * time.Second)
			return
		}
		if len(response) > 0 {
			_, _ = conn.Write(response)
		}
		if options.KeepAlive > 0 {
			time.Sleep(options.KeepAlive)
		}
		_ = conn.Close()
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = listener.Close()
		select {
		case <-activeMu:
		default:
		}
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Cleanup(stop)
	return port, stop
}

func TestWitnessTransportRoundTrip(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	client := wtsClient(t, running.port, running.public, nil)
	if receipt, err := client.Checkpoint("broker-audit"); err != nil || receipt != nil {
		t.Fatalf("checkpoint before anchor: %v %v", receipt, err)
	}
	receipt, err := client.Anchor("broker-audit", 1, wtsD1)
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if receipt["digest"] != wtsD1 {
		t.Fatalf("digest mismatch")
	}
	if !VerifyReceipt(receipt, running.public) {
		t.Fatalf("receipt invalid")
	}
	head, err := client.Checkpoint("broker-audit")
	if err != nil || mustInt(t, head["sequence"]) != 1 || head["digest"] != wtsD1 {
		t.Fatalf("checkpoint: %v %v", head, err)
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	stored, err := store.Head("broker-audit")
	if err != nil {
		t.Fatalf("store head: %v", err)
	}
	assertCanonEqual(t, stored["receipt"], receipt)
	named := wtsClient(t, running.port, running.public, func(init *WitnessClientInit) {
		init.ServerName = "broker.test"
	})
	if head, err := named.Checkpoint("broker-audit"); err != nil || mustInt(t, head["sequence"]) != 1 {
		t.Fatalf("named checkpoint: %v %v", head, err)
	}
}

func TestWitnessTransportClientAsAuditAnchor(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	client := wtsClient(t, running.port, running.public, nil)
	auditKP, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	audit, err := NewAuditLog(filepath.Join(dir, "audit.jsonl"), auditKP, AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return client.Anchor(streamID, sequence, digest)
		},
		AnchorPublic: running.public,
		Clock:        func() int64 { return 1700000000 },
	})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if _, err := audit.Append(AuditEntry{
		RecordType: "sign", Caller: "app-a", Operation: "health", KeyID: "k1",
		Algorithm: "bubble-production-hybrid-v1", RequestDigest: strings.Repeat("ab", 32), Outcome: "authorized",
	}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if records, err := audit.Verify(); err != nil || len(records) != 1 {
		t.Fatalf("verify: %d %v", len(records), err)
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	head, err := store.Head("broker-audit")
	if err != nil || mustInt(t, head["sequence"]) != 1 {
		t.Fatalf("store head: %v %v", head, err)
	}
}

func TestWitnessTransportServerRefusesPlaintext(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	payload := append(wtsCanonicalBytes(t, wtsRawRequest("anchor", nil)), 0x0a)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(running.port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write(payload)
	answer, _ := io.ReadAll(conn)
	_ = conn.Close()
	if len(answer) > 0 && answer[0] != 0x15 {
		t.Fatalf("expected empty or TLS alert, got %x", answer[:1])
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if head, err := store.Head("broker-audit"); err != nil || head != nil {
		t.Fatalf("head should be absent: %v %v", head, err)
	}
}

func TestWitnessTransportServerRequiresTrustedClientCert(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	payload := wtsCanonicalBytes(t, wtsRawRequest("anchor", nil))
	noCert := wtsRawTLS(t, running.port, payload, wtsAttempt{NoCert: true})
	if len(noCert) != 0 {
		t.Fatalf("unexpected answer without cert: %q", noCert)
	}
	untrusted := wtsRawTLS(t, running.port, payload, wtsAttempt{ClientCert: "wrong-client.pem", ClientKey: "wrong-client.key"})
	if len(untrusted) != 0 {
		t.Fatalf("unexpected answer with untrusted cert: %q", untrusted)
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if head, err := store.Head("broker-audit"); err != nil || head != nil {
		t.Fatalf("head should be absent: %v %v", head, err)
	}
}

func TestWitnessTransportServerAllowlistAndCallerMismatch(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	payload := wtsCanonicalBytes(t, wtsRawRequest("anchor", map[string]any{"caller_id": "app-b"}))
	answer := wtsRawTLS(t, running.port, payload, wtsAttempt{ClientCert: "client-wrong-cn.pem", ClientKey: "client-wrong-cn.key"})
	if len(answer) != 0 {
		t.Fatalf("unexpected answer for non-allowlisted caller: %q", answer)
	}
	running.stop()
	second := wtsStart(t, dir, func(init *WitnessTLSServerInit) {
		init.AllowedCallers = []string{"app-a", "app-b"}
		init.StreamGrants = map[string][]string{
			"app-a": {"broker-audit"},
			"app-b": {"broker-audit"},
		}
	})
	client := wtsClient(t, second.port, second.public, func(init *WitnessClientInit) {
		init.CallerID = "app-b"
	})
	if _, err := client.Checkpoint("broker-audit"); err == nil {
		t.Fatalf("expected caller mismatch refusal")
	} else {
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T", err)
		}
	}
}

func TestWitnessTransportServerRefusesMalformedRequests(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	payloads := [][]byte{
		[]byte("not json"),
		wtsCanonicalBytes(t, []any{}),
		wtsCanonicalBytes(t, map[string]any{"schema": "wrong", "operation": "anchor", "caller_id": "app-a", "stream_id": "broker-audit", "sequence": 1, "digest": wtsD1}),
		wtsCanonicalBytes(t, wtsRawRequest("bogus", nil)),
		wtsCanonicalBytes(t, wtsRawRequest("anchor", map[string]any{"sequence": 0})),
		wtsCanonicalBytes(t, map[string]any{"schema": WitnessRPCSchema, "operation": "anchor", "caller_id": "app-a", "stream_id": "broker-audit", "sequence": true, "digest": wtsD1}),
		wtsCanonicalBytes(t, wtsRawRequest("anchor", map[string]any{"digest": "zz"})),
		wtsCanonicalBytes(t, map[string]any{"schema": WitnessRPCSchema, "operation": "anchor", "caller_id": "app-a", "stream_id": "broker-audit", "sequence": 1, "digest": wtsD1, "extra": 1}),
		wtsCanonicalBytes(t, map[string]any{"schema": WitnessRPCSchema, "operation": "checkpoint", "caller_id": "app-a"}),
		[]byte("{" + strings.Repeat(" ", 5000) + "}"),
	}
	for _, bad := range payloads {
		answer := wtsRawTLS(t, running.port, bad, wtsAttempt{})
		if len(answer) != 0 {
			t.Fatalf("malformed request got answer %q", answer)
		}
	}
	running.stop()
	small := wtsStart(t, dir, func(init *WitnessTLSServerInit) { init.MaxRequestBytes = 64 })
	longStream := "stream-" + strings.Repeat("a", 40)
	request := wtsCanonicalBytes(t, wtsRawRequest("anchor", map[string]any{"stream_id": longStream}))
	if len(request) <= 64 {
		t.Fatalf("request unexpectedly small")
	}
	if answer := wtsRawTLS(t, small.port, append(request, 0x0a), wtsAttempt{Terminate: true}); len(answer) != 0 {
		t.Fatalf("oversized request got answer: %q", answer)
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if head, err := store.Head(longStream); err != nil || head != nil {
		t.Fatalf("oversized request stored a head: %v %v", head, err)
	}
}

func TestWitnessTransportRejectsBadClientCertificates(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	pairs := [][2]string{
		{"client-wrong-eku.pem", "client-wrong-eku.key"},
		{"client-expired.pem", "client-expired.key"},
		{"client-no-cn.pem", "client-no-cn.key"},
		{"client-dup-cn.pem", "client-dup-cn.key"},
		{"client-wrong-cn.pem", "client-wrong-cn.key"},
	}
	for _, pair := range pairs {
		client := wtsClient(t, running.port, running.public, func(init *WitnessClientInit) {
			init.CertFile = wtsFixture(pair[0])
			init.KeyFile = wlKeyPath(t, pair[1])
		})
		if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil {
			t.Fatalf("%s should be refused", pair[0])
		} else {
			var clientErr *WitnessClientError
			if !errors.As(err, &clientErr) {
				t.Fatalf("%s: expected WitnessClientError, got %T", pair[0], err)
			}
		}
	}
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if head, err := store.Head("broker-audit"); err != nil || head != nil {
		t.Fatalf("head should be absent: %v %v", head, err)
	}
}

func TestWitnessTransportClientRejectsSubstitutedKeyAndUnboundReceipts(t *testing.T) {
	dir := t.TempDir()
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	receipt1, err := store.Anchor("broker-audit", 1, wtsD1)
	if err != nil {
		t.Fatalf("anchor1: %v", err)
	}
	receipt2, err := store.Anchor("broker-audit", 2, wtsD2)
	if err != nil {
		t.Fatalf("anchor2: %v", err)
	}
	receiptOther, err := store.Anchor("other-stream", 1, wtsD1)
	if err != nil {
		t.Fatalf("anchor other: %v", err)
	}
	reply := func(receipt map[string]any) []byte {
		data, _ := core.Dumps(map[string]any{"schema": WitnessRPCSchema, "ok": true, "receipt": receipt})
		return []byte(data + "\n")
	}
	port, _ := wtsOneshot(t, reply(receipt2), wtsOneshotOpts{})
	client := wtsClient(t, port, store.Public(), nil)
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness receipt does not bind request") {
		t.Fatalf("expected bind error, got %v", err)
	}
	port, _ = wtsOneshot(t, reply(receipt1), wtsOneshotOpts{})
	client = wtsClient(t, port, store.Public(), nil)
	if _, err := client.Anchor("broker-audit", 1, wtsD2); err == nil || !strings.Contains(err.Error(), "witness receipt does not bind request") {
		t.Fatalf("expected digest bind error, got %v", err)
	}
	port, _ = wtsOneshot(t, reply(receiptOther), wtsOneshotOpts{})
	client = wtsClient(t, port, store.Public(), nil)
	if _, err := client.Checkpoint("broker-audit"); err == nil || !strings.Contains(err.Error(), "witness receipt does not bind request") {
		t.Fatalf("expected stream bind error, got %v", err)
	}
	port, _ = wtsOneshot(t, reply(receipt1), wtsOneshotOpts{})
	substituted, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	client = wtsClient(t, port, substituted.Public(), nil)
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness receipt is invalid") {
		t.Fatalf("expected invalid receipt, got %v", err)
	}
}

func TestWitnessTransportClientRejectsBadReplyShapes(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"", "witness returned no response"},
		{"not json", "witness response is not JSON"},
		{"[1,2]", "witness response is not an object"},
		{`{"schema":"wrong","ok":true,"receipt":null}`, "witness response schema is invalid"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":"yes","receipt":null}`, "witness response outcome is invalid"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":true,"receipt":null,"extra":1}`, "witness response has an unexpected shape"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":true,"receipt":5}`, "witness receipt is not an object"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":false,"error":"x","extra":1}`, "witness response has an unexpected shape"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":false,"error":""}`, "witness error is invalid"},
		{`{"schema":"` + WitnessRPCSchema + `","ok":false,"error":"no"}`, "witness refused request"},
		{strings.Repeat("[", 2000), "witness response is not JSON"},
		{strings.Repeat("a", 32769), "witness response is too large"},
	}
	anchorPublic := wtsWitnessKeypair(t).Public()
	for _, c := range cases {
		port, _ := wtsOneshot(t, []byte(c.body), wtsOneshotOpts{})
		client := wtsClient(t, port, anchorPublic, nil)
		_, err := client.Anchor("broker-audit", 1, wtsD1)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("body %q: expected %q, got %v", c.body[:minInt(len(c.body), 60)], c.want, err)
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestWitnessTransportServerRefusesRollbackGapConflict(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	client := wtsClient(t, running.port, running.public, nil)
	if receipt, err := client.Anchor("broker-audit", 1, wtsD1); err != nil || mustInt(t, receipt["sequence"]) != 1 {
		t.Fatalf("anchor1: %v %v", receipt, err)
	}
	if _, err := client.Anchor("broker-audit", 3, wtsD2); err == nil || !strings.Contains(err.Error(), "witness refused request") {
		t.Fatalf("expected gap refusal, got %v", err)
	}
	if _, err := client.Anchor("broker-audit", 1, wtsD2); err == nil || !strings.Contains(err.Error(), "witness refused request") {
		t.Fatalf("expected rollback refusal, got %v", err)
	}
	if receipt, err := client.Anchor("broker-audit", 2, wtsD2); err != nil || mustInt(t, receipt["sequence"]) != 2 {
		t.Fatalf("anchor2: %v %v", receipt, err)
	}
}

func TestWitnessTransportServerPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	first := wtsStart(t, dir, nil)
	public := first.public
	if _, err := wtsClient(t, first.port, public, nil).Anchor("broker-audit", 1, wtsD1); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	first.stop()
	second := wtsStart(t, dir, nil)
	client := wtsClient(t, second.port, public, nil)
	head, err := client.Checkpoint("broker-audit")
	if err != nil || mustInt(t, head["sequence"]) != 1 || head["digest"] != wtsD1 {
		t.Fatalf("checkpoint: %v %v", head, err)
	}
	if receipt, err := client.Anchor("broker-audit", 2, wtsD2); err != nil || mustInt(t, receipt["sequence"]) != 2 {
		t.Fatalf("anchor2: %v %v", receipt, err)
	}
	second.stop()
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if head, err := store.Head("broker-audit"); err != nil || mustInt(t, head["sequence"]) != 2 {
		t.Fatalf("store head: %v %v", head, err)
	}
}

func TestWitnessTransportDeadlines(t *testing.T) {
	anchorPublic := wtsWitnessKeypair(t).Public()
	port, stop := wtsOneshot(t, nil, wtsOneshotOpts{Silent: true})
	client := wtsClient(t, port, anchorPublic, func(init *WitnessClientInit) {
		init.Timeout = 0.6
	})
	started := time.Now()
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness TLS transport failed") {
		t.Fatalf("expected transport timeout, got %v", err)
	}
	if time.Since(started) > 5*time.Second {
		t.Fatalf("client deadline too slow: %v", time.Since(started))
	}
	stop()

	dir := t.TempDir()
	running := wtsStart(t, dir, func(init *WitnessTLSServerInit) { init.RequestTimeout = 0.5 })
	started = time.Now()
	answer := wtsRawTLS(t, running.port, []byte("x"), wtsAttempt{Terminate: true, Timeout: 5 * time.Second})
	if len(answer) != 0 || time.Since(started) > 4*time.Second {
		t.Fatalf("server deadline failed: answer=%q elapsed=%v", answer, time.Since(started))
	}
	trickleStart := time.Now()
	trickled := wtsRawTLS(t, running.port, []byte("x"), wtsAttempt{Terminate: true, TrickleMs: 50, Timeout: 2500 * time.Millisecond})
	if len(trickled) != 0 || time.Since(trickleStart) > 1500*time.Millisecond {
		t.Fatalf("server trickle deadline failed: answer=%q elapsed=%v", trickled, time.Since(trickleStart))
	}
}

func TestWitnessTransportClientRejectsTLS12AndBadServerCerts(t *testing.T) {
	anchorPublic := wtsWitnessKeypair(t).Public()
	port, _ := wtsOneshot(t, nil, wtsOneshotOpts{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	if _, err := wtsClient(t, port, anchorPublic, nil).Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness TLS transport failed") {
		t.Fatalf("TLS 1.2 server should fail, got %v", err)
	}
	for _, pair := range [][2]string{
		{"server-wrong-san.pem", "server-wrong-san.key"},
		{"server-wrong-eku.pem", "server-wrong-eku.key"},
		{"server-expired.pem", "server-expired.key"},
	} {
		port, _ := wtsOneshot(t, nil, wtsOneshotOpts{CertFile: pair[0], KeyFile: pair[1]})
		if _, err := wtsClient(t, port, anchorPublic, nil).Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness TLS transport failed") {
			t.Fatalf("%s should fail, got %v", pair[0], err)
		}
	}
}

func TestWitnessTransportHostileConfiguration(t *testing.T) {
	dir := t.TempDir()
	kp := wtsWitnessKeypair(t)
	store, err := NewWitness(kp, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	clientBase := func() WitnessClientInit {
		return WitnessClientInit{
			CAFile: wtsFixture("ca.pem"), CertFile: wtsFixture("client.pem"),
			KeyFile: wlKeyPath(t, "client.key"), AnchorPublic: kp.Public(),
			CallerID: "app-a", Revocation: wlTestRevocation{},
		}
	}
	clientError := func(host any, port any, init WitnessClientInit, want string) {
		t.Helper()
		_, err := NewWitnessClient(host, port, init)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T", err)
		}
	}
	clientError("", 443, clientBase(), "host must be a bounded string without control characters")
	clientError("bad\thost", 443, clientBase(), "host must be a bounded string without control characters")
	clientError(" padded", 443, clientBase(), "host must be a bounded string without control characters")
	clientError(strings.Repeat("a", 256), 443, clientBase(), "host must be a bounded string without control characters")
	clientError("127.0.0.1", 0, clientBase(), "port is out of range")
	clientError("127.0.0.1", 70000, clientBase(), "port is out of range")
	clientError("127.0.0.1", "443", clientBase(), "port must be an integer")
	badServer := clientBase()
	badServer.ServerName = " bad"
	clientError("127.0.0.1", 443, badServer, "server_name must be a bounded string")
	badCA := clientBase()
	badCA.CAFile = wtsFixture("missing.pem")
	clientError("127.0.0.1", 443, badCA, "ca_file must name an existing file")
	badCert := clientBase()
	badCert.CertFile = wtsFixture("missing.pem")
	clientError("127.0.0.1", 443, badCert, "certfile must name an existing file")
	badKey := clientBase()
	badKey.KeyFile = wtsFixture("missing.pem")
	clientError("127.0.0.1", 443, badKey, "keyfile must name an existing file")
	badPub := clientBase()
	badPub.AnchorPublic = "nope"
	clientError("127.0.0.1", 443, badPub, "anchor_public must be a HybridPublicKey")
	badCaller := clientBase()
	badCaller.CallerID = "bad caller"
	clientError("127.0.0.1", 443, badCaller, "caller_id must be a bounded token")
	badTimeout := clientBase()
	badTimeout.Timeout = 0
	clientError("127.0.0.1", 443, badTimeout, "timeout must be a positive finite number")
	badTimeout2 := clientBase()
	badTimeout2.Timeout = "Infinity"
	clientError("127.0.0.1", 443, badTimeout2, "timeout must be a positive finite number")
	badRev := clientBase()
	badRev.Revocation = map[string]any{}
	clientError("127.0.0.1", 443, badRev, "witness TLS client revocation configuration failed")
	noRev := clientBase()
	noRev.Revocation = nil
	clientError("127.0.0.1", 443, noRev, "witness TLS client revocation configuration failed")
	badPair := clientBase()
	badPair.KeyFile = wlKeyPath(t, "server.key")
	clientError("127.0.0.1", 443, badPair, "witness TLS client configuration failed")

	serverInit := func() WitnessTLSServerInit {
		return WitnessTLSServerInit{
			CertFile: wtsFixture("server.pem"), KeyFile: wlKeyPath(t, "server.key"),
			ClientCAFile: wtsFixture("ca.pem"), AllowedCallers: []string{"app-a"},
			Revocation: wlTestRevocation{},
		}
	}
	serverError := func(witness *Witness, host any, port any, init WitnessTLSServerInit, want string) {
		t.Helper()
		_, err := NewWitnessTLSServer(witness, host, port, init)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var serviceErr *WitnessServiceError
		if !errors.As(err, &serviceErr) {
			t.Fatalf("expected WitnessServiceError, got %T", err)
		}
	}
	serverError(nil, "127.0.0.1", 0, serverInit(), "witness must be a Witness")
	serverError(store, "bad\thost", 0, serverInit(), "host must be a bounded string")
	serverError(store, "127.0.0.1", -1, serverInit(), "port is out of range")
	serverError(store, "127.0.0.1", 70000, serverInit(), "port is out of range")
	initCase := func(mutate func(*WitnessTLSServerInit)) WitnessTLSServerInit {
		init := serverInit()
		mutate(&init)
		return init
	}
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.CertFile = wtsFixture("missing.pem") }), "certfile must name an existing file")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.KeyFile = wtsFixture("missing.pem") }), "keyfile must name an existing file")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.ClientCAFile = wtsFixture("missing.pem") }), "client_ca_file must name an existing file")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.AllowedCallers = "app-a" }), "allowed_callers must be a collection of tokens")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.AllowedCallers = []any{} }), "allowed_callers must not be empty")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.AllowedCallers = []any{123} }), "allowed_callers must be a bounded token")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.StreamGrants = []any{} }), "stream_grants must be a mapping")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.StreamGrants = map[string]any{"app-a": "broker-audit"} }), "stream_grants values must be collections")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.StreamGrants = map[string]any{"unknown": []any{"x"}} }), "stream_grants caller is not allowed")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.MaxRequestBytes = 0 }), "max_request_bytes is out of range")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.MaxRequestBytes = 4097 }), "max_request_bytes is out of range")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.RequestTimeout = 0 }), "request_timeout must be a positive finite number")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.MaxConnections = 0 }), "max_connections is out of range")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.MaxConnections = 129 }), "max_connections is out of range")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.Revocation = map[string]any{} }), "witness TLS server revocation configuration failed")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.Revocation = nil }), "witness TLS server revocation configuration failed")
	serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.KeyFile = wlKeyPath(t, "client.key") }), "witness TLS server configuration failed")

	if runtime.GOOS != "windows" {
		looseKey := filepath.Join(dir, "loose-server.key")
		data, err := os.ReadFile(wtsFixture("server.key"))
		if err != nil {
			t.Fatalf("read key: %v", err)
		}
		if err := os.WriteFile(looseKey, data, 0o644); err != nil {
			t.Fatalf("write loose key: %v", err)
		}
		serverError(store, "127.0.0.1", 0, initCase(func(i *WitnessTLSServerInit) { i.KeyFile = looseKey }), "keyfile must be owner-only")
		clientError("127.0.0.1", 443, func() WitnessClientInit {
			init := clientBase()
			init.KeyFile = looseKey
			return init
		}(), "keyfile must be owner-only")
		link := filepath.Join(dir, "client-key-link.pem")
		if trySymlink(wtsFixture("client.key"), link) {
			clientError("127.0.0.1", 443, func() WitnessClientInit {
				init := clientBase()
				init.KeyFile = link
				return init
			}(), "keyfile must name an existing file")
		}
	}
}

func TestWitnessTransportSlotReleaseAndRefusedSlots(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, func(init *WitnessTLSServerInit) {
		init.MaxConnections = 1
		init.RequestTimeout = 0.3
	})
	ok := wtsRawTLS(t, running.port, wtsCanonicalBytes(t, wtsRawRequest("anchor", nil)), wtsAttempt{Timeout: 4 * time.Second})
	if len(ok) == 0 {
		t.Fatalf("expected anchor response")
	}
	bad := wtsRawTLS(t, running.port, []byte("not json"), wtsAttempt{Timeout: 3 * time.Second})
	if len(bad) != 0 {
		t.Fatalf("expected no response for bad json: %q", bad)
	}
	idle := wtsRawTLS(t, running.port, []byte("x"), wtsAttempt{Terminate: true, Timeout: 2 * time.Second})
	if len(idle) != 0 {
		t.Fatalf("expected idle timeout: %q", idle)
	}
	client := wtsClient(t, running.port, running.public, nil)
	receipt, err := client.Anchor("broker-audit", 2, wtsD1)
	if err != nil || mustInt(t, receipt["sequence"]) != 2 {
		t.Fatalf("anchor after slots: %v %v", receipt, err)
	}
	running.stop()

	// Refused connections must not free max_connections slots.
	dir2 := t.TempDir()
	limited := wtsStart(t, dir2, func(init *WitnessTLSServerInit) {
		init.MaxConnections = 1
		init.RequestTimeout = 2.0
	})
	first, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(limited.port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial first: %v", err)
	}
	defer first.Close()
	time.Sleep(50 * time.Millisecond)
	closedQuickly := func() bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(limited.port)), 2*time.Second)
		if err != nil {
			return true
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
		buf := make([]byte, 1)
		_, err = conn.Read(buf)
		if err == nil {
			return false
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return false
		}
		return true
	}
	if !closedQuickly() {
		t.Fatalf("second connection was not closed")
	}
	if !closedQuickly() {
		t.Fatalf("third connection was not closed")
	}
	limited.stop()
}

func TestWitnessTransportServerStopIdempotentAndTLS13(t *testing.T) {
	dir := t.TempDir()
	kp := wtsWitnessKeypair(t)
	store, err := NewWitness(kp, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	server, err := NewWitnessTLSServer(store, "127.0.0.1", 0, WitnessTLSServerInit{
		CertFile: wtsFixture("server.pem"), KeyFile: wlKeyPath(t, "server.key"),
		ClientCAFile: wtsFixture("ca.pem"), AllowedCallers: []string{"app-a"},
		StreamGrants: wtsGrants(), Revocation: wlTestRevocation{},
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if _, err := server.Port(); err == nil || !strings.Contains(err.Error(), "witness TLS server is not started") {
		t.Fatalf("expected not started error, got %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	port, err := server.Port()
	if err != nil || port <= 0 {
		t.Fatalf("port: %d %v", port, err)
	}
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "witness TLS server already started") {
		t.Fatalf("expected already started error, got %v", err)
	}
	// TLS 1.3 pinned and tickets disabled: a TLS1.2 client is refused and a
	// cached session is not reused.
	caPEM, _ := os.ReadFile(wtsFixture("ca.pem"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cert, err := tls.LoadX509KeyPair(wtsFixture("client.pem"), wlKeyPath(t, "client.key"))
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	tls12 := &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	}
	if conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), tls12); err == nil {
		_ = conn.Close()
		t.Fatalf("TLS 1.2 connection should be refused")
	}
	cache := tls.NewLRUClientSessionCache(4)
	connect := func() (*tls.Conn, error) {
		cfg := &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "127.0.0.1",
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			ClientSessionCache: cache,
		}
		return tls.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), cfg)
	}
	first, err := connect()
	if err != nil {
		t.Fatalf("first tls: %v", err)
	}
	if first.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3")
	}
	time.Sleep(150 * time.Millisecond)
	_ = first.Close()
	second, err := connect()
	if err != nil {
		t.Fatalf("second tls: %v", err)
	}
	if second.ConnectionState().Version != tls.VersionTLS13 || second.ConnectionState().DidResume {
		t.Fatalf("session resumed over disabled tickets: version=%x resumed=%v", second.ConnectionState().Version, second.ConnectionState().DidResume)
	}
	_ = second.Close()
	if err := server.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	if _, err := server.Port(); err == nil || !strings.Contains(err.Error(), "witness TLS server is not started") {
		t.Fatalf("expected not started after stop, got %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if port, err := server.Port(); err != nil || port <= 0 {
		t.Fatalf("restart port: %d %v", port, err)
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("final stop: %v", err)
	}
}

func TestWitnessTransportPerCallerStreamGrants(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, func(init *WitnessTLSServerInit) {
		init.StreamGrants = map[string][]string{"app-a": {"other-stream"}}
	})
	client := wtsClient(t, running.port, running.public, nil)
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil || !strings.Contains(err.Error(), "witness refused request") {
		t.Fatalf("expected grant refusal, got %v", err)
	}
	if _, err := client.Checkpoint("broker-audit"); err == nil || !strings.Contains(err.Error(), "witness refused request") {
		t.Fatalf("expected checkpoint grant refusal, got %v", err)
	}
	if receipt, err := client.Anchor("other-stream", 1, wtsD1); err != nil || mustInt(t, receipt["sequence"]) != 1 {
		t.Fatalf("other stream anchor: %v %v", receipt, err)
	}
}

type wtTypedNilRevocation struct{}

func (*wtTypedNilRevocation) CheckPeerCertificate([]byte, time.Duration) error { return nil }

func TestWitnessRevocationRefusesTypedNilPolicy(t *testing.T) {
	var policy *wtTypedNilRevocation
	if _, err := wtResolveRevocationForCA(policy, wtsFixture("ca.pem")); err == nil {
		t.Fatal("wtResolveRevocationForCA accepted a typed-nil revocation policy")
	}
}
