// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var _ WitnessRevocationChecker = (*TLSRevocationPolicy)(nil)

func tlsManifest(t *testing.T) (int64, string) {
	t.Helper()
	raw, err := os.ReadFile(wtsFixture("manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	epoch, ok := manifest["generated_at_epoch"].(float64)
	if !ok {
		t.Fatalf("manifest generated_at_epoch missing")
	}
	requestHex, _ := manifest["ocsp_request_der_hex"].(string)
	return int64(epoch), requestHex
}

func tlsClock(t *testing.T) func() time.Time {
	t.Helper()
	epoch, _ := tlsManifest(t)
	return func() time.Time { return time.Unix(epoch, 0).UTC() }
}

func tlsFixtureDER(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(wtsFixture(name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

func tlsPolicy(t *testing.T, crlName string, mutate ...func(*TLSRevocationPolicyInit)) *TLSRevocationPolicy {
	t.Helper()
	init := TLSRevocationPolicyInit{
		CRLFile:        wtsFixture(crlName),
		IssuerCertFile: wtsFixture("ca.pem"),
		OCSPURL:        nil,
		OCSCTimeout:    2.0,
		Clock:          tlsClock(t),
	}
	for _, fn := range mutate {
		fn(&init)
	}
	policy, err := NewTLSRevocationPolicy(init)
	if err != nil {
		t.Fatalf("policy(%s): %v", crlName, err)
	}
	return policy
}

func tlsExpectRevError(t *testing.T, err error, pattern string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected TLSRevocationError matching %q, got nil", pattern)
	}
	var revErr *TLSRevocationError
	if !errors.As(err, &revErr) {
		t.Fatalf("expected TLSRevocationError, got %T %v", err, err)
	}
	matched, matchErr := regexp.MatchString(pattern, err.Error())
	if matchErr != nil {
		t.Fatalf("bad pattern %q: %v", pattern, matchErr)
	}
	if !matched {
		t.Fatalf("error %q does not match %q", err.Error(), pattern)
	}
}

func tlsOCSPHTTPServer(t *testing.T, body []byte, status int) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.WriteHeader(status)
		if len(body) > 0 {
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL + "/ocsp"
}

func tlsRawOCSPServer(t *testing.T, response []byte) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write(response)
			}(conn)
		}
	}()
	return "http://" + listener.Addr().String() + "/ocsp"
}

func tlsStalledServer(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var conns []net.Conn
	done := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				close(done)
				return
			}
			conns = append(conns, conn)
			go func(c net.Conn) {
				buf := make([]byte, 4096)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	stop := func() {
		_ = listener.Close()
		<-done
		for _, conn := range conns {
			_ = conn.Close()
		}
	}
	t.Cleanup(stop)
	return listener.Addr().String(), stop
}

func TestTLSRevocationPolicyConstructionRefusesBadConfiguration(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.pem")
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write junk: %v", err)
	}
	crl := wtsFixture("crl-good.pem")
	base := func() TLSRevocationPolicyInit {
		return TLSRevocationPolicyInit{
			CRLFile:        crl,
			IssuerCertFile: wtsFixture("ca.pem"),
			Clock:          tlsClock(t),
		}
	}
	expect := func(init TLSRevocationPolicyInit, pattern string) {
		t.Helper()
		_, err := NewTLSRevocationPolicy(init)
		tlsExpectRevError(t, err, pattern)
	}
	with := func(mutate func(*TLSRevocationPolicyInit)) TLSRevocationPolicyInit {
		init := base()
		mutate(&init)
		return init
	}
	expect(with(func(i *TLSRevocationPolicyInit) { i.CRLFile = missing }), `crl_file must name an existing file`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.CRLFile = dir }), `crl_file must name an existing file`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.CRLFile = "" }), `crl_file must name an existing file`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.CRLFile = nil }), `crl_file must name an existing file`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.IssuerCertFile = missing }), `issuer_cert_file must name an existing file`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.IssuerCertFile = junk }), `issuer certificate file is invalid`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.IssuerCertFile = wtsFixture("server.key") }), `issuer certificate file is invalid`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSPURL = "ftp://x" }), `bounded HTTP\(S\) URL`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSPURL = "http://" }), `bounded HTTP\(S\) URL`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSPURL = "http://h/a b" }), `bounded HTTP\(S\) URL`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSPURL = "http://h:99999/ocsp" }), `bounded HTTP\(S\) URL`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSPURL = "http://user:pw@127.0.0.1/x" }), `must not contain credentials`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSCTimeout = 0 }), `positive finite number`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.OCSCTimeout = "2" }), `positive finite number`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.MaxOCSPResponseBytes = 0 }), `out of range`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.MaxOCSPResponseBytes = 65537 }), `out of range`)
	expect(with(func(i *TLSRevocationPolicyInit) { i.Clock = "now" }), `clock must be callable`)
}

func TestTLSRevocationIssuerFilesDERAndPEMBundle(t *testing.T) {
	policy, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        wtsFixture("crl-good.pem"),
		IssuerCertFile: wtsFixture("ca.der"),
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("der issuer policy: %v", err)
	}
	if err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil); err != nil {
		t.Fatalf("der issuer check: %v", err)
	}

	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.pem")
	combined := append(append([]byte(nil), tlsFixtureDER(t, "rogue-ca.pem")...), tlsFixtureDER(t, "ca.pem")...)
	if err := os.WriteFile(bundle, combined, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	bundlePolicy, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        wtsFixture("crl-good.pem"),
		IssuerCertFile: bundle,
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("bundle policy: %v", err)
	}
	if err := bundlePolicy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil); err != nil {
		t.Fatalf("bundle check: %v", err)
	}
}

func TestTLSRevocationForCAFileReadsSiblingCRL(t *testing.T) {
	dir := t.TempDir()
	caCopy := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caCopy, tlsFixtureDER(t, "ca.pem"), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	_, err := TLSRevocationPolicyForCAFile(caCopy, TLSRevocationPolicyOptions{Clock: tlsClock(t)})
	tlsExpectRevError(t, err, `crl_file must name an existing file`)
	if err := os.WriteFile(caCopy+".crl", tlsFixtureDER(t, "crl-good.pem"), 0o600); err != nil {
		t.Fatalf("write crl: %v", err)
	}
	policy, err := TLSRevocationPolicyForCAFile(caCopy, TLSRevocationPolicyOptions{Clock: tlsClock(t)})
	if err != nil {
		t.Fatalf("for ca file: %v", err)
	}
	if err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil); err != nil {
		t.Fatalf("check: %v", err)
	}
	// A CA file that does not exist is refused before touching the CRL.
	_, err = TLSRevocationPolicyForCAFile(filepath.Join(dir, "missing.pem"), TLSRevocationPolicyOptions{})
	tlsExpectRevError(t, err, `ca_file must name an existing file`)
}

func TestTLSRevocationCertificateInputValidation(t *testing.T) {
	policy := tlsPolicy(t, "crl-good.pem")
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(nil, nil), `peer certificate is missing or too large`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER("not bytes", nil), `peer certificate is missing or too large`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER([]byte{}, nil), `peer certificate is missing or too large`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(make([]byte, MaxTLSCertBytes+1), nil), `peer certificate is missing or too large`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER([]byte{1, 2, 3, 4}, nil), `peer certificate is malformed`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), 0), `revocation deadline must be positive and finite`)
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), "1"), `revocation deadline must be positive and finite`)
	tlsExpectRevError(t, policy.CheckPeerCertificate(nil, 2*time.Second), `peer certificate is missing or too large`)
}

func TestTLSRevocationGoodCRLAndRevokedCertificate(t *testing.T) {
	if err := tlsPolicy(t, "crl-good.pem").CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil); err != nil {
		t.Fatalf("good crl: %v", err)
	}
	err := tlsPolicy(t, "crl-revoked.pem").CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil)
	tlsExpectRevError(t, err, `peer certificate is revoked`)
	if err := tlsPolicy(t, "crl-revoked.pem").CheckPeerCertificateDER(tlsFixtureDER(t, "client.der"), nil); err != nil {
		t.Fatalf("client cert not revoked: %v", err)
	}
}

func TestTLSRevocationCRLFreshnessIssuerSignature(t *testing.T) {
	cases := []struct {
		crl     string
		pattern string
	}{
		{"crl-stale.pem", `^CRL is stale$`},
		{"crl-future.pem", `^CRL is not yet valid$`},
		{"crl-wrong-issuer.pem", `CRL issuer does not match peer certificate`},
		{"crl-bad-sig.pem", `CRL signature or issuer is invalid`},
	}
	for _, c := range cases {
		err := tlsPolicy(t, c.crl).CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil)
		tlsExpectRevError(t, err, c.pattern)
	}
}

func TestTLSRevocationCRLFileAndIssuerFailures(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("definitely not a CRL"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	policy, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        garbage,
		IssuerCertFile: wtsFixture("ca.pem"),
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("garbage policy constructed: %v", err)
	}
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil), `CRL is malformed`)

	empty := filepath.Join(dir, "empty.crl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	emptyPolicy, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        empty,
		IssuerCertFile: wtsFixture("ca.pem"),
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("empty policy constructed: %v", err)
	}
	tlsExpectRevError(t, emptyPolicy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil), `CRL file is missing or unreadable`)

	wrongIssuer, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        wtsFixture("crl-good.pem"),
		IssuerCertFile: wtsFixture("rogue-ca.pem"),
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("wrong issuer policy: %v", err)
	}
	tlsExpectRevError(t, wrongIssuer.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil), `no trusted issuer for peer certificate`)

	badClock := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) {
		init.Clock = func() any { return "not a date" }
	})
	tlsExpectRevError(t, badClock.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil), `clock returned a non-datetime value`)
	invalidClock := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) {
		init.Clock = func() time.Time { return time.Time{} }
	})
	tlsExpectRevError(t, invalidClock.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil), `clock returned a non-datetime value`)
}

func TestTLSRevocationOCSPRequestMatchesReferenceBytes(t *testing.T) {
	_, requestHex := tlsManifest(t)
	ca, err := TLSParseCertificate(tlsFixtureDER(t, "ca.der"))
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	server, err := TLSParseCertificate(tlsFixtureDER(t, "server.der"))
	if err != nil {
		t.Fatalf("parse server: %v", err)
	}
	request, err := BuildOCSPRequest(server, ca)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if got := hex.EncodeToString(request); got != requestHex {
		t.Fatalf("OCSP request mismatch:\n got: %s\nwant: %s", got, requestHex)
	}
}

func TestTLSRevocationGoodOCSPResponsePasses(t *testing.T) {
	url := tlsOCSPHTTPServer(t, tlsFixtureDER(t, "ocsp-good.der"), 200)
	policy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) { init.OCSPURL = url })
	if err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil); err != nil {
		t.Fatalf("good ocsp check: %v", err)
	}
	if err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), 2.0); err != nil {
		t.Fatalf("good ocsp check with budget: %v", err)
	}
	if err := policy.CheckPeerCertificate(tlsFixtureDER(t, "server.der"), 2*time.Second); err != nil {
		t.Fatalf("good ocsp interface check: %v", err)
	}
}

func TestTLSRevocationOCSPStatusResponsesEnforced(t *testing.T) {
	cases := []struct {
		fixture string
		pattern string
	}{
		{"ocsp-revoked.der", `peer certificate is revoked`},
		{"ocsp-unknown.der", `OCSP certificate status is unknown`},
		{"ocsp-stale.der", `^OCSP response is stale$`},
		{"ocsp-future.der", `^OCSP response is not yet valid$`},
		{"ocsp-wrong-serial.der", `OCSP response serial does not match`},
		{"ocsp-bad-sig.der", `OCSP responder signature is invalid`},
		{"ocsp-unsuccessful.der", `OCSP response is not successful`},
	}
	for _, c := range cases {
		url := tlsOCSPHTTPServer(t, tlsFixtureDER(t, c.fixture), 200)
		policy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) { init.OCSPURL = url })
		err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil)
		tlsExpectRevError(t, err, c.pattern)
	}
}

func TestTLSRevocationOCSPHTTPFailuresRefused(t *testing.T) {
	serverDER := tlsFixtureDER(t, "server.der")
	check := func(url string, mutate func(*TLSRevocationPolicyInit)) error {
		t.Helper()
		policy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) {
			init.OCSPURL = url
			if mutate != nil {
				mutate(init)
			}
		})
		return policy.CheckPeerCertificateDER(serverDER, nil)
	}

	url := tlsOCSPHTTPServer(t, []byte("not der"), 200)
	tlsExpectRevError(t, check(url, nil), `OCSP response is malformed`)

	url = tlsOCSPHTTPServer(t, tlsFixtureDER(t, "ocsp-good.der"), 500)
	tlsExpectRevError(t, check(url, nil), `OCSP HTTP status is not 200`)

	url = tlsOCSPHTTPServer(t, nil, 200)
	tlsExpectRevError(t, check(url, nil), `OCSP response is empty or too large`)

	url = tlsOCSPHTTPServer(t, tlsFixtureDER(t, "ocsp-good.der"), 200)
	tlsExpectRevError(t, check(url, func(init *TLSRevocationPolicyInit) { init.MaxOCSPResponseBytes = 16 }), `OCSP response is empty or too large`)

	rawURL := tlsRawOCSPServer(t, []byte("HTTP/1.1 200 OK\r\n"))
	tlsExpectRevError(t, check(rawURL, nil), `OCSP HTTP response is malformed`)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()
	tlsExpectRevError(t, check("http://"+closedAddr+"/ocsp", nil), `OCSP request failed`)
}

func TestTLSRevocationOCSPTimeoutCoversStalledTLSHandshake(t *testing.T) {
	addr, _ := tlsStalledServer(t)
	started := time.Now()
	_, err := HTTPPostOCSP("https://"+addr+"/ocsp", []byte{1, 2, 3}, 0.3, 16384)
	tlsExpectRevError(t, err, `OCSP request failed`)
	elapsed := time.Since(started)
	if elapsed < 200*time.Millisecond || elapsed >= 1500*time.Millisecond {
		t.Fatalf("elapsed %s out of bounds", elapsed)
	}
}

func TestTLSRevocationOCSPBudgetHonoursCallerDeadline(t *testing.T) {
	addr, _ := tlsStalledServer(t)
	policy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) {
		init.OCSPURL = "http://" + addr + "/ocsp"
		init.OCSCTimeout = 5.0
	})
	started := time.Now()
	err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), 0.3)
	tlsExpectRevError(t, err, `OCSP request failed`)
	elapsed := time.Since(started)
	if elapsed < 150*time.Millisecond || elapsed >= 1500*time.Millisecond {
		t.Fatalf("elapsed %s out of bounds", elapsed)
	}
	// The WitnessRevocationChecker adapter forwards the deadline too.
	started = time.Now()
	err = policy.CheckPeerCertificate(tlsFixtureDER(t, "server.der"), 300*time.Millisecond)
	tlsExpectRevError(t, err, `OCSP request failed`)
	elapsed = time.Since(started)
	if elapsed < 150*time.Millisecond || elapsed >= 1500*time.Millisecond {
		t.Fatalf("adapter elapsed %s out of bounds", elapsed)
	}
}

func TestTLSRevocationHTTPDecodesChunkedResponses(t *testing.T) {
	body := tlsFixtureDER(t, "ocsp-good.der")
	var chunked bytes.Buffer
	fmt.Fprintf(&chunked, "%x\r\n", len(body))
	chunked.Write(body)
	chunked.WriteString("\r\n0\r\n\r\n")
	head := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
	url := tlsRawOCSPServer(t, append(head, chunked.Bytes()...))
	raw, err := HTTPPostOCSP(url, []byte{1, 2, 3}, 2, 16384)
	if err != nil {
		t.Fatalf("chunked post: %v", err)
	}
	if !bytes.Equal(raw, body) {
		t.Fatalf("chunked response mismatch: %x", raw)
	}
}

func TestTLSRevocationHTTPAcceptsIPv6LiteralURLs(t *testing.T) {
	body := tlsFixtureDER(t, "ocsp-good.der")
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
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
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
				_, _ = c.Write(append([]byte(head), body...))
			}(conn)
		}
	}()
	url := "http://" + listener.Addr().String() + "/ocsp"
	raw, err := HTTPPostOCSP(url, []byte{1, 2, 3}, 2, 16384)
	if err != nil {
		t.Fatalf("ipv6 post: %v", err)
	}
	if !bytes.Equal(raw, body) {
		t.Fatalf("ipv6 response mismatch")
	}
}

func TestTLSRevocationOCSPFailureNeverFallsBackToGoodCRL(t *testing.T) {
	url := tlsOCSPHTTPServer(t, tlsFixtureDER(t, "ocsp-revoked.der"), 200)
	policy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) { init.OCSPURL = url })
	err := policy.CheckPeerCertificateDER(tlsFixtureDER(t, "server.der"), nil)
	tlsExpectRevError(t, err, `peer certificate is revoked`)
}

func TestTLSRevocationCRLReloadsOnRotation(t *testing.T) {
	dir := t.TempDir()
	crlPath := filepath.Join(dir, "rotating.crl")
	if err := os.WriteFile(crlPath, tlsFixtureDER(t, "crl-good.pem"), 0o600); err != nil {
		t.Fatalf("write crl: %v", err)
	}
	policy, err := NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:        crlPath,
		IssuerCertFile: wtsFixture("ca.pem"),
		Clock:          tlsClock(t),
	})
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	serverDER := tlsFixtureDER(t, "server.der")
	if err := policy.CheckPeerCertificateDER(serverDER, nil); err != nil {
		t.Fatalf("good crl: %v", err)
	}
	if err := os.WriteFile(crlPath, tlsFixtureDER(t, "crl-revoked.pem"), 0o600); err != nil {
		t.Fatalf("rotate crl: %v", err)
	}
	tlsExpectRevError(t, policy.CheckPeerCertificateDER(serverDER, nil), `peer certificate is revoked`)
}

func TestHTTPPostOCSPHostHeaderIncludesNonDefaultPort(t *testing.T) {
	var gotHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x01})
	}))
	defer server.Close()
	raw, err := HTTPPostOCSP(server.URL+"/ocsp", []byte{1, 2, 3}, 2, 16384)
	if err != nil {
		t.Fatalf("HTTPPostOCSP: %v", err)
	}
	if len(raw) != 1 {
		t.Fatalf("response length = %d, want 1", len(raw))
	}
	want := strings.TrimPrefix(server.URL, "http://")
	if gotHost != want {
		t.Fatalf("Host header = %q, want %q", gotHost, want)
	}
}
