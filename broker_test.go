// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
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
	brNow   int64 = 1700000000
	brNonce       = "abababababababababababababababababababababababababababababababab"
)

type brSetupOpts struct {
	rateLimit int
	clock     func() int64
	anchor    AuditAnchorFunc
	statePath string
	metrics   *ProductionMetrics
}

type brSetup struct {
	engine    *BrokerEngine
	client    *BrokerClient
	audit     *AuditLog
	callerKey *HybridKeyPair
	signer    *SoftwareSigner
	brokerKey *HybridKeyPair
	witness   *Witness
	auditPath string
	statePath string
}

func brMakeWitness(t *testing.T, dir string) (*Witness, error) {
	t.Helper()
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		return nil, err
	}
	return NewWitness(keypair, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker", KeyID: "witness-1",
	})
}

func brMakeSetup(t *testing.T, dir string, opts brSetupOpts) *brSetup {
	t.Helper()
	rateLimit := opts.rateLimit
	if rateLimit == 0 {
		rateLimit = 10
	}
	clock := opts.clock
	if clock == nil {
		clock = func() int64 { return brNow }
	}
	brokerKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("broker key: %v", err)
	}
	callerKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("caller key: %v", err)
	}
	signerKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("signer key: %v", err)
	}
	signer, err := NewSoftwareSigner("k1", signerKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	witness, err := brMakeWitness(t, dir)
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	anchor := opts.anchor
	if anchor == nil {
		anchor = func(streamID string, sequence int, digest string) (any, error) {
			return witness.Anchor(streamID, sequence, digest)
		}
	}
	auditKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("audit key: %v", err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	audit, err := NewAuditLog(auditPath, auditKey, AuditLogOptions{
		Anchor: anchor, AnchorPublic: witness.Public(), Clock: clock,
	})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	caller, err := NewCallerPolicy(CallerPolicyInit{
		CallerID:   "app-a",
		PublicKey:  callerKey.Public(),
		Operations: []string{"public_key", "sign", "health"},
		Algorithms: []string{SignAlgorithm},
		KeyIDs:     []string{"k1"},
	})
	if err != nil {
		t.Fatalf("caller policy: %v", err)
	}
	statePath := opts.statePath
	if statePath == "" {
		statePath = filepath.Join(dir, "state.json")
	}
	engine, err := NewBrokerEngine(brokerKey, []*CallerPolicy{caller}, BrokerEngineOptions{
		Audit:        audit,
		StatePath:    statePath,
		Signers:      map[string]SignerProvider{"k1": signer},
		RateLimit:    rateLimit,
		RateWindow:   60,
		MaxClockSkew: 30,
		Clock:        clock,
		Metrics:      opts.metrics,
	})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	direct, err := NewDirectTransport(engine)
	if err != nil {
		t.Fatalf("direct transport: %v", err)
	}
	fingerprint, err := KeyFingerprint(brokerKey.Public())
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	client, err := NewBrokerClient(BrokerClientOptions{
		CallerID:          "app-a",
		CallerKeypair:     callerKey,
		BrokerPublic:      brokerKey.Public(),
		PinnedFingerprint: fingerprint,
		Transport:         direct,
		Clock:             clock,
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	return &brSetup{
		engine: engine, client: client, audit: audit, callerKey: callerKey,
		signer: signer, brokerKey: brokerKey, witness: witness,
		auditPath: auditPath, statePath: statePath,
	}
}

func brBuildRequest(t *testing.T, callerKey *HybridKeyPair, overrides map[string]any) SignedStatement {
	t.Helper()
	values := map[string]any{
		"caller_id":  "app-a",
		"operation":  "sign",
		"key_id":     "k1",
		"algorithm":  SignAlgorithm,
		"nonce":      brNonce,
		"created_at": brNow,
		"body":       map[string]any{"message_hex": core.BytesToHex([]byte("hello"))},
	}
	for key, value := range overrides {
		values[key] = value
	}
	body := values["body"].(map[string]any)
	bodyBytes, err := core.CanonicalBytes(body)
	if err != nil {
		t.Fatalf("canonical body: %v", err)
	}
	bodySum := sha256.Sum256(bodyBytes)
	payload := map[string]any{
		"protocol":    BrokerProtocol,
		"caller_id":   values["caller_id"],
		"operation":   values["operation"],
		"key_id":      values["key_id"],
		"algorithm":   values["algorithm"],
		"nonce":       values["nonce"],
		"created_at":  values["created_at"],
		"body":        body,
		"body_digest": core.BytesToHex(bodySum[:]),
	}
	statement, err := SignPayload(callerKey, payload, SignOptions{Era: 0})
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}
	return statement
}

func brPayload(t *testing.T, statement map[string]any) map[string]any {
	t.Helper()
	payload, ok := statement["payload"].(map[string]any)
	if !ok {
		t.Fatalf("statement has no payload: %#v", statement)
	}
	return payload
}

func brErrorText(payload map[string]any) string {
	text, _ := payload["error"].(string)
	return text
}

func TestBrokerSignedSignRequestAuditsBeforeAuthority(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	response, err := setup.client.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("hello"))},
	})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if okValue, _ := response["ok"].(bool); !okValue {
		t.Fatalf("response not ok: %#v", response)
	}
	if errText, _ := response["error"].(string); errText != "" {
		t.Fatalf("error = %q", errText)
	}
	result := response["result"].(map[string]any)
	statement := result["statement"].(map[string]any)
	if !VerifySignedStatement(statement, setup.signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("broker signer statement did not verify")
	}
	statementPayload := brPayload(t, statement)
	if statementPayload["message_hex"] != core.BytesToHex([]byte("hello")) {
		t.Fatalf("message_hex = %v", statementPayload["message_hex"])
	}
	records, err := setup.audit.Verify()
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("audit records = %d", len(records))
	}
	recordPayload := records[0]["payload"].(map[string]any)
	if recordPayload["record_type"] != "sign" || recordPayload["outcome"] != "authorized" || recordPayload["caller"] != "app-a" {
		t.Fatalf("audit payload = %#v", recordPayload)
	}
	head, err := setup.witness.Head("broker-audit")
	if err != nil {
		t.Fatalf("witness head: %v", err)
	}
	if seq, _ := bpIntFromAny(head["sequence"]); seq != 1 {
		t.Fatalf("witness sequence = %v", head["sequence"])
	}
}

func TestBrokerPublicKeyAndHealthAudited(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	publicResp, err := setup.client.Request("public_key", BrokerRequestOptions{KeyID: "k1", Body: map[string]any{}})
	if err != nil {
		t.Fatalf("public_key: %v", err)
	}
	if okValue, _ := publicResp["ok"].(bool); !okValue {
		t.Fatalf("public_key not ok: %#v", publicResp)
	}
	publicResult := publicResp["result"].(map[string]any)
	publicDict := publicResult["public_key"].(map[string]any)
	expectedDict := setup.signer.Public().ToDict()
	if publicDict["classical"] != expectedDict["classical"] || publicDict["pqc"] != expectedDict["pqc"] {
		t.Fatal("public_key result mismatch")
	}
	health, err := setup.client.Request("health", BrokerRequestOptions{KeyID: "k1", Body: map[string]any{}})
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	if okValue, _ := health["ok"].(bool); !okValue {
		t.Fatalf("health not ok: %#v", health)
	}
	if status := health["result"].(map[string]any)["status"]; status != "ok" {
		t.Fatalf("health status = %v", status)
	}
	records, err := setup.audit.Verify()
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	got := []string{}
	for _, record := range records {
		got = append(got, record["payload"].(map[string]any)["record_type"].(string))
	}
	if len(got) != 2 || got[0] != "public_key" || got[1] != "capability_request" {
		t.Fatalf("audit record types = %v", got)
	}
}

func TestBrokerRefusalsFailClosedAndAudited(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	otherKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("other key: %v", err)
	}
	cases := []struct {
		request  SignedStatement
		fragment string
	}{
		{brBuildRequest(t, setup.callerKey, map[string]any{"caller_id": "ghost"}), "unknown caller"},
		{brBuildRequest(t, otherKey, nil), "invalid request signature"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"operation": "ceremony"}), "operation not allowed"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"algorithm": "other-alg"}), "algorithm not allowed"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"key_id": "missing"}), "unknown key"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"body": map[string]any{"message_hex": "zz"}}), "invalid sign body"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"nonce": "bad"}), "nonce"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"created_at": brNow - 31}), "stale request"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"created_at": int64(-9223372036854775808)}), "stale request"},
		{brBuildRequest(t, setup.callerKey, map[string]any{"body": map[string]any{"x": strings.Repeat("a", 40000)}}), "request body too large"},
	}
	for _, item := range cases {
		response, handleErr := setup.engine.HandleRequest(item.request)
		if handleErr != nil {
			t.Fatalf("%s: handle error %v", item.fragment, handleErr)
		}
		payload := brPayload(t, response)
		if okValue, _ := payload["ok"].(bool); okValue {
			t.Fatalf("%s: expected refusal", item.fragment)
		}
		if !strings.Contains(brErrorText(payload), item.fragment) {
			t.Fatalf("%s: error = %q", item.fragment, brErrorText(payload))
		}
		if !VerifySignedStatement(response, setup.brokerKey.Public(), VerifyOptions{ExpectedEra: 0}) {
			t.Fatalf("%s: refusal not signed by broker", item.fragment)
		}
	}
	records, err := setup.audit.Verify()
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("expected refusal audit records")
	}
	for _, record := range records {
		if record["payload"].(map[string]any)["outcome"] != "refused" {
			t.Fatalf("record outcome = %v", record["payload"].(map[string]any)["outcome"])
		}
	}
}

func TestBrokerReplayRateLimitPersistAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{rateLimit: 2})
	first := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": strings.Repeat("11", 32), "created_at": brNow})
	resp, err := setup.engine.HandleRequest(first)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if okValue, _ := brPayload(t, resp)["ok"].(bool); !okValue {
		t.Fatal("first request not ok")
	}
	replay, err := setup.engine.HandleRequest(first)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if okValue, _ := brPayload(t, replay)["ok"].(bool); okValue {
		t.Fatal("replayed request accepted")
	}
	if !strings.Contains(brErrorText(brPayload(t, replay)), "replayed nonce") {
		t.Fatalf("replay error = %q", brErrorText(brPayload(t, replay)))
	}
	second := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": strings.Repeat("22", 32), "created_at": brNow})
	third := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": strings.Repeat("33", 32), "created_at": brNow})
	resp2, err := setup.engine.HandleRequest(second)
	if err != nil || brPayload(t, resp2)["ok"] != true {
		t.Fatalf("second failed: %v %#v", err, resp2)
	}
	limited, err := setup.engine.HandleRequest(third)
	if err != nil {
		t.Fatalf("third: %v", err)
	}
	if okValue, _ := brPayload(t, limited)["ok"].(bool); okValue {
		t.Fatal("third request should be rate limited")
	}
	if !strings.Contains(brErrorText(brPayload(t, limited)), "rate limit exceeded") {
		t.Fatalf("rate limit error = %q", brErrorText(brPayload(t, limited)))
	}
	makeEngine := func(rateLimit int) *BrokerEngine {
		caller, policyErr := NewCallerPolicy(CallerPolicyInit{
			CallerID:   "app-a",
			PublicKey:  setup.callerKey.Public(),
			Operations: []string{"public_key", "sign", "health"},
			Algorithms: []string{SignAlgorithm},
			KeyIDs:     []string{"k1"},
		})
		if policyErr != nil {
			t.Fatalf("caller: %v", policyErr)
		}
		engine, engineErr := NewBrokerEngine(setup.brokerKey, []*CallerPolicy{caller}, BrokerEngineOptions{
			Audit:        setup.audit,
			StatePath:    setup.statePath,
			Signers:      map[string]SignerProvider{"k1": setup.signer},
			RateLimit:    rateLimit,
			RateWindow:   60,
			MaxClockSkew: 30,
			Clock:        func() int64 { return brNow },
		})
		if engineErr != nil {
			t.Fatalf("engine: %v", engineErr)
		}
		return engine
	}
	engine2 := makeEngine(10)
	replayAfter, err := engine2.HandleRequest(first)
	if err != nil {
		t.Fatalf("replay after restart: %v", err)
	}
	if brErrorText(brPayload(t, replayAfter)) != "replayed nonce" {
		t.Fatalf("replay after restart error = %q", brErrorText(brPayload(t, replayAfter)))
	}
	engine3 := makeEngine(2)
	fourth := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": strings.Repeat("44", 32), "created_at": brNow})
	limitedAfter, err := engine3.HandleRequest(fourth)
	if err != nil {
		t.Fatalf("fourth: %v", err)
	}
	if brErrorText(brPayload(t, limitedAfter)) != "rate limit exceeded" {
		t.Fatalf("limited after restart error = %q", brErrorText(brPayload(t, limitedAfter)))
	}
}

func TestBrokerAuditOrAnchorFailureBlocksAuthority(t *testing.T) {
	dir := t.TempDir()
	failingAnchor := func(string, int, string) (any, error) {
		return nil, errors.New("anchor down")
	}
	setup := brMakeSetup(t, dir, brSetupOpts{anchor: failingAnchor})
	request := brBuildRequest(t, setup.callerKey, nil)
	_, err := setup.engine.HandleRequest(request)
	if err == nil {
		t.Fatal("expected handle error")
	}
	var anchorErr *AuditAnchorError
	if !errors.As(err, &anchorErr) {
		t.Fatalf("expected AuditAnchorError, got %T %v", err, err)
	}
	seq, head := setup.audit.Head()
	if seq != 0 || head != GenesisHash {
		t.Fatalf("audit head = %d %s", seq, head)
	}
	info, statErr := os.Stat(setup.auditPath)
	if statErr == nil && info.Size() != 0 {
		t.Fatalf("audit file size = %d", info.Size())
	}
}

func TestBrokerCallerKeyIDsEnforcedAndNonStringDigestRefused(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	extraKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("extra key: %v", err)
	}
	extraSigner, err := NewSoftwareSigner("k2", extraKey)
	if err != nil {
		t.Fatalf("extra signer: %v", err)
	}
	restrictedCaller, err := NewCallerPolicy(CallerPolicyInit{
		CallerID:   "app-a",
		PublicKey:  setup.callerKey.Public(),
		Operations: []string{"public_key", "sign"},
		Algorithms: []string{SignAlgorithm},
		KeyIDs:     []string{"k1"},
	})
	if err != nil {
		t.Fatalf("restricted caller: %v", err)
	}
	restricted, err := NewBrokerEngine(setup.brokerKey, []*CallerPolicy{restrictedCaller}, BrokerEngineOptions{
		Audit:     setup.audit,
		StatePath: filepath.Join(dir, "restricted-state.json"),
		Signers: map[string]SignerProvider{
			"k1": setup.signer, "k2": extraSigner,
		},
		Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("restricted engine: %v", err)
	}
	response, err := restricted.HandleRequest(brBuildRequest(t, setup.callerKey, map[string]any{
		"key_id": "k2", "nonce": strings.Repeat("aa", 32),
	}))
	if err != nil {
		t.Fatalf("k2: %v", err)
	}
	if okValue, _ := brPayload(t, response)["ok"].(bool); okValue {
		t.Fatal("k2 accepted")
	}
	if brErrorText(brPayload(t, response)) != "key not allowed" {
		t.Fatalf("k2 error = %q", brErrorText(brPayload(t, response)))
	}
	body := map[string]any{"message_hex": core.BytesToHex([]byte("hello"))}
	payload := map[string]any{
		"protocol":    BrokerProtocol,
		"caller_id":   "app-a",
		"operation":   "sign",
		"key_id":      "k1",
		"algorithm":   SignAlgorithm,
		"nonce":       strings.Repeat("bb", 32),
		"created_at":  brNow,
		"body":        body,
		"body_digest": 123,
	}
	badRequest, err := SignPayload(setup.callerKey, payload, SignOptions{Era: 0})
	if err != nil {
		t.Fatalf("sign bad payload: %v", err)
	}
	bad, err := restricted.HandleRequest(badRequest)
	if err != nil {
		t.Fatalf("bad digest: %v", err)
	}
	if brErrorText(brPayload(t, bad)) != "body digest mismatch" {
		t.Fatalf("bad digest error = %q", brErrorText(brPayload(t, bad)))
	}
}

func TestBrokerRefusalIncrementsMetrics(t *testing.T) {
	dir := t.TempDir()
	metrics := NewProductionMetrics()
	setup := brMakeSetup(t, dir, brSetupOpts{metrics: metrics})
	response, err := setup.engine.HandleRequestValue("not-an-object")
	if err != nil {
		t.Fatalf("malformed request: %v", err)
	}
	if response == nil {
		t.Fatal("expected signed refusal response")
	}
	rendered := metrics.RenderPrometheus()
	if !strings.Contains(rendered, `broker_refusals_total{reason="bad_policy"} 1`) {
		t.Fatalf("metrics missing refusal: %s", rendered)
	}
}

type brTransportFunc func(request map[string]any) (map[string]any, error)

func (f brTransportFunc) Exchange(request map[string]any) (map[string]any, error) {
	return f(request)
}

func TestBrokerClientWrongPinRogueMisdirectedBrokenTransportsRefused(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	otherKey, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("other key: %v", err)
	}
	wrongPin, err := KeyFingerprint(otherKey.Public())
	if err != nil {
		t.Fatalf("wrong pin: %v", err)
	}
	direct, _ := NewDirectTransport(setup.engine)
	if _, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: wrongPin,
		Transport: direct, Clock: func() int64 { return brNow },
	}); err == nil {
		t.Fatal("wrong pin accepted")
	} else {
		var clientErr *BrokerClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("wrong pin error type = %T", err)
		}
	}
	pin, _ := KeyFingerprint(setup.brokerKey.Public())
	rogueTransport := brTransportFunc(func(request map[string]any) (map[string]any, error) {
		response, err := setup.engine.HandleRequest(request)
		if err != nil {
			return nil, err
		}
		rogueKey, keyErr := GenerateHybridKeyPair()
		if keyErr != nil {
			return nil, keyErr
		}
		payload, ok := response["payload"].(map[string]any)
		if !ok {
			return nil, errors.New("bad response")
		}
		return SignPayload(rogueKey, payload, SignOptions{Era: 0})
	})
	rogueClient, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: pin,
		Transport: rogueTransport, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("rogue client: %v", err)
	}
	if _, err := rogueClient.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("x"))},
	}); err == nil {
		t.Fatal("rogue response accepted")
	} else {
		var authErr *BrokerAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("rogue error type = %T", err)
		}
	}
	misdirect := brTransportFunc(func(request map[string]any) (map[string]any, error) {
		payload := map[string]any{}
		for key, value := range request["payload"].(map[string]any) {
			payload[key] = value
		}
		payload["nonce"] = strings.Repeat("cc", 32)
		modified := map[string]any{}
		for key, value := range request {
			modified[key] = value
		}
		modified["payload"] = payload
		return setup.engine.HandleRequest(modified)
	})
	misdirectClient, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: pin,
		Transport: misdirect, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("misdirect client: %v", err)
	}
	if _, err := misdirectClient.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("x"))},
	}); err == nil {
		t.Fatal("misdirected response accepted")
	} else {
		var authErr *BrokerAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("misdirect error type = %T", err)
		}
	}
	brokenClient, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: pin,
		Transport: brTransportFunc(func(map[string]any) (map[string]any, error) {
			return map[string]any{"not": "a-statement"}, nil
		}),
		Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("broken client: %v", err)
	}
	if _, err := brokenClient.Request("health", BrokerRequestOptions{KeyID: "k1", Body: map[string]any{}}); err == nil {
		t.Fatal("broken response accepted")
	} else {
		var authErr *BrokerAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("broken error type = %T", err)
		}
	}
}

func TestBrokerStatePersistenceFailuresWrapped(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	state, err := NewBrokerState(statePath)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	msg, err := state.CheckAndRecord(BrokerStateCheckArgs{
		CallerID: "app-a", Nonce: strings.Repeat("c1", 32), Now: brNow,
		Limit: 10, Window: 60, NonceTTL: 100,
	})
	if err != nil || msg != "" {
		t.Fatalf("first check = %q, %v", msg, err)
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	if err := os.Mkdir(statePath, 0o755); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	isStateError := func(err error) bool {
		var stateErr *BrokerStateError
		return errors.As(err, &stateErr) && stateErr.Message == "broker state could not be persisted"
	}
	_, err = state.CheckAndRecord(BrokerStateCheckArgs{
		CallerID: "app-a", Nonce: strings.Repeat("c1", 32), Now: brNow,
		Limit: 10, Window: 60, NonceTTL: 100,
	})
	if !isStateError(err) {
		t.Fatalf("replay save error = %v", err)
	}
	_, err = state.CheckAndRecord(BrokerStateCheckArgs{
		CallerID: "app-a", Nonce: strings.Repeat("c2", 32), Now: brNow,
		Limit: 1, Window: 60, NonceTTL: 100,
	})
	if !isStateError(err) {
		t.Fatalf("rate save error = %v", err)
	}
	_, err = state.CheckAndRecord(BrokerStateCheckArgs{
		CallerID: "app-a", Nonce: strings.Repeat("ff", 32), Now: brNow,
		Limit: 10, Window: 60, NonceTTL: 100,
	})
	if !isStateError(err) {
		t.Fatalf("bookkeeping save error = %v", err)
	}
}

func TestBrokerUnixServerAllowedUIDsAndValidation(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	socketPath := filepath.Join(dir, "uid.sock")
	if runtime.GOOS == "windows" {
		if _, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{}); err == nil {
			t.Fatal("expected AF_UNIX refusal on Windows")
		} else {
			var brokerErr *BrokerError
			if !errors.As(err, &brokerErr) || !strings.Contains(err.Error(), "AF_UNIX is unavailable") {
				t.Fatalf("unexpected Windows error: %T %v", err, err)
			}
		}
		return
	}
	if _, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{AllowedUIDs: "bad"}); err == nil {
		t.Fatal("bad allowed_uids accepted")
	} else {
		var policyErr *BrokerPolicyError
		if !errors.As(err, &policyErr) || !strings.Contains(err.Error(), "allowed_uids must be a frozenset or None") {
			t.Fatalf("bad allowed_uids error = %T %v", err, err)
		}
	}
	for _, bad := range []any{0, -1, 1.5, math.NaN(), math.Inf(1), BrokerMaxRequestBytes + 1} {
		if _, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{MaxRequestBytes: bad}); err == nil {
			t.Fatalf("bad max_request_bytes %v accepted", bad)
		} else {
			var policyErr *BrokerPolicyError
			if !errors.As(err, &policyErr) || !strings.Contains(err.Error(), "max_request_bytes is out of range") {
				t.Fatalf("bad max_request_bytes %v error = %T %v", bad, err, err)
			}
		}
	}
	if runtime.GOOS != "linux" {
		if _, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{
			AllowedUIDs: map[int]bool{brokerCurrentUID(): true},
		}); err == nil {
			t.Fatal("allowed_uids without SO_PEERCRED accepted")
		} else {
			var policyErr *BrokerPolicyError
			if !errors.As(err, &policyErr) || !strings.Contains(err.Error(), "SO_PEERCRED") {
				t.Fatalf("allowed_uids error = %T %v", err, err)
			}
		}
		return
	}
	uid := brokerCurrentUID()
	server, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{
		AllowedUIDs: map[int]bool{uid: true}, MaxRequestBytes: 16384,
	})
	if err != nil {
		t.Fatalf("server allowed uid: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = server.Stop() }()
	allowedClient, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: setup.engine.Fingerprint(),
		Endpoint: "unix://" + socketPath, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("allowed client: %v", err)
	}
	response, err := allowedClient.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("uid"))},
	})
	if err != nil {
		t.Fatalf("allowed uid request: %v", err)
	}
	if okValue, _ := response["ok"].(bool); !okValue {
		t.Fatalf("allowed uid response not ok: %#v", response)
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	// A disallowed peer UID must not receive a response.
	if _, err := os.Stat(socketPath); err == nil {
		t.Fatalf("socket still exists after stop")
	}
	server2, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{
		AllowedUIDs: map[int]bool{uid + 1: true},
	})
	if err != nil {
		t.Fatalf("server disallowed uid: %v", err)
	}
	if err := server2.Start(); err != nil {
		t.Fatalf("start2: %v", err)
	}
	defer func() { _ = server2.Stop() }()
	deniedClient, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: setup.engine.Fingerprint(),
		Endpoint: "unix://" + socketPath, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("denied client: %v", err)
	}
	if _, err := deniedClient.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("uid"))},
	}); err == nil {
		t.Fatal("disallowed uid received a response")
	}
}

func TestBrokerUnixSocketServerEndToEndOrWindowsRefusal(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	socketPath := filepath.Join(dir, "broker.sock")
	if runtime.GOOS == "windows" {
		if _, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{}); err == nil {
			t.Fatal("expected Windows refusal")
		} else {
			var brokerErr *BrokerError
			if !errors.As(err, &brokerErr) || !strings.Contains(err.Error(), "AF_UNIX is unavailable") {
				t.Fatalf("Windows error = %T %v", err, err)
			}
		}
		return
	}
	server, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = server.Stop() }()
	client, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: setup.engine.Fingerprint(),
		Endpoint: "unix://" + socketPath, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	response, err := client.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("socket"))},
	})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if okValue, _ := response["ok"].(bool); !okValue {
		t.Fatalf("response not ok: %#v", response)
	}
	statement := response["result"].(map[string]any)["statement"].(map[string]any)
	if !VerifySignedStatement(statement, setup.signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("socket statement did not verify")
	}
}

func TestBrokerUnixSocketSurvivesAbortingAndHalfClosingClients(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("AF_UNIX unavailable on Windows")
	}
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	socketPath := filepath.Join(dir, "broker.sock")
	server, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = server.Stop() }()
	request := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": strings.Repeat("01", 32)})
	payload, err := core.CanonicalBytes(request)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	payload = append(payload, '\n')
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial abort: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write abort: %v", err)
	}
	_ = conn.Close()
	conn2, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial half-close: %v", err)
	}
	if _, err := conn2.Write([]byte("{}")); err != nil {
		t.Fatalf("write half-close: %v", err)
	}
	if unixConn, ok := conn2.(*net.UnixConn); ok {
		_ = unixConn.CloseWrite()
	}
	_ = conn2.Close()
	client, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: setup.engine.Fingerprint(),
		Endpoint: "unix://" + socketPath, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	response, err := client.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("after abort"))},
	})
	if err != nil {
		t.Fatalf("after abort request: %v", err)
	}
	if okValue, _ := response["ok"].(bool); !okValue {
		t.Fatalf("response not ok: %#v", response)
	}
}

func TestBrokerUnixSocketClosesAnsweredConnections(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("AF_UNIX unavailable on Windows")
	}
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{rateLimit: 100})
	socketPath := filepath.Join(dir, "broker.sock")
	server, err := NewBrokerUnixServer(setup.engine, socketPath, BrokerUnixServerOptions{
		MaxConnections: 2, MaxConnectionSeconds: 5.0,
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = server.Stop() }()
	held := []net.Conn{}
	defer func() {
		for _, conn := range held {
			_ = conn.Close()
		}
	}()
	for i := 1; i <= 10; i++ {
		nonce := strings.Repeat(strings.ToLower(core.BytesToHex([]byte{byte(i)})), 32)
		request := brBuildRequest(t, setup.callerKey, map[string]any{"nonce": nonce})
		payload, err := core.CanonicalBytes(request)
		if err != nil {
			t.Fatalf("canonical: %v", err)
		}
		payload = append(payload, '\n')
		conn, err := net.Dial("unix", socketPath)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		held = append(held, conn)
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		data := []byte{}
		buf := make([]byte, 4096)
		for {
			n, readErr := conn.Read(buf)
			if n > 0 {
				data = append(data, buf[:n]...)
				if bytes.IndexByte(buf[:n], '\n') >= 0 {
					break
				}
			}
			if readErr != nil {
				t.Fatalf("read %d: %v (got %d bytes)", i, readErr, len(data))
			}
		}
		response, parseErr := brokerDecodeClientResponse(data)
		if parseErr != nil {
			t.Fatalf("decode %d: %v", i, parseErr)
		}
		signedPayload, payloadOK := response["payload"].(map[string]any)
		if !payloadOK {
			t.Fatalf("response %d has no payload: %#v", i, response)
		}
		if okValue, _ := signedPayload["ok"].(bool); !okValue {
			t.Fatalf("response %d not ok: %#v", i, signedPayload)
		}
	}
}

func TestBrokerTLSRealEngineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	setup := brMakeSetup(t, dir, brSetupOpts{})
	server := btlMakeServer(t, setup.engine, nil)
	if err := server.Start(); err != nil {
		t.Fatalf("tls server start: %v", err)
	}
	defer func() { _ = server.Stop() }()
	port, err := server.Port()
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	transport := btlMakeTransport(t, port, nil)
	client, err := NewBrokerClient(BrokerClientOptions{
		CallerID: "app-a", CallerKeypair: setup.callerKey,
		BrokerPublic: setup.brokerKey.Public(), PinnedFingerprint: setup.engine.Fingerprint(),
		Transport: transport, Clock: func() int64 { return brNow },
	})
	if err != nil {
		t.Fatalf("tls client: %v", err)
	}
	response, err := client.Request("sign", BrokerRequestOptions{
		KeyID: "k1", Body: map[string]any{"message_hex": core.BytesToHex([]byte("tls"))},
	})
	if err != nil {
		t.Fatalf("tls request: %v", err)
	}
	if okValue, _ := response["ok"].(bool); !okValue {
		t.Fatalf("tls response not ok: %#v", response)
	}
	statement := response["result"].(map[string]any)["statement"].(map[string]any)
	if !VerifySignedStatement(statement, setup.signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("TLS statement did not verify")
	}
	records, err := setup.audit.Verify()
	if err != nil || len(records) != 1 {
		t.Fatalf("tls audit verify = %d, %v", len(records), err)
	}
}

func TestBrokerParseAllowedUIDsHonoursFalseAndRejectsNonBool(t *testing.T) {
	for _, input := range []any{
		map[int]any{1000: false, 1001: true},
		map[any]any{1000: false, 1001: true},
	} {
		allowed, ok := brokerParseAllowedUIDs(input)
		if !ok {
			t.Fatalf("allowed_uids %#v rejected", input)
		}
		if allowed[1000] {
			t.Fatalf("allowed_uids %#v authorised false entry 1000", input)
		}
		if !allowed[1001] {
			t.Fatalf("allowed_uids %#v did not authorise true entry 1001", input)
		}
	}
	for _, input := range []any{
		map[int]any{1000: "yes"},
		map[any]any{1000: "yes"},
	} {
		if _, ok := brokerParseAllowedUIDs(input); ok {
			t.Fatalf("allowed_uids %#v with non-bool value accepted", input)
		}
	}
}
