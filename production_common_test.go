// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"testing"
)

func TestProductionCommonVerifiesPythonStatement(t *testing.T) {
	fx := loadCoreVectors(t)
	pc := mustMap(t, fx["production_common"])
	pub, err := HybridPublicKeyFromDict(pc["public"])
	if err != nil {
		t.Fatalf("public from dict: %v", err)
	}
	if !VerifySignedStatement(pc["statement"], pub, VerifyOptions{ExpectedEra: 7}) {
		t.Fatal("expected Python statement to verify at era 7")
	}
	if VerifySignedStatement(pc["statement"], pub, VerifyOptions{ExpectedEra: 8}) {
		t.Fatal("era 8 must not verify")
	}
	if VerifySignedStatement(pc["statement"], pub, VerifyOptions{ExpectedEra: 7, ExpectedSuite: "other"}) {
		t.Fatal("other suite must not verify")
	}
}

func TestProductionCommonRoundTripAndTamper(t *testing.T) {
	fx := loadCoreVectors(t)
	pc := mustMap(t, fx["production_common"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, pc["classical_seed"]), mustHex(t, pc["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	payload := map[string]any{"action": "rotate", "era": 3, "note": "hi"}
	statement, err := SignPayload(kp, payload, SignOptions{Era: 3})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !VerifySignedStatement(statement, kp.Public(), VerifyOptions{ExpectedEra: 3}) {
		t.Fatal("fresh statement must verify")
	}
	eraChanged := copyMap(statement)
	eraChanged["era"] = 4
	if VerifySignedStatement(eraChanged, kp.Public(), VerifyOptions{ExpectedEra: 4}) {
		t.Fatal("changed statement era must not verify")
	}
	payloadChanged := copyMap(statement)
	changedPayload := copyMap(payload)
	changedPayload["era"] = 4
	payloadChanged["payload"] = changedPayload
	if VerifySignedStatement(payloadChanged, kp.Public(), VerifyOptions{ExpectedEra: 3}) {
		t.Fatal("changed payload must not verify")
	}
	withExtra := copyMap(statement)
	withExtra["extra"] = 1
	if VerifySignedStatement(withExtra, kp.Public(), VerifyOptions{ExpectedEra: 3}) {
		t.Fatal("extra statement field must not verify")
	}
	if VerifySignedStatement(statement, kp.Public(), VerifyOptions{ExpectedEra: -1}) {
		t.Fatal("negative expected era must not verify")
	}
}

func TestProductionCommonPayloadDigestMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	pc := mustMap(t, fx["production_common"])
	statement := mustMap(t, pc["statement"])
	digest, err := PayloadDigest(mustMap(t, statement["payload"]))
	if err != nil {
		t.Fatalf("payload digest: %v", err)
	}
	if digest != mustString(t, pc["payload_digest"]) {
		t.Fatalf("digest mismatch: got %s want %s", digest, mustString(t, pc["payload_digest"]))
	}
}

func TestProductionCommonValidation(t *testing.T) {
	isCryptoError := func(err error) bool {
		var target *CryptoError
		return errors.As(err, &target)
	}
	if _, err := NewHybridPublicKey(make([]byte, 31), make([]byte, 1952)); !isCryptoError(err) {
		t.Fatalf("short classical key: %v", err)
	}
	if _, err := NewHybridPublicKey(make([]byte, 32), make([]byte, 1951)); !isCryptoError(err) {
		t.Fatalf("short PQC key: %v", err)
	}
	if _, err := HybridPublicKeyFromDict(map[string]any{"classical": "zz"}); !isCryptoError(err) {
		t.Fatalf("malformed dict: %v", err)
	}
	if _, err := HybridKeyPairFromPrivateSeeds(make([]byte, 31), make([]byte, 32)); !isCryptoError(err) {
		t.Fatalf("short classical seed: %v", err)
	}
	if _, err := HybridKeyPairFromPrivateSeeds(make([]byte, 32), make([]byte, 31)); !isCryptoError(err) {
		t.Fatalf("short PQC seed: %v", err)
	}
	if _, err := SignPayload(nil, map[string]any{}, SignOptions{Era: 0}); !isCryptoError(err) {
		t.Fatalf("invalid signer: %v", err)
	}
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(kp.Public().Classical) != 32 || len(kp.Public().PQC) != 1952 {
		t.Fatal("unexpected generated public key lengths")
	}
}
