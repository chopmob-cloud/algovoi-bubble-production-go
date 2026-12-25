// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWitnessTLSRevocationDefaultPolicyWiring(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, tlsFixtureDER(t, "ca.pem"), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(caPath+".crl", tlsFixtureDER(t, "crl-good.pem"), 0o600); err != nil {
		t.Fatalf("write crl: %v", err)
	}
	running := wtsStart(t, dir, func(init *WitnessTLSServerInit) {
		init.ClientCAFile = caPath
		init.Revocation = nil
	})
	client := wtsClient(t, running.port, running.public, func(init *WitnessClientInit) {
		init.CAFile = caPath
		init.Revocation = nil
	})
	receipt, err := client.Anchor("broker-audit", 1, wtsD1)
	if err != nil {
		t.Fatalf("anchor with default revocation policy: %v", err)
	}
	if mustInt(t, receipt["sequence"]) != 1 {
		t.Fatalf("unexpected receipt: %v", receipt)
	}
}

func TestWitnessTLSRevocationRefusesRevokedServerAndClient(t *testing.T) {
	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	revokedServerPolicy := tlsPolicy(t, "crl-revoked.pem")
	client := wtsClient(t, running.port, running.public, func(init *WitnessClientInit) {
		init.Revocation = revokedServerPolicy
	})
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil {
		t.Fatal("expected revoked server certificate refusal")
	} else {
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T %v", err, err)
		}
	}
	running.stop()

	secondDir := t.TempDir()
	revokedClientPolicy := tlsPolicy(t, "crl-revoked-client.pem")
	second := wtsStart(t, secondDir, func(init *WitnessTLSServerInit) {
		init.Revocation = revokedClientPolicy
	})
	liveClient := wtsClient(t, second.port, second.public, nil)
	if _, err := liveClient.Anchor("broker-audit", 1, wtsD1); err == nil {
		t.Fatal("expected revoked client certificate refusal")
	} else {
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T %v", err, err)
		}
	}
	second.stop()
	store, err := NewWitness(wtsWitnessKeypair(t), filepath.Join(secondDir, "witness.json"), WitnessOptions{
		Host: "witness.test", BrokerHost: "broker.test",
	})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if head, err := store.Head("broker-audit"); err != nil || head != nil {
		t.Fatalf("revoked exchange anchored state: %v %v", head, err)
	}
}

func TestWitnessTLSRevocationDeadlinesBoundSlowOCSP(t *testing.T) {
	hangAddr, _ := tlsStalledServer(t)
	hangPolicy := tlsPolicy(t, "crl-good.pem", func(init *TLSRevocationPolicyInit) {
		init.OCSPURL = "http://" + hangAddr + "/ocsp"
		init.OCSCTimeout = 5.0
	})

	dir := t.TempDir()
	running := wtsStart(t, dir, nil)
	slowClient := wtsClient(t, running.port, running.public, func(init *WitnessClientInit) {
		init.Timeout = 0.8
		init.Revocation = hangPolicy
	})
	started := time.Now()
	if _, err := slowClient.Anchor("broker-audit", 1, wtsD1); err == nil {
		t.Fatal("expected slow OCSP refusal")
	} else {
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T %v", err, err)
		}
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("client deadline not enforced: %s", elapsed)
	}
	running.stop()

	serverDir := t.TempDir()
	slowServer := wtsStart(t, serverDir, func(init *WitnessTLSServerInit) {
		init.RequestTimeout = 0.8
		init.Revocation = hangPolicy
	})
	client := wtsClient(t, slowServer.port, slowServer.public, nil)
	started = time.Now()
	if _, err := client.Anchor("broker-audit", 1, wtsD1); err == nil {
		t.Fatal("expected slow server OCSP refusal")
	} else {
		var clientErr *WitnessClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("expected WitnessClientError, got %T %v", err, err)
		}
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("server request deadline not enforced: %s", elapsed)
	}
	slowServer.stop()
}
