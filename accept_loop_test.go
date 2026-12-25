// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"net"
	"testing"
	"time"
)

type flakyAcceptListener struct {
	first   bool
	release chan struct{}
}

func (l *flakyAcceptListener) Accept() (net.Conn, error) {
	if l.first {
		l.first = false
		return nil, errors.New("temporary accept failure")
	}
	<-l.release
	return nil, net.ErrClosed
}

func (l *flakyAcceptListener) Close() error   { return nil }
func (l *flakyAcceptListener) Addr() net.Addr { return nil }

func runAcceptLoopRetryTest(t *testing.T, start func(net.Listener, chan struct{})) {
	t.Helper()
	listener := &flakyAcceptListener{first: true, release: make(chan struct{})}
	done := make(chan struct{})
	go start(listener, done)
	select {
	case <-done:
		close(listener.release)
		t.Fatal("accept loop exited on a transient Accept error")
	case <-time.After(60 * time.Millisecond):
	}
	close(listener.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("accept loop did not exit after listener closure")
	}
}

func TestAcceptLoopsRetryTransientErrors(t *testing.T) {
	t.Run("broker-tls", func(t *testing.T) {
		server := &BrokerTLSServer{conns: map[net.Conn]struct{}{}, maxConnections: 1}
		runAcceptLoopRetryTest(t, server.acceptLoop)
	})
	t.Run("witness-tls", func(t *testing.T) {
		server := &WitnessTLSServer{conns: map[net.Conn]struct{}{}, maxConnections: 1}
		runAcceptLoopRetryTest(t, server.acceptLoop)
	})
	t.Run("broker-unix", func(t *testing.T) {
		server := &BrokerUnixServer{conns: map[net.Conn]struct{}{}, slots: 1}
		runAcceptLoopRetryTest(t, server.acceptLoop)
	})
}
