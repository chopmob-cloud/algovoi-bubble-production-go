// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type mhResponse struct {
	status int
	header http.Header
	body   string
}

func mhRequest(t *testing.T, port int, method, path string) mhResponse {
	t.Helper()
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, path, err)
	}
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return mhResponse{status: resp.StatusCode, header: resp.Header, body: string(data)}
}

func TestMetricsHTTPServesOnlyMetrics(t *testing.T) {
	metrics := NewProductionMetrics()
	_ = metrics.Inc("broker_refusals_total", 2, MetricOptions{Reason: "bad_auth"})
	_ = metrics.SetValue("clock_skew_seconds", 1.5)
	server, err := NewMetricsHTTPServer(metrics, "127.0.0.1", 0)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	host, port, err := server.Address()
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	if host != "127.0.0.1" || port <= 0 {
		t.Fatalf("unexpected address %s:%d", host, port)
	}
	ok := mhRequest(t, port, "GET", "/metrics")
	if ok.status != 200 {
		t.Fatalf("GET status=%d", ok.status)
	}
	if ok.header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("content-type=%q", ok.header.Get("Content-Type"))
	}
	if ok.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control=%q", ok.header.Get("Cache-Control"))
	}
	if ok.header.Get("Server") != "bubble-metrics" {
		t.Fatalf("server=%q", ok.header.Get("Server"))
	}
	if ok.body != metrics.RenderPrometheus() {
		t.Fatalf("body=%q want %q", ok.body, metrics.RenderPrometheus())
	}
	head := mhRequest(t, port, "HEAD", "/metrics")
	if head.status != 200 || head.body != "" {
		t.Fatalf("HEAD status=%d body=%q", head.status, head.body)
	}
	if head.header.Get("Content-Length") != fmt.Sprintf("%d", len(ok.body)) {
		t.Fatalf("HEAD content-length=%q want %d", head.header.Get("Content-Length"), len(ok.body))
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		refused := mhRequest(t, port, method, "/metrics")
		if refused.status != 405 || refused.header.Get("Allow") != "GET, HEAD" || refused.body != "method not allowed\n" {
			t.Fatalf("%s refused: status=%d allow=%q body=%q", method, refused.status, refused.header.Get("Allow"), refused.body)
		}
	}
	options := mhRequest(t, port, "OPTIONS", "/metrics")
	if options.status != 501 {
		t.Fatalf("OPTIONS status=%d", options.status)
	}
	badPaths := []string{"/", "/metrics?x=1", "/metrics/extra", "/" + strings.Repeat("a", MetricsMaxPath)}
	for _, badPath := range badPaths {
		missing := mhRequest(t, port, "GET", badPath)
		if missing.status != 404 || missing.body != "not found\n" {
			t.Fatalf("%s: status=%d body=%q", badPath, missing.status, missing.body)
		}
	}
	longPath := "/" + strings.Repeat("a", MetricsMaxPath+5)
	longResp := mhRequest(t, port, "GET", longPath)
	if longResp.status != 404 || longResp.body != "not found\n" {
		t.Fatalf("long path: status=%d body=%q", longResp.status, longResp.body)
	}

	if err := server.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	again, err := NewMetricsHTTPServer(metrics, "127.0.0.1", 0, MetricsHTTPServerOptions{MaxConnections: MetricsMaxConnections})
	if err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := again.Start(); err != nil {
		t.Fatalf("again start: %v", err)
	}
	_, againPort, err := again.Address()
	if err != nil {
		t.Fatalf("again address: %v", err)
	}
	if resp := mhRequest(t, againPort, "GET", "/metrics"); resp.status != 200 {
		t.Fatalf("again status=%d", resp.status)
	}
	if err := again.Stop(); err != nil {
		t.Fatalf("again stop: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	_, restartPort, err := server.Address()
	if err != nil {
		t.Fatalf("restart address: %v", err)
	}
	if resp := mhRequest(t, restartPort, "GET", "/metrics"); resp.status != 200 {
		t.Fatalf("restart status=%d", resp.status)
	}
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Fatalf("second start: %v", err)
	}
	_ = server.Stop()
	_ = server.Stop()
}

func TestMetricsHTTPBoundsConnections(t *testing.T) {
	server, err := NewMetricsHTTPServer(NewProductionMetrics(), "127.0.0.1", 0, MetricsHTTPServerOptions{MaxConnections: 1})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	_, port, err := server.Address()
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	first, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer first.Close()
	time.Sleep(50 * time.Millisecond)
	second, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	_, readErr := second.Read(buf)
	var netErr net.Error
	isTimeout := errors.As(readErr, &netErr) && netErr.Timeout()
	if readErr == nil || isTimeout {
		t.Fatalf("expected second connection to be closed, readErr=%v timeout=%v", readErr, isTimeout)
	}
	_ = first.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := first.Write([]byte("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatalf("first connection was not kept alive: %v", err)
	}
}

func TestMetricsHTTPServerValidation(t *testing.T) {
	metrics := NewProductionMetrics()
	check := func(name string, err error, contains string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), contains) {
			t.Fatalf("%s: expected %q, got %v", name, contains, err)
		}
	}
	_, err := NewMetricsHTTPServer(nil, "127.0.0.1", 0)
	check("nil metrics", err, "metrics must be ProductionMetrics")
	_, err = NewMetricsHTTPServer(metrics, "", 0)
	check("empty host", err, "host must be a non-empty string")
	_, err = NewMetricsHTTPServer(metrics, "127.0.0.1", 70000)
	check("port high", err, "port must be 0..65535")
	_, err = NewMetricsHTTPServer(metrics, "127.0.0.1", -1)
	check("port negative", err, "port must be 0..65535")
	_, err = NewMetricsHTTPServer(metrics, "127.0.0.1", 1.5)
	check("port fractional", err, "port must be 0..65535")
	_, err = NewMetricsHTTPServer(metrics, "127.0.0.1", 0, MetricsHTTPServerOptions{MaxConnections: 0})
	check("max connections zero", err, "max_connections must be a positive int")
	_, err = NewMetricsHTTPServer(metrics, "127.0.0.1", 0, MetricsHTTPServerOptions{MaxConnections: 2.5})
	check("max connections fractional", err, "max_connections must be a positive int")
}

func TestMetricsHTTPServerRefusesSlowHeaderClient(t *testing.T) {
	metrics := NewProductionMetrics()
	server, err := NewMetricsHTTPServer(metrics, "127.0.0.1", 0)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer server.Stop()
	_, port, err := server.Address()
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	started := time.Now()
	if _, err := conn.Write([]byte("G")); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	for i := 0; i < 16; i++ {
		time.Sleep(500 * time.Millisecond)
		if _, err := conn.Write([]byte("E")); err != nil {
			break
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	buf := make([]byte, 512)
	var readErr error
	for {
		_, readErr = conn.Read(buf)
		if readErr != nil {
			break
		}
	}
	elapsed := time.Since(started)
	var netErr net.Error
	if errors.As(readErr, &netErr) && netErr.Timeout() {
		t.Fatalf("slow header client kept the connection open past the server timeout (elapsed %v)", elapsed)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("slow header client was not closed promptly (elapsed %v)", elapsed)
	}
}
