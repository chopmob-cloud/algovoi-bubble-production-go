// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	MetricsMaxPath        = 128
	MetricsMaxConnections = 64
	MetricsSocketTimeout  = 5.0
)

// MetricsHTTPServerOptions configures the metrics HTTP server.
type MetricsHTTPServerOptions struct {
	MaxConnections any
}

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

type boundedListener struct {
	inner   net.Listener
	max     int
	timeout time.Duration
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		if len(l.conns) >= l.max {
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		tracked := &trackedConn{Conn: conn}
		l.conns[tracked] = struct{}{}
		tracked.onClose = func() {
			l.mu.Lock()
			delete(l.conns, tracked)
			l.mu.Unlock()
		}
		l.mu.Unlock()
		return tracked, nil
	}
}

func (l *boundedListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return l.inner.Close()
}

func (l *boundedListener) Addr() net.Addr { return l.inner.Addr() }

func (l *boundedListener) closeAll() {
	l.mu.Lock()
	conns := make([]net.Conn, 0, len(l.conns))
	for conn := range l.conns {
		conns = append(conns, conn)
	}
	l.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// MetricsHTTPServer serves only GET/HEAD /metrics on an operator address.
type MetricsHTTPServer struct {
	mu             sync.Mutex
	metrics        *ProductionMetrics
	host           string
	port           int
	maxConnections int
	started        bool
	listener       *boundedListener
	server         *http.Server
	serveDone      chan struct{}
}

// NewMetricsHTTPServer validates and constructs a metrics HTTP server.
func NewMetricsHTTPServer(metrics *ProductionMetrics, host string, port any, options ...MetricsHTTPServerOptions) (*MetricsHTTPServer, error) {
	if metrics == nil {
		return nil, errors.New("metrics must be ProductionMetrics")
	}
	if host == "" {
		return nil, errors.New("host must be a non-empty string")
	}
	portNum, ok := bpIntFromAny(port)
	if !ok || portNum < 0 || portNum > 65535 {
		return nil, errors.New("port must be 0..65535")
	}
	maxConnections := MetricsMaxConnections
	if len(options) > 0 && options[0].MaxConnections != nil {
		value, ok := bpIntFromAny(options[0].MaxConnections)
		if !ok || value < 1 {
			return nil, errors.New("max_connections must be a positive int")
		}
		maxConnections = value
	}
	return &MetricsHTTPServer{
		metrics: metrics, host: host, port: portNum, maxConnections: maxConnections,
	}, nil
}

// Start begins listening; it returns an error if already started.
func (s *MetricsHTTPServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("metrics server already started")
	}
	address := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	inner, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	bl := &boundedListener{
		inner:   inner,
		max:     s.maxConnections,
		timeout: time.Duration(MetricsSocketTimeout * float64(time.Second)),
		conns:   map[net.Conn]struct{}{},
	}
	timeout := bl.timeout
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		IdleTimeout:       timeout,
	}
	done := make(chan struct{})
	s.listener = bl
	s.server = srv
	s.serveDone = done
	s.started = true
	go func() {
		_ = srv.Serve(bl)
		close(done)
	}()
	return nil
}

// Address reports the bound host and port.
func (s *MetricsHTTPServer) Address() (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.listener == nil {
		return "", 0, errors.New("metrics server is not listening")
	}
	addr, ok := s.listener.Addr().(*net.TCPAddr)
	if !ok || addr == nil {
		return "", 0, errors.New("metrics server is not listening")
	}
	return addr.IP.String(), addr.Port, nil
}

// Stop closes the listener and all active connections.
func (s *MetricsHTTPServer) Stop() error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = false
	bl := s.listener
	srv := s.server
	done := s.serveDone
	s.listener = nil
	s.server = nil
	s.serveDone = nil
	s.mu.Unlock()
	if bl != nil {
		_ = bl.Close()
		bl.closeAll()
	}
	if srv != nil {
		_ = srv.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

func (s *MetricsHTTPServer) send(w http.ResponseWriter, r *http.Request, code int, body []byte, contentType string, allow bool) {
	headers := w.Header()
	headers.Set("Content-Type", contentType)
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	headers.Set("Cache-Control", "no-store")
	headers.Set("Server", "bubble-metrics")
	if allow {
		headers.Set("Allow", "GET, HEAD")
	}
	w.WriteHeader(code)
	if r.Method != "HEAD" {
		_, _ = w.Write(body)
	}
}

func (s *MetricsHTTPServer) handle(w http.ResponseWriter, r *http.Request) {
	method := r.Method
	if method == "" {
		method = "GET"
	}
	requestPath := r.URL.RequestURI()
	textPlain := "text/plain; charset=utf-8"
	if method == "GET" || method == "HEAD" {
		if len(requestPath) > MetricsMaxPath || requestPath != "/metrics" {
			s.send(w, r, http.StatusNotFound, []byte("not found\n"), textPlain, false)
			return
		}
		body := []byte(s.metrics.RenderPrometheus())
		s.send(w, r, http.StatusOK, body, "text/plain; version=0.0.4; charset=utf-8", false)
		return
	}
	if method == "POST" || method == "PUT" || method == "DELETE" || method == "PATCH" {
		s.send(w, r, http.StatusMethodNotAllowed, []byte("method not allowed\n"), textPlain, true)
		return
	}
	s.send(w, r, http.StatusNotImplemented, []byte("unsupported method\n"), textPlain, false)
}
