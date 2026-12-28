// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/pires/go-proxyproto"

	"github.com/c2FmZQ/sshterm/config"
)

//go:embed docroot
var embeddedDocroot embed.FS

func init() {
	for ext, typ := range map[string]string{
		".css":         "text/css; charset=utf-8",
		".html":        "text/html; charset=utf-8",
		".ico":         "image/x-icon",
		".js":          "text/javascript; charset=utf-8",
		".json":        "application/json",
		".mjs":         "text/javascript; charset=utf-8",
		".png":         "image/png",
		".svg":         "image/svg+xml",
		".txt":         "text/plain; charset=utf-8",
		".wasm":        "application/wasm",
		".webmanifest": "application/manifest+json",
	} {
		_ = mime.AddExtensionType(ext, typ)
	}
}

const (
	defaultCSP = "default-src 'self'; style-src 'unsafe-inline' 'self'; script-src 'wasm-unsafe-eval' 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';"

	dialTimeout      = 10 * time.Second
	writeWait        = 10 * time.Second
	handshakeTimeout = 2 * time.Minute
	pongWait         = 60 * time.Second
	pingPeriod       = (pongWait * 9) / 10
)

// Endpoint maps a logical sshterm endpoint name to a TCP host:port address.
type Endpoint struct {
	Name    string
	Address string
}

func isValidEndpointName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.EqualFold(name, "none") {
		return false
	}
	return !strings.ContainsAny(name, ":,@[]/\\ \t\r\n")
}

// ParseEndpoint parses an endpoint specification in the form "name=host[:port]".
// If no port is specified, port 22 is used.
func ParseEndpoint(spec string) (Endpoint, error) {
	name, addr, ok := strings.Cut(spec, "=")
	if !ok {
		return Endpoint{}, fmt.Errorf("invalid endpoint %q: expected name=host[:port]", spec)
	}
	name = strings.TrimSpace(name)
	addr = strings.TrimSpace(addr)
	if name == "" {
		return Endpoint{}, fmt.Errorf("invalid endpoint %q: name cannot be empty", spec)
	}
	if !isValidEndpointName(name) {
		return Endpoint{}, fmt.Errorf("invalid endpoint name %q", name)
	}
	if addr == "" {
		return Endpoint{}, fmt.Errorf("invalid endpoint %q: address cannot be empty", spec)
	}
	normalized, err := normalizeHostPort(addr)
	if err != nil {
		return Endpoint{}, fmt.Errorf("invalid endpoint %q: %w", spec, err)
	}
	return Endpoint{
		Name:    name,
		Address: normalized,
	}, nil
}

// stripBrackets removes the square brackets around a bracketed IPv6 literal
// without a port, e.g. "[::1]" -> "::1". Other strings are returned unchanged.
func stripBrackets(h string) string {
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && strings.Contains(h, ":") {
		return h[1 : len(h)-1]
	}
	return h
}

func normalizeHostPort(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// If splitting failed, assume port 22 was omitted.
		h := stripBrackets(addr)
		if h == "" {
			return "", errors.New("host cannot be empty")
		}
		candidate := net.JoinHostPort(h, "22")
		host, port, err = net.SplitHostPort(candidate)
		if err != nil {
			return "", err
		}
	}
	if host == "" {
		return "", errors.New("host cannot be empty")
	}
	if strings.ContainsAny(host, "[]") {
		return "", fmt.Errorf("invalid host %q", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

// Options configures a Server instance.
type Options struct {
	Addr               string
	ConfigFile         string
	TLSCertFile        string
	TLSKeyFile         string
	AuthorizedKeysFile string
	// HostKeyFiles are the host keys of the jump host, in order of preference.
	// A connection uses the first one of each type, and all of them are
	// announced to the clients.
	HostKeyFiles []string
	JumpAddr     string
	// JumpProxyProtocol lists the IP addresses or CIDRs of the proxies in
	// front of JumpAddr. When set, every TCP jump host connection must come
	// from one of them and start with a PROXY protocol (v1/v2) header; all
	// other connections are rejected. Entries may be comma-separated.
	JumpProxyProtocol []string
	TrustedProxies    []string
	Endpoints         []Endpoint
	FS                fs.FS
	DialContext       func(ctx context.Context, network, address string) (net.Conn, error)
	Logger            *log.Logger
}

// Server serves the sshterm web application and proxies WebSocket connections
// to configured SSH endpoints.
type Server struct {
	opts           Options
	endpoints      map[string]string
	trustedProxies []ipMatcher
	jumpHost       *jumpHost
	baseCfg        config.Config
	configJSON     []byte
	upgrader       websocket.Upgrader
	mux            *http.ServeMux
	logger         *log.Logger

	// listenJump opens the TCP jump host listener. It is net.Listen except
	// in tests.
	listenJump func(network, address string) (net.Listener, error)
	// jumpProxyPolicy is set when --jump-proxy-protocol is used.
	jumpProxyPolicy proxyproto.ConnPolicyFunc

	mu           sync.Mutex
	listener     net.Listener
	jumpListener net.Listener
}

// New creates and initializes a new Server.
func New(opts Options) (*Server, error) {
	if (opts.TLSCertFile == "") != (opts.TLSKeyFile == "") {
		return nil, errors.New("--tls-cert and --tls-key must be specified together")
	}
	if len(opts.HostKeyFiles) > 0 && opts.AuthorizedKeysFile == "" {
		return nil, errors.New("--host-key requires --authorized-keys")
	}
	if opts.JumpAddr != "" && opts.AuthorizedKeysFile == "" {
		return nil, errors.New("--jump-addr requires --authorized-keys")
	}
	if len(opts.JumpProxyProtocol) > 0 && opts.JumpAddr == "" {
		return nil, errors.New("--jump-proxy-protocol requires --jump-addr")
	}
	for _, ep := range opts.Endpoints {
		if !isValidEndpointName(ep.Name) {
			return nil, fmt.Errorf("invalid endpoint name %q", ep.Name)
		}
		if opts.AuthorizedKeysFile != "" && ep.Name == DefaultJumpEndpointName {
			return nil, fmt.Errorf("endpoint name %q is reserved when --authorized-keys is set", ep.Name)
		}
		if _, err := normalizeHostPort(ep.Address); err != nil {
			return nil, fmt.Errorf("invalid address for endpoint %q: %w", ep.Name, err)
		}
	}

	docFS := opts.FS
	if docFS == nil {
		var err error
		docFS, err = fs.Sub(embeddedDocroot, "docroot")
		if err != nil {
			return nil, fmt.Errorf("embedded docroot: %w", err)
		}
	}

	if opts.DialContext == nil {
		dialer := &net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}
		opts.DialContext = dialer.DialContext
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}

	trustedProxies, err := parseTrustedProxies(opts.TrustedProxies)
	if err != nil {
		return nil, err
	}
	jumpProxyPolicy, err := newJumpProxyPolicy(opts.JumpProxyProtocol, logger)
	if err != nil {
		return nil, err
	}

	var jh *jumpHost
	if opts.AuthorizedKeysFile != "" {
		jh, err = newJumpHost(opts.AuthorizedKeysFile, opts.HostKeyFiles, opts.DialContext, logger)
		if err != nil {
			return nil, err
		}
	}

	baseCfg, epMap, err := loadBaseConfig(opts.ConfigFile, opts.Endpoints, jh != nil)
	if err != nil {
		return nil, err
	}

	s := &Server{
		opts:           opts,
		endpoints:      epMap,
		trustedProxies: trustedProxies,
		jumpHost:       jh,
		baseCfg:        baseCfg,
		upgrader: websocket.Upgrader{
			HandshakeTimeout: dialTimeout,
			ReadBufferSize:   8192,
			WriteBufferSize:  8192,
		},
		mux:             http.NewServeMux(),
		logger:          logger,
		listenJump:      net.Listen,
		jumpProxyPolicy: jumpProxyPolicy,
	}

	cfgBytes, err := s.renderConfigJSON(DefaultJumpEndpointName)
	if err != nil {
		return nil, err
	}
	s.configJSON = cfgBytes

	etags, err := buildStaticETags(docFS)
	if err != nil {
		return nil, fmt.Errorf("hashing docroot: %w", err)
	}
	fileServer := http.FileServerFS(docFS)
	s.mux.HandleFunc("GET /config.json", s.handleConfigJSON)
	s.mux.HandleFunc("HEAD /config.json", s.handleConfigJSON)
	s.mux.HandleFunc("GET /_ws/{name}", s.handleWebSocket)
	s.mux.HandleFunc("CONNECT /_ws/{name}", s.handleWebSocket)
	s.mux.HandleFunc("GET /", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		// http.FileServerFS redirects */index.html to ./ (301); only attach
		// an ETag when serving the actual file content.
		if !strings.HasSuffix(req.URL.Path, "/index.html") {
			if etag := staticETag(etags, req.URL.Path); etag != "" {
				w.Header().Set("ETag", etag)
			}
		}
		fileServer.ServeHTTP(w, req)
	})

	return s, nil
}

func buildStaticETags(docFS fs.FS) (map[string]string, error) {
	etags := make(map[string]string)
	err := fs.WalkDir(docFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		f, err := docFS.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		etags[p] = fmt.Sprintf(`"%x"`, h.Sum(nil)[:16])
		return nil
	})
	if err != nil {
		return nil, err
	}
	return etags, nil
}

func staticETag(etags map[string]string, urlPath string) string {
	clean := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if clean == "" {
		return etags["index.html"]
	}
	if etag, ok := etags[clean]; ok {
		return etag
	}
	return etags[clean+"/index.html"]
}

func loadBaseConfig(configFile string, endpoints []Endpoint, hasJumpHost bool) (config.Config, map[string]string, error) {
	var cfg config.Config
	if configFile != "" {
		b, err := os.ReadFile(configFile)
		if err != nil {
			return config.Config{}, nil, fmt.Errorf("reading config file: %w", err)
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return config.Config{}, nil, fmt.Errorf("parsing config file: %w", err)
		}
		// Endpoints in the base config file are not routed by this
		// server, so their names are passed through as-is. Only the
		// name reserved for the built-in jump host is checked.
		for _, ep := range cfg.Endpoints {
			if hasJumpHost && ep.Name == DefaultJumpEndpointName {
				return config.Config{}, nil, fmt.Errorf("endpoint name %q is reserved when --authorized-keys is set", ep.Name)
			}
		}
	}

	upsertEndpoint := func(name, wsURL string) {
		updated := false
		out := cfg.Endpoints[:0]
		for _, ep := range cfg.Endpoints {
			if ep.Name == name {
				if !updated {
					ep.URL = wsURL
					out = append(out, ep)
					updated = true
				}
				continue
			}
			out = append(out, ep)
		}
		cfg.Endpoints = out
		if !updated {
			cfg.Endpoints = append(cfg.Endpoints, struct {
				Name     string `json:"name"`
				URL      string `json:"url"`
				Hostname string `json:"hostname,omitempty"`
			}{
				Name: name,
				URL:  wsURL,
			})
		}
	}

	epMap := make(map[string]string, len(endpoints))
	for _, ep := range endpoints {
		addr, err := normalizeHostPort(ep.Address)
		if err != nil {
			return config.Config{}, nil, err
		}
		epMap[ep.Name] = addr
		upsertEndpoint(ep.Name, "./_ws/"+ep.Name)
	}

	return cfg, epMap, nil
}

func isValidJumpHostLabel(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (s *Server) jumpEndpointName(reqHost string) string {
	host := strings.TrimSpace(reqHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidJumpHostLabel(host) {
		return DefaultJumpEndpointName
	}
	candidate := host + "-wss"
	if !isValidEndpointName(candidate) {
		return DefaultJumpEndpointName
	}
	for _, ep := range s.baseCfg.Endpoints {
		if ep.Name == candidate {
			return DefaultJumpEndpointName
		}
	}
	return candidate
}

func (s *Server) renderConfigJSON(jumpName string) ([]byte, error) {
	cfg := s.baseCfg
	if s.jumpHost != nil {
		cfg.Endpoints = append(slices.Clone(s.baseCfg.Endpoints), struct {
			Name     string `json:"name"`
			URL      string `json:"url"`
			Hostname string `json:"hostname,omitempty"`
		}{
			Name: jumpName,
			URL:  "./_ws/" + DefaultJumpEndpointName,
		})
		// A host with several keys has several entries.
		cfg.Hosts = slices.Clone(s.baseCfg.Hosts)
		cfg.Hosts = slices.DeleteFunc(cfg.Hosts, func(h struct {
			Name string `json:"name"`
			Key  string `json:"key,omitempty"`
		}) bool {
			return h.Name == jumpName
		})
		for _, key := range s.jumpHost.publicKeysAuthorizedFormat() {
			cfg.Hosts = append(cfg.Hosts, struct {
				Name string `json:"name"`
				Key  string `json:"key,omitempty"`
			}{
				Name: jumpName,
				Key:  key,
			})
		}
		if cfg.JumpHosts == "" {
			cfg.JumpHosts = jumpName
		}
	}

	out, err := json.MarshalIndent(&cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling config.json: %w", err)
	}
	out = append(out, '\n')
	return out, nil
}

// Handler returns the HTTP handler for the server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Security-Policy", defaultCSP)
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		s.mux.ServeHTTP(w, req)
	})
}

func (s *Server) handleConfigJSON(w http.ResponseWriter, req *http.Request) {
	cfgBytes := s.configJSON
	if s.jumpHost != nil {
		if b, err := s.renderConfigJSON(s.jumpEndpointName(req.Host)); err == nil {
			cfgBytes = b
		}
	}
	sum := sha256.Sum256(cfgBytes)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Host")
	w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sum[:16]))
	http.ServeContent(w, req, "config.json", time.Time{}, bytes.NewReader(cfgBytes))
}

func (s *Server) handleWebSocket(w http.ResponseWriter, req *http.Request) {
	name := req.PathValue("name")
	if name == DefaultJumpEndpointName && s.jumpHost != nil {
		s.handleJumpWebSocket(w, req)
		return
	}
	targetAddr, exists := s.endpoints[name]
	if !exists {
		http.NotFound(w, req)
		return
	}

	if err := s.upgrader.Serve(w, req, nil, func(wsConn *websocket.Conn) {
		remoteAddr := resolveClientAddr(s.trustedProxies, req, wsConn.RemoteAddr())
		dialCtx, cancel := context.WithTimeout(req.Context(), dialTimeout)
		tcpConn, err := s.opts.DialContext(dialCtx, "tcp", targetAddr)
		cancel()
		if err != nil {
			s.logger.Printf("websocket dial failed: client=%s endpoint=%q target=%s: %v", remoteAddr, name, targetAddr, err)
			_ = wsConn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "upstream connection failed"),
				time.Now().Add(writeWait),
			)
			return
		}
		defer tcpConn.Close()

		s.logger.Printf("websocket connected: client=%s endpoint=%q target=%s", remoteAddr, name, targetAddr)
		s.proxyConn(wsConn, tcpConn)
		s.logger.Printf("websocket closed: client=%s endpoint=%q target=%s", remoteAddr, name, targetAddr)
	}); err != nil {
		s.logger.Printf("websocket upgrade failed for %q from %s: %v", name, req.RemoteAddr, err)
	}
}

func (s *Server) proxyConn(wsConn *websocket.Conn, tcpConn net.Conn) {
	done := make(chan struct{})
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			close(done)
			_ = wsConn.Close()
			_ = tcpConn.Close()
		})
	}

	wsConn.SetReadLimit(maxWSMessageSize)
	_ = wsConn.SetReadDeadline(time.Now().Add(pongWait))
	wsConn.SetPongHandler(func(string) error {
		return wsConn.SetReadDeadline(time.Now().Add(pongWait))
	})

	var wg sync.WaitGroup
	wg.Add(3)

	// Periodic WebSocket ping goroutine.
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if err := wsConn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
					closeBoth()
					return
				}
			}
		}
	}()

	// WebSocket -> TCP
	go func() {
		defer wg.Done()
		defer closeBoth()
		for {
			msgType, r, err := wsConn.NextReader()
			if err != nil {
				return
			}
			_ = wsConn.SetReadDeadline(time.Now().Add(pongWait))
			if msgType != websocket.BinaryMessage {
				_ = wsConn.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseUnsupportedData, "binary messages only"),
					time.Now().Add(writeWait),
				)
				return
			}
			if _, err := io.Copy(&tcpDeadlineWriter{conn: tcpConn}, r); err != nil {
				return
			}
		}
	}()

	// TCP -> WebSocket
	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 16384)
		for {
			n, err := tcpConn.Read(buf)
			if n > 0 {
				_ = wsConn.SetWriteDeadline(time.Now().Add(writeWait))
				if wErr := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

type tcpDeadlineWriter struct {
	conn net.Conn
}

func (w *tcpDeadlineWriter) Write(p []byte) (int, error) {
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeWait))
	return w.conn.Write(p)
}

// Addr returns the network address the server is listening on, or nil if it has
// not started listening yet.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// JumpAddr returns the network address the TCP jump host is listening on, or
// nil if it is not enabled or has not started listening yet.
func (s *Server) JumpAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jumpListener == nil {
		return nil
	}
	return s.jumpListener.Addr()
}

// Run starts the HTTP/HTTPS server (and optional TCP jump host listener) and
// blocks until ctx is canceled or an unrecoverable server error occurs.
func (s *Server) Run(ctx context.Context) error {
	addr := s.opts.Addr
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	var jl net.Listener
	if s.opts.JumpAddr != "" {
		jl, err = s.listenJump("tcp", s.opts.JumpAddr)
		if err != nil {
			_ = l.Close()
			return err
		}
		if s.jumpProxyPolicy != nil {
			jl = &proxyproto.Listener{
				Listener:          jl,
				ConnPolicy:        s.jumpProxyPolicy,
				ValidateHeader:    validateJumpProxyHeader,
				ReadHeaderTimeout: dialTimeout,
			}
		}
	}
	s.mu.Lock()
	s.listener = l
	s.jumpListener = jl
	s.mu.Unlock()

	httpServer := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		HTTP2: &http.HTTP2Config{
			// TODO: Set EnableConnectProtocol: true once Go 1.28+
			// (golang/go@e29e95265674) is used, replacing GODEBUG=http2xconnect=1.
			SendPingTimeout:  30 * time.Second,
			PingTimeout:      15 * time.Second,
			WriteByteTimeout: writeWait,
		},
	}

	httpErrCh := make(chan error, 1)
	go func() {
		if s.opts.TLSCertFile != "" && s.opts.TLSKeyFile != "" {
			httpServer.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
			s.logger.Printf("HTTPS server listening on https://%s", l.Addr())
			httpErrCh <- httpServer.ServeTLS(l, s.opts.TLSCertFile, s.opts.TLSKeyFile)
		} else {
			protocols := &http.Protocols{}
			protocols.SetHTTP1(true)
			protocols.SetUnencryptedHTTP2(true)
			httpServer.Protocols = protocols
			s.logger.Printf("HTTP server listening on http://%s (HTTP/1.1 + h2c)", l.Addr())
			httpErrCh <- httpServer.Serve(l)
		}
	}()

	jumpCtx, cancelJump := context.WithCancel(ctx)
	defer cancelJump()

	var jumpErrCh chan error
	if jl != nil {
		jumpErrCh = make(chan error, 1)
		go func() {
			jumpErrCh <- s.serveJumpTCP(jumpCtx, jl)
		}()
	}

	shutdownHTTP := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			_ = httpServer.Close()
		}
	}

	var httpErr, jumpErr error
	select {
	case <-ctx.Done():
		cancelJump()
		if jl != nil {
			_ = jl.Close()
		}
		shutdownHTTP()
		httpErr = <-httpErrCh
		if jl != nil {
			jumpErr = <-jumpErrCh
		}
	case httpErr = <-httpErrCh:
		cancelJump()
		if jl != nil {
			_ = jl.Close()
			jumpErr = <-jumpErrCh
		}
	case jumpErr = <-jumpErrCh:
		cancelJump()
		shutdownHTTP()
		httpErr = <-httpErrCh
	}

	if errors.Is(httpErr, http.ErrServerClosed) {
		httpErr = nil
	}
	if errors.Is(jumpErr, net.ErrClosed) {
		jumpErr = nil
	}
	return errors.Join(httpErr, jumpErr)
}

func (s *Server) serveJumpTCP(ctx context.Context, jl net.Listener) error {
	s.logger.Printf("Jump host SSH server listening on tcp://%s", jl.Addr())
	var (
		mu    sync.Mutex
		conns = make(map[net.Conn]struct{})
		wg    sync.WaitGroup
	)
	closeAll := func() {
		_ = jl.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeAll()
		case <-done:
		}
	}()

	var tempDelay time.Duration
	for {
		c, err := jl.Accept()
		if err != nil {
			if ctx.Err() == nil && isTemporaryAcceptError(err) {
				// Like net/http.Server.Serve: back off and retry on
				// transient errors such as EMFILE instead of taking
				// the whole server down.
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay = min(2*tempDelay, time.Second)
				}
				s.logger.Printf("jump host accept error: %v; retrying in %v", err, tempDelay)
				t := time.NewTimer(tempDelay)
				select {
				case <-t.C:
				case <-ctx.Done():
					t.Stop()
				}
				continue
			}
			closeAll()
			wg.Wait()
			return err
		}
		tempDelay = 0
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()

		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
				_ = conn.Close()
			}()
			s.jumpHost.serveTCP(ctx, conn)
		}(c)
	}
}

// newJumpProxyPolicy returns the PROXY protocol policy for the TCP jump host
// listener, or nil when specs is empty. Connections from the listed sources
// must send a PROXY header; all other connections are closed at accept time.
func newJumpProxyPolicy(specs []string, logger *log.Logger) (proxyproto.ConnPolicyFunc, error) {
	var ranges []string
	for _, spec := range specs {
		for _, entry := range strings.Split(spec, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				return nil, fmt.Errorf("invalid --jump-proxy-protocol %q", spec)
			}
			ranges = append(ranges, entry)
		}
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	policy, err := proxyproto.TrustProxyHeaderFromRanges(ranges)
	if err != nil {
		return nil, fmt.Errorf("invalid --jump-proxy-protocol: %w", err)
	}
	return func(opts proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
		p, err := policy(opts)
		if err != nil {
			logger.Printf("jump host rejected TCP connection from %s: not a --jump-proxy-protocol source", opts.Upstream)
		}
		return p, err
	}, nil
}

// isTemporaryAcceptError reports whether an Accept error is transient (e.g.
// EMFILE, ENFILE, ECONNABORTED) and the listener should keep accepting.
func isTemporaryAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	var te interface{ Temporary() bool }
	return errors.As(err, &te) && te.Temporary()
}
