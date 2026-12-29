// MIT License
//
// Copyright (c) 2024 TTBT Enterprises LLC
// Copyright (c) 2024 Robin Thellend <rthellend@rthellend.com>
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

//go:build docker

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"iter"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/terminal"

	"github.com/c2FmZQ/sshterm/internal/hostkeys"
)

var (
	addr         = flag.String("addr", ":8443", "The TCP address to listen to")
	docRoot      = flag.String("document-root", "", "The document root directory")
	withChromeDP = flag.String("with-chromedp", "", "The url of the remote debugging port")
	screenshots  = flag.String("screenshots", "", "Take the screenshots of the README in this directory, instead of running the tests")
)

func TestMain(m *testing.M) {
	flag.Parse()
	if _, err := os.Stat("/home"); err == nil {
		log.Fatalf("This test is intended to run in a container.\n")
	}
	if *docRoot == "" {
		log.Fatal("--document-root must be set")
	}
	os.Exit(m.Run())
}

func TestSSHTerm(t *testing.T) {
	tmpDir := t.TempDir()
	reset := func() {
		os.RemoveAll(tmpDir)
		os.Mkdir(tmpDir, 0o755)
	}
	upgrader := &websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
	}
	sshServer, err := newSSHServer(t, tmpDir, false, false)
	if err != nil {
		t.Fatalf("SSH Server: %v", err)
	}
	sshServerWithCert, err := newSSHServer(t, tmpDir, true, false)
	if err != nil {
		t.Fatalf("SSH Server: %v", err)
	}
	sshServerWithPassword, err := newSSHServer(t, tmpDir, false, true)
	if err != nil {
		t.Fatalf("SSH Server: %v", err)
	}

	// A server with several host keys.
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edSigner, err := ssh.NewSignerFromKey(edKey)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecKey)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	sshServerMultiKeys := sshServerWithPassword.withHostKeys(edSigner, ecSigner)
	// The same server, after its ed25519 key is retired.
	sshServerRotatedKeys := sshServerWithPassword.withHostKeys(ecSigner)
	// The same server, with a host certificate.
	sshServerCertAndKeys := sshServerWithPassword.withHostKeys(sshServerWithCert.signer, edSigner, ecSigner)

	checkSSO := func(w http.ResponseWriter, req *http.Request) bool {
		c, err := req.Cookie("sso_expired")
		if err != nil || c.Value != "1" {
			return true
		}
		if req.Method == http.MethodGet && req.Header.Get("Upgrade") == "" && req.URL.Query().Get("redirect") != "false" {
			http.Redirect(w, req, "/.sso/login?redirect="+url.QueryEscape(req.URL.RequestURI()), http.StatusFound)
			return false
		}
		if req.URL.Query().Get("redirect") == "true" {
			http.Redirect(w, req, "/.sso/login?redirect="+url.QueryEscape(req.URL.RequestURI()), http.StatusFound)
			return false
		}
		http.Error(w, "authentication required", http.StatusForbidden)
		return false
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.sso/login", func(w http.ResponseWriter, req *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:   "sso_expired",
			Value:  "",
			Path:   "/",
			MaxAge: -1,
		})
		http.SetCookie(w, &http.Cookie{
			Name:  "__tlsproxySid",
			Value: "fresh-sid",
			Path:  "/",
		})
		redirect := req.URL.Query().Get("redirect")
		if redirect == "" {
			redirect = "/?sso=1"
		}
		http.Redirect(w, req, redirect, http.StatusFound)
	})
	mux.HandleFunc("/websocket", func(w http.ResponseWriter, req *http.Request) {
		if !checkSSO(w, req) {
			return
		}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			t.Logf("ERR %v", err)
			return
		}
		defer conn.Close()
		req.ParseForm()
		if req.Form.Get("text") == "true" {
			conn.WriteMessage(websocket.TextMessage, []byte("hello"))
			time.Sleep(time.Second)
			return
		}
		if req.Form.Get("cert") == "true" {
			sshServerWithCert.handle(&netConn{conn: conn})
			return
		}
		if req.Form.Get("pw") == "true" {
			sshServerWithPassword.handle(&netConn{conn: conn})
			return
		}
		switch req.Form.Get("multikeys") {
		case "true":
			sshServerMultiKeys.handle(&netConn{conn: conn})
			return
		case "rotated":
			sshServerRotatedKeys.handle(&netConn{conn: conn})
			return
		case "cert":
			sshServerCertAndKeys.handle(&netConn{conn: conn})
			return
		}
		sshServer.handle(&netConn{conn: conn})
	})
	mux.HandleFunc("/hostkeys", func(w http.ResponseWriter, req *http.Request) {
		for _, k := range sshServerMultiKeys.hostKeys {
			w.Write(ssh.MarshalAuthorizedKey(k.PublicKey()))
		}
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, req *http.Request) {
		reset()
		fmt.Fprintln(w, "OK")
	})
	mux.HandleFunc("/addkey", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		b, _ := io.ReadAll(req.Body)
		t.Logf("/addkey %q", b)

		sshServer.mu.Lock()
		defer sshServer.mu.Unlock()
		sshServer.authorizedKeys[string(b)] = true

		sshServerWithCert.mu.Lock()
		defer sshServerWithCert.mu.Unlock()
		sshServerWithCert.authorizedKeys[string(b)] = true

		fmt.Fprintln(w, "OK")
	})
	mux.HandleFunc("/cakey", func(w http.ResponseWriter, req *http.Request) {
		k := ssh.MarshalAuthorizedKey(sshServerWithCert.pubKey)
		t.Logf("/cakey: %s", k)
		fmt.Fprintf(w, "%s\n", k)
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, req *http.Request) {
		t.Logf("/cert")
		if req.Method == http.MethodPost {
			if c, err := req.Cookie("require_csrf"); err == nil && c.Value == "1" {
				if req.Header.Get("x-csrf-token") != "fresh-sid" {
					http.Error(w, "session expired", http.StatusBadRequest)
					return
				}
			}
		}
		if !checkSSO(w, req) {
			return
		}
		if req.Method == http.MethodHead || req.Method == http.MethodGet {
			w.Header().Set("content-type", "text/html")
			w.WriteHeader(http.StatusOK)
			return
		}
		if req.Method != "POST" {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		defer req.Body.Close()
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Logf("/cert: ReadAll: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(body)
		if err != nil {
			t.Logf("/cert: ParseAuthorizedKey: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		now := time.Now().UTC()
		cert := &ssh.Certificate{
			Key:             pub,
			CertType:        ssh.UserCert,
			KeyId:           "testuser",
			ValidPrincipals: []string{"testuser"},
			ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
			ValidBefore:     uint64(now.Add(10 * time.Minute).Unix()),
		}
		if err := cert.SignCert(rand.Reader, sshServerWithCert.authority); err != nil {
			t.Logf("/cert: SignCert: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		out := append(bytes.TrimSpace(ssh.MarshalAuthorizedKey(cert)), []byte(" evil\x1b[31mcomment\n")...)
		w.Header().Set("content-type", "text/plain")
		w.Header().Set("content-length", fmt.Sprintf("%d", len(out)))
		w.Write(out)
	})
	fs := http.FileServer(http.Dir(*docRoot))
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("sso") == "1" && !checkSSO(w, req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fs.ServeHTTP(w, req)
	})

	httpServer := http.Server{
		Handler: mux,
	}

	ctx := t.Context()
	var cancel context.CancelFunc

	// Generate self-signed certificate
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "devtest"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"devtest", "devtest.local"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certFile := filepath.Join(tmpDir, "cert.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), 0o600); err != nil {
		t.Fatalf("cert: %s", err)
	}
	b, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	keyFile := filepath.Join(tmpDir, "key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), 0o600); err != nil {
		t.Fatalf("key: %s", err)
	}

	go func() {
		l, err := net.Listen("tcp", *addr)
		if err != nil {
			t.Errorf("listen: %v", err)
			return
		}
		t.Logf("HTTPS Server listening on %s. Document root is %s\n", l.Addr(), *docRoot)
		if err := httpServer.ServeTLS(l, certFile, keyFile); err != nil && err != http.ErrServerClosed {
			t.Errorf("http server: %v", err)
			return
		}
	}()
	if *withChromeDP == "" {
		<-ctx.Done()
		httpServer.Shutdown(ctx)
		return
	}
	if *screenshots != "" {
		takeScreenshots(t, *screenshots)
		return
	}

	t.Run("WASM App Tests", func(t *testing.T) {
		ctx, cancel = context.WithTimeout(t.Context(), 10*time.Minute)
		defer cancel()
		ctx, cancel = remote.NewAllocator(ctx, *withChromeDP)
		defer cancel()

		var eventWG sync.WaitGroup
		defer eventWG.Wait()
		ctx, cancel = chromedp.NewContext(ctx,
			//chromedp.WithDebugf(t.Logf),
			chromedp.WithErrorf(t.Logf),
			chromedp.WithLogf(t.Logf),
		)
		defer cancel()

		listenEvents(&eventWG, chromedp.Console(ctx), func(m chromedp.ConsoleMessage) {
			if m.IsException() {
				t.Errorf("Exception: * %s", m.Text)
			}
		})
		listenEvents(&eventWG, chromedp.Events(ctx, webauthn.CredentialAdded), func(ev webauthn.EventCredentialAdded) {
			t.Logf("WebAuthn event: %#v", ev)
		})
		listenEvents(&eventWG, chromedp.Events(ctx, webauthn.CredentialAsserted), func(ev webauthn.EventCredentialAsserted) {
			t.Logf("WebAuthn event: %#v", ev)
		})
		listenEvents(&eventWG, chromedp.Events(ctx, webauthn.CredentialDeleted), func(ev webauthn.EventCredentialDeleted) {
			t.Logf("WebAuthn event: %#v", ev)
		})
		listenEvents(&eventWG, chromedp.Events(ctx, webauthn.CredentialUpdated), func(ev webauthn.EventCredentialUpdated) {
			t.Logf("WebAuthn event: %#v", ev)
		})

		if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{EnableUI: new(false)}); err != nil {
			t.Fatalf("webauthn.Enable(): %v", err)
		}

		authRes, err := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
			Options: &webauthn.VirtualAuthenticatorOptions{
				Protocol:                    webauthn.AuthenticatorProtocolCtap2,
				Ctap2version:                webauthn.Ctap2versionCtap21,
				Transport:                   webauthn.AuthenticatorTransportInternal,
				HasResidentKey:              true,
				HasUserVerification:         true,
				AutomaticPresenceSimulation: true,
				IsUserVerified:              true,
			},
		})
		if err != nil {
			t.Fatalf("webauthn.AddVirtualAuthenticator(): %v", err)
		}
		authenticatorID := authRes.AuthenticatorID
		t.Logf("AddVirtualAuthenticator: %q", authenticatorID)

		if _, err := chromedp.Call(ctx, webauthn.ClearCredentials, webauthn.ClearCredentialsParams{
			AuthenticatorID: authenticatorID,
		}); err != nil {
			t.Fatalf("webauthn.ClearCredentials(): %v", err)
		}
		if _, err := chromedp.Call(ctx, webauthn.SetAutomaticPresenceSimulation, webauthn.SetAutomaticPresenceSimulationParams{
			AuthenticatorID: authenticatorID,
			Enabled:         true,
		}); err != nil {
			t.Fatalf("webauthn.SetAutomaticPresenceSimulation(): %v", err)
		}
		credsRes, err := chromedp.Call(ctx, webauthn.GetCredentials, webauthn.GetCredentialsParams{
			AuthenticatorID: authenticatorID,
		})
		if err != nil {
			t.Fatalf("webauthn.GetCredentials(): %v", err)
		}
		t.Logf("Credentials: %v", credsRes.Credentials)

		if err := chromedp.Do(ctx,
			chromedp.Navigate("https://devtest.local:8443/tests.html"),
			chromedp.WaitVisible("#done"),
		); err != nil {
			t.Logf("chromedp.Do: %v", err)
		}
		res, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.sshApp.exited`))
		if err != nil {
			t.Logf("chromedp.Run(exited): %v", err)
		}
		output, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.sshApp.term.selectAll(), window.sshApp.term.getSelection()`))
		if err != nil {
			t.Logf("chromedp.Run(output): %v", err)
		}
		t.Log(output)
		t.Log(res)
		if res != "PASS" {
			t.FailNow()
		}
	})

	// The tests of the javascript code, in docroot/jstest.
	t.Run("JS Tests", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		ctx, cancel = remote.NewAllocator(ctx, *withChromeDP)
		defer cancel()

		var eventWG sync.WaitGroup
		defer eventWG.Wait()
		ctx, cancel = chromedp.NewContext(ctx,
			chromedp.WithErrorf(t.Logf),
			chromedp.WithLogf(t.Logf),
		)
		defer cancel()

		listenEvents(&eventWG, chromedp.Console(ctx), func(m chromedp.ConsoleMessage) {
			if m.IsException() {
				t.Errorf("Exception: * %s", m.Text)
			}
		})

		if err := chromedp.Do(ctx,
			chromedp.Navigate("https://devtest.local:8443/jstest.html"),
			chromedp.WaitVisible("#done"),
		); err != nil {
			t.Fatalf("chromedp.Do: %v", err)
		}
		res, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify(window.jsTest)`))
		if err != nil {
			t.Fatalf("chromedp.Run(jsTest): %v", err)
		}
		var results struct {
			Results []struct {
				Name  string `json:"name"`
				OK    bool   `json:"ok"`
				MS    int    `json:"ms"`
				Error string `json:"error"`
				// Skipped is why the test skipped, if it did.
				Skipped *string `json:"skipped"`
			} `json:"results"`
			Passed int `json:"passed"`
			Failed int `json:"failed"`
		}
		if err := json.Unmarshal([]byte(res), &results); err != nil {
			t.Fatalf("results %q: %v", res, err)
		}
		for _, r := range results.Results {
			if r.OK && r.Skipped != nil {
				t.Logf("SKIP %s (%dms): %s", r.Name, r.MS, *r.Skipped)
			} else if r.OK {
				t.Logf("PASS %s (%dms)", r.Name, r.MS)
			} else {
				t.Errorf("FAIL %s (%dms)\n%s", r.Name, r.MS, r.Error)
			}
		}
		if results.Passed == 0 {
			t.Error("no tests ran")
		}
		t.Logf("%d passed, %d failed", results.Passed, results.Failed)
	})
}

func listenEvents[E any](wg *sync.WaitGroup, seq iter.Seq2[E, error], fn func(E)) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ev, err := range seq {
			if err != nil {
				return
			}
			fn(ev)
		}
	}()
}

var _ net.Conn = (*netConn)(nil)

type netConn struct {
	conn *websocket.Conn
	buf  []byte
}

func (c *netConn) Close() error {
	return c.conn.Close()
}

func (c *netConn) Read(b []byte) (int, error) {
	if len(c.buf) == 0 {
		_, p, err := c.conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		c.buf = p
	}
	n := copy(b, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *netConn) Write(b []byte) (int, error) {
	return len(b), c.conn.WriteMessage(websocket.BinaryMessage, b)
}

func (c *netConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *netConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *netConn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *netConn) LocalAddr() net.Addr {
	return c.conn.NetConn().LocalAddr()
}

func (c *netConn) RemoteAddr() net.Addr {
	return c.conn.NetConn().RemoteAddr()
}

type sshServer struct {
	t              *testing.T
	mu             sync.Mutex
	authorizedKeys map[string]bool
	config         *ssh.ServerConfig
	dir            string

	authority ssh.Signer
	signer    ssh.Signer
	pubKey    ssh.PublicKey
	// hostKeys are the host keys that the server announces, if any.
	hostKeys []ssh.Signer
}

// withHostKeys returns a server like s that has, and announces, these host keys.
func (s *sshServer) withHostKeys(keys ...ssh.Signer) *sshServer {
	config := &ssh.ServerConfig{
		PublicKeyCallback:           s.config.PublicKeyCallback,
		PasswordCallback:            s.config.PasswordCallback,
		KeyboardInteractiveCallback: s.config.KeyboardInteractiveCallback,
	}
	for _, k := range keys {
		config.AddHostKey(k)
	}
	return &sshServer{
		t:              s.t,
		authorizedKeys: make(map[string]bool),
		dir:            s.dir,
		config:         config,
		hostKeys:       keys,
	}
}

func newSSHServer(t *testing.T, dir string, hostCert, passwordAuth bool) (*sshServer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519.GenerateKey: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("ssh.NewPublicKey: %w", err)
	}
	authority, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ssh.NewSignerFromKey: %w", err)
	}
	signer := authority
	if hostCert {
		cert := &ssh.Certificate{
			Key:         sshPub,
			Serial:      0x12345,
			CertType:    ssh.HostCert,
			KeyId:       "test-server",
			ValidBefore: ssh.CertTimeInfinity,
			ValidPrincipals: []string{
				"test-server",
				"myserver.example.com",
				// Used by TestJumpHosts.
				"foo",
				"bar",
				"baz",
			},
		}
		if err := cert.SignCert(rand.Reader, authority); err != nil {
			t.Fatalf("unable to create signer cert: %v", err)
		}
		certSigner, err := ssh.NewCertSigner(cert, authority)
		if err != nil {
			return nil, fmt.Errorf("ssh.NewCertSigner: %w", err)
		}
		signer = certSigner
	}

	server := &sshServer{
		t:              t,
		authorizedKeys: make(map[string]bool),
		dir:            dir,
		authority:      authority,
		signer:         signer,
		pubKey:         sshPub,
	}

	certChecker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(authority.PublicKey().Marshal(), auth.Marshal())
		},
		UserKeyFallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			server.mu.Lock()
			defer server.mu.Unlock()
			t.Logf("PublicKeyCallback: %q", pubKey.Marshal())
			if server.authorizedKeys[string(pubKey.Marshal())] {
				return &ssh.Permissions{
					Extensions: map[string]string{
						"pubkey-fp": ssh.FingerprintSHA256(pubKey),
					},
				}, nil
			}
			return nil, fmt.Errorf("unknown public key for %q", c.User())
		},
	}

	config := &ssh.ServerConfig{
		PublicKeyCallback: certChecker.Authenticate,
		// Remember how the user authenticated, for the auth-info command.
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, sigAlgo string) (*ssh.Permissions, error) {
			return &ssh.Permissions{
				Extensions: map[string]string{
					"auth-info": fmt.Sprintf("key=%s sig=%s", key.Type(), sigAlgo),
				},
			}, nil
		},
	}
	if passwordAuth {
		config.PasswordCallback = func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			t.Logf("PasswordCallback")
			if c.User() == "testuser" && string(password) == "password" {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected for %q", c.User())
		}
	} else {
		config.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			t.Logf("KeyboardInteractiveCallback")
			answers, err := client("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && c.User() == "testuser" && string(answers[0]) == "password" {
				return nil, nil
			}
			return nil, fmt.Errorf("keyboard interactive rejected for %q", c.User())
		}
	}
	config.AddHostKey(signer)
	server.config = config
	return server, nil
}

func (s *sshServer) handle(nConn net.Conn) error {
	sconn, chans, reqs, err := ssh.NewServerConn(nConn, s.config)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	defer wg.Wait()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for req := range reqs {
			if req.Type != hostkeys.ProveRequest {
				req.Reply(false, nil)
				continue
			}
			proof, err := hostkeys.Prove(rand.Reader, sconn.SessionID(), "", s.hostKeys, req.Payload)
			if err != nil {
				s.t.Logf("hostkeys.Prove: %v", err)
			}
			req.Reply(err == nil, proof)
		}
	}()
	if len(s.hostKeys) > 0 {
		sconn.SendRequest(hostkeys.AnnounceRequest, false, hostkeys.Announcement(s.hostKeys))
	}

	for newChannel := range chans {
		s.t.Logf("newChannel type: %s", newChannel.ChannelType())
		switch newChannel.ChannelType() {
		case "direct-tcpip":
			s.handleDirectTCPIP(&wg, newChannel)
		case "session":
			s.handleSession(&wg, sconn, newChannel)
		default:
			newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
	return nil
}

type fakeConn struct {
	io.ReadWriteCloser
}

func (fakeConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (fakeConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (fakeConn) SetDeadline(t time.Time) error {
	return nil
}

func (fakeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

func (fakeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

func (s *sshServer) handleDirectTCPIP(wg *sync.WaitGroup, newChannel ssh.NewChannel) {
	s.t.Logf("port-forward: %q", newChannel.ExtraData())
	channel, requests, err := newChannel.Accept()
	if err != nil {
		s.t.Errorf("Could not accept channel: %v", err)
		return
	}
	wg.Add(1)
	go func(in <-chan *ssh.Request) {
		ssh.DiscardRequests(in)
		wg.Done()
	}(requests)
	s.handle(fakeConn{channel})
}

func (s *sshServer) handleSession(wg *sync.WaitGroup, sconn *ssh.ServerConn, newChannel ssh.NewChannel) {
	channel, requests, err := newChannel.Accept()
	if err != nil {
		s.t.Errorf("Could not accept channel: %v", err)
		return
	}
	wg.Add(1)
	go func(in <-chan *ssh.Request) {
		defer wg.Done()
		var agentForwarded bool
		for req := range in {
			s.t.Logf("request type: %s", req.Type)
			switch req.Type {
			case "auth-agent-req@openssh.com":
				agentForwarded = true
				req.Reply(true, nil)

			case "shell":
				req.Reply(true, nil)
				term := terminal.NewTerminal(channel, "remote> ")

				wg.Add(1)
				go func() {
					defer func() {
						channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						channel.Close()
						wg.Done()
					}()
					for {
						line, err := term.ReadLine()
						if err != nil || line == "exit" {
							break
						}
					}
				}()

			case "exec":
				req.Reply(true, nil)
				if len(req.Payload) > 4 && string(req.Payload[4:]) == "agent-test" {
					s.agentTest(channel, sconn, agentForwarded)
				} else if len(req.Payload) > 4 && string(req.Payload[4:]) == "auth-info" {
					info := "no public key"
					if sconn.Permissions != nil && sconn.Permissions.Extensions["auth-info"] != "" {
						info = sconn.Permissions.Extensions["auth-info"]
					}
					fmt.Fprintf(channel, "auth-info: %s\n", info)
				} else if len(req.Payload) > 4 {
					fmt.Fprintf(channel, "exec: %s\n", req.Payload[4:])
				}
				channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
				channel.Close()

			case "subsystem":
				if len(req.Payload) < 4 || string(req.Payload[4:]) != "sftp" {
					req.Reply(false, nil)
					return
				}
				req.Reply(true, nil)
				wg.Add(1)
				go func() {
					defer wg.Done()
					server, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(s.dir))
					if err != nil {
						s.t.Error(err)
						return
					}
					if err := server.Serve(); err != nil {
						if err != io.EOF {
							s.t.Error("sftp server completed with error:", err)
							return
						}
					}
					server.Close()
					s.t.Log("sftp client exited session.")
				}()

			default:
				req.Reply(false, nil)
			}
		}
	}(requests)
}

// agentTest uses the forwarded agent and reports what happened.
func (s *sshServer) agentTest(w io.Writer, sconn *ssh.ServerConn, forwarded bool) {
	if !forwarded {
		fmt.Fprintf(w, "agent-test: agent not forwarded\n")
		return
	}
	ch, reqs, err := sconn.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		fmt.Fprintf(w, "agent-test: %v\n", err)
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	client := agent.NewClient(ch)
	keys, err := client.List()
	if err != nil || len(keys) == 0 {
		fmt.Fprintf(w, "agent-test: list: %d keys, %v\n", len(keys), err)
		return
	}
	fmt.Fprintf(w, "agent-test: list: %d keys\n", len(keys))
	if sig, err := client.Sign(keys[0], []byte("data")); err != nil {
		fmt.Fprintf(w, "agent-test: sign: %v\n", err)
	} else {
		fmt.Fprintf(w, "agent-test: sign: ok (%s)\n", sig.Format)
	}
	if sig, err := client.SignWithFlags(keys[0], []byte("data"), agent.SignatureFlagRsaSha512); err != nil {
		fmt.Fprintf(w, "agent-test: sign-sha512: %v\n", err)
	} else {
		fmt.Fprintf(w, "agent-test: sign-sha512: ok (%s)\n", sig.Format)
	}
	fmt.Fprintf(w, "agent-test: lock: %v\n", client.Lock([]byte("x")))
	fmt.Fprintf(w, "agent-test: removeall: %v\n", client.RemoveAll())
}
