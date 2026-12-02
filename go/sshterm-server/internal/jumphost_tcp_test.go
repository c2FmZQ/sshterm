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
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

// fakeAcceptListener returns the queued errors from Accept before
// delegating to the wrapped listener.
type fakeAcceptListener struct {
	net.Listener
	mu    sync.Mutex
	errs  []error
	calls int
}

func (l *fakeAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func (l *fakeAcceptListener) Calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func newJumpTestServer(t *testing.T, setOpts func(*Options), errs ...error) (*Server, *fakeAcceptListener) {
	t.Helper()
	_, _, pubKeyLine := generateTestSSHKey(t)
	akFile := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(akFile, []byte(`permitopen="*:22" `+pubKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Addr:               "127.0.0.1:0",
		JumpAddr:           "127.0.0.1:0",
		AuthorizedKeysFile: akFile,
		Logger:             log.New(io.Discard, "", 0),
	}
	if setOpts != nil {
		setOpts(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fake := &fakeAcceptListener{errs: errs}
	srv.listenJump = func(network, address string) (net.Listener, error) {
		l, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		fake.Listener = l
		return fake, nil
	}
	return srv, fake
}

func waitJumpAddr(t *testing.T, srv *Server) string {
	t.Helper()
	for range 200 {
		if a := srv.JumpAddr(); a != nil {
			return a.String()
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("TCP jump host did not start listening")
	return ""
}

// readServerBanner connects without sending anything, like a client that
// waits for the server's identification string, and reads it.
func readServerBanner(t *testing.T, addr string) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	return bufio.NewReader(conn).ReadString('\n')
}

func temporaryAcceptError() error {
	return &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EMFILE)}
}

func TestJumpHostTCPAcceptTemporaryErrorsAreRetried(t *testing.T) {
	srv, fake := newJumpTestServer(t, nil, temporaryAcceptError(), temporaryAcceptError(), temporaryAcceptError())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()
	waitServerAddr(t, srv, cancel)
	addr := waitJumpAddr(t, srv)

	banner, err := readServerBanner(t, addr)
	if err != nil {
		t.Fatalf("reading banner after temporary accept errors: %v", err)
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Fatalf("banner = %q, want SSH-2.0- prefix", banner)
	}
	if got := fake.Calls(); got < 4 {
		t.Errorf("Accept calls = %d, want >= 4", got)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestJumpHostTCPAcceptPermanentErrorStopsServer(t *testing.T) {
	permErr := errors.New("permanent accept failure")
	srv, _ := newJumpTestServer(t, nil, temporaryAcceptError(), permErr)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(context.Background()) }()

	select {
	case err := <-errCh:
		if !errors.Is(err, permErr) {
			t.Fatalf("Run error = %v, want %v", err, permErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after permanent jump listener error")
	}
	if addr := srv.Addr(); addr != nil {
		if c, err := net.DialTimeout("tcp", addr.String(), time.Second); err == nil {
			c.Close()
			t.Error("expected HTTP listener to be closed after jump listener failure")
		}
	}
}

func TestJumpHostTCPServerBannerNotDelayed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trusted []string
	}{
		{"no trusted proxies", nil},
		{"untrusted peer", []string{"10.10.0.0/16"}},
		// --trusted-proxies only applies to X-Forwarded-For, so the TCP
		// jump host never waits for a PROXY header.
		{"trusted peer", []string{"127.0.0.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newJumpTestServer(t, func(o *Options) { o.TrustedProxies = tc.trusted })
			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() { errCh <- srv.Run(ctx) }()
			defer func() {
				cancel()
				<-errCh
			}()
			waitServerAddr(t, srv, cancel)
			addr := waitJumpAddr(t, srv)

			start := time.Now()
			banner, err := readServerBanner(t, addr)
			if err != nil {
				t.Fatalf("server banner not received promptly: %v", err)
			}
			if !strings.HasPrefix(banner, "SSH-2.0-") {
				t.Fatalf("banner = %q, want SSH-2.0- prefix", banner)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("server banner took %v", d)
			}
		})
	}
}

func TestResolveClientAddrUnknown(t *testing.T) {
	addr := &unknownClientAddr{via: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}}
	if ip := extractAddrIP(addr); ip != nil {
		t.Errorf("extractAddrIP(unknown) = %v, want nil", ip)
	}
	if checkSourceAddress("0.0.0.0/0,::/0", addr) {
		t.Error("unknown client address must never match source-address")
	}
	if got, want := addr.String(), "unknown(via 127.0.0.1:1234)"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestValidateJumpProxyHeaderAndRemoteAddr(t *testing.T) {
	tcpHdr := proxyproto.HeaderProxyFromAddrs(
		2,
		&net.TCPAddr{IP: net.ParseIP("198.51.100.42"), Port: 44444},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222},
	)
	if err := validateJumpProxyHeader(tcpHdr); err != nil {
		t.Errorf("validateJumpProxyHeader(TCPv4) = %v, want nil", err)
	}
	udp4Hdr := proxyproto.HeaderProxyFromAddrs(
		2,
		&net.UDPAddr{IP: net.ParseIP("198.51.100.42"), Port: 44444},
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222},
	)
	if err := validateJumpProxyHeader(udp4Hdr); err != nil {
		t.Errorf("validateJumpProxyHeader(UDPv4) = %v, want nil", err)
	}
	udp6Hdr := proxyproto.HeaderProxyFromAddrs(
		2,
		&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 44444},
		&net.UDPAddr{IP: net.ParseIP("::1"), Port: 2222},
	)
	if err := validateJumpProxyHeader(udp6Hdr); err != nil {
		t.Errorf("validateJumpProxyHeader(UDPv6) = %v, want nil", err)
	}
	if err := validateJumpProxyHeader(&proxyproto.Header{Command: proxyproto.LOCAL, TransportProtocol: proxyproto.UNSPEC}); err != nil {
		t.Errorf("validateJumpProxyHeader(LOCAL) = %v, want nil", err)
	}

	unixAddr := &net.UnixAddr{Net: "unix", Name: "198.51.100.42"}
	if ip := extractAddrIP(unixAddr); ip != nil {
		t.Errorf("extractAddrIP(UnixAddr) = %v, want nil", ip)
	}

	unixHdr := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.UnixStream,
		SourceAddr:        unixAddr,
		DestinationAddr:   &net.UnixAddr{Net: "unix", Name: "/tmp/dst.sock"},
	}
	if err := validateJumpProxyHeader(unixHdr); err == nil {
		t.Error("validateJumpProxyHeader(UnixStream) = nil, want error")
	}

	readRemoteAddr := func(hdr *proxyproto.Header) net.Addr {
		hdrBytes, err := hdr.Format()
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		defer client.Close()
		go func() {
			_, _ = client.Write(hdrBytes)
		}()
		pConn := proxyproto.NewConn(server, proxyproto.WithPolicy(proxyproto.USE))
		jConn := newJumpTCPConn(pConn)
		defer jConn.Close()
		return jConn.RemoteAddr()
	}

	if got := readRemoteAddr(udp4Hdr); !checkSourceAddress("198.51.100.0/24", got) {
		t.Errorf("UDPv4 RemoteAddr() = %T (%v), expected it to match 198.51.100.0/24", got, got)
	}
	if got := readRemoteAddr(unixHdr); func() bool { _, ok := got.(*unknownClientAddr); return !ok }() {
		t.Errorf("UnixStream RemoteAddr() = %T (%v), want *unknownClientAddr", got, got)
	}
}

func TestJumpProxyProtocolOptions(t *testing.T) {
	_, _, pubKeyLine := generateTestSSHKey(t)
	akFile := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(akFile, []byte(`permitopen="*:22" `+pubKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		jumpAddr string
		specs    []string
		wantErr  string
	}{
		{"valid", "127.0.0.1:0", []string{"127.0.0.1, 10.0.0.0/8", "::1"}, ""},
		{"requires jump-addr", "", []string{"127.0.0.1"}, "--jump-proxy-protocol requires --jump-addr"},
		{"invalid IP", "127.0.0.1:0", []string{"not-an-ip"}, "invalid --jump-proxy-protocol"},
		{"invalid CIDR", "127.0.0.1:0", []string{"10.0.0.0/33"}, "invalid --jump-proxy-protocol"},
		{"empty entry", "127.0.0.1:0", []string{"127.0.0.1,"}, "invalid --jump-proxy-protocol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Options{
				Addr:               "127.0.0.1:0",
				JumpAddr:           tc.jumpAddr,
				JumpProxyProtocol:  tc.specs,
				AuthorizedKeysFile: akFile,
				Logger:             log.New(io.Discard, "", 0),
			})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
