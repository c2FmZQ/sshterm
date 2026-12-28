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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/config"
	"github.com/c2FmZQ/sshterm/internal/hostkeys"
)

// writeHostKey saves priv in a new file, and returns the file's name and the
// public key.
func writeHostKey(t *testing.T, name string, priv crypto.PrivateKey) (string, ssh.PublicKey) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return file, signer.PublicKey()
}

func TestJumpHostMultipleHostKeys(t *testing.T) {
	_, ed1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed1File, ed1Pub := writeHostKey(t, "ed1", ed1)
	ed2File, ed2Pub := writeHostKey(t, "ed2", ed2)
	ecFile, ecPub := writeHostKey(t, "ec", ec)
	rsFile, rsPub := writeHostKey(t, "rs", rs)
	all := []ssh.PublicKey{ed1Pub, ed2Pub, ecPub, rsPub}

	_, clientSigner, clientLine := generateTestSSHKey(t)
	akFile := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(akFile, []byte(`permitopen="*:*" `+clientLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := New(Options{
		AuthorizedKeysFile: akFile,
		HostKeyFiles:       []string{ed1File, ecFile, ed1File},
		Logger:             log.New(io.Discard, "", 0),
	}); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("New() with a duplicate key = %v", err)
	}

	var logs bytes.Buffer
	srv, err := New(Options{
		AuthorizedKeysFile: akFile,
		HostKeyFiles:       []string{ed1File, ed2File, ecFile, rsFile},
		Logger:             log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := logs.String(); strings.Count(got, "only announced") != 1 || !strings.Contains(got, ed2File) {
		t.Errorf("unexpected logs %q", got)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// The app gets all the keys from the config.
	resp, err := http.Get(ts.URL + "/config.json")
	if err != nil {
		t.Fatalf("config.json: %v", err)
	}
	defer resp.Body.Close()
	var cfg config.Config
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		t.Fatalf("config.json: %v", err)
	}
	var gotKeys, wantKeys []string
	for _, h := range cfg.Hosts {
		gotKeys = append(gotKeys, h.Name+" "+h.Key)
	}
	for _, k := range all {
		wantKeys = append(wantKeys, cfg.JumpHosts+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	if !slices.Equal(gotKeys, wantKeys) {
		t.Errorf("hosts = %q, want %q", gotKeys, wantKeys)
	}

	for _, tc := range []struct {
		algo string
		want ssh.PublicKey
	}{
		// Not ed2: it is the second key of its type.
		{ssh.KeyAlgoED25519, ed1Pub},
		{ssh.KeyAlgoECDSA384, ecPub},
		{ssh.KeyAlgoRSASHA256, rsPub},
		{ssh.KeyAlgoRSASHA512, rsPub},
	} {
		t.Run(tc.algo, func(t *testing.T) {
			wsConn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/_ws/"+DefaultJumpEndpointName, nil)
			if err != nil {
				t.Fatalf("websocket dial: %v", err)
			}
			defer wsConn.Close()
			conn, chans, reqs, err := ssh.NewClientConn(&wsNetConn{conn: wsConn}, "jump", &ssh.ClientConfig{
				User:              "user",
				Auth:              []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
				HostKeyAlgorithms: []string{tc.algo},
				HostKeyCallback:   ssh.FixedHostKey(tc.want),
			})
			if err != nil {
				t.Fatalf("NewClientConn: %v", err)
			}
			defer conn.Close()
			go func() {
				for c := range chans {
					c.Reject(ssh.Prohibited, "")
				}
			}()

			var req *ssh.Request
			select {
			case req = <-reqs:
			case <-time.After(10 * time.Second):
			}
			if req == nil || req.Type != hostkeys.AnnounceRequest || req.WantReply {
				t.Fatalf("unexpected request %+v", req)
			}
			go ssh.DiscardRequests(reqs)

			got, err := hostkeys.Update(conn, req.Payload, tc.want, []ssh.PublicKey{tc.want})
			if err != nil {
				t.Fatalf("Update: %v", err)
			}
			want := append([]ssh.PublicKey{tc.want}, slices.DeleteFunc(slices.Clone(all), func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), tc.want.Marshal()) })...)
			if !slices.EqualFunc(got, want, func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }) {
				t.Errorf("Update() = %d keys, want %d", len(got), len(want))
			}

			// The server only signs with its own keys, and still works after.
			if ok, reply, err := conn.SendRequest(hostkeys.ProveRequest, true, hostkeys.Announcement([]ssh.Signer{clientSigner})); err != nil || ok || len(reply) > 0 {
				t.Errorf("proof with another key = %v, %q, %v", ok, reply, err)
			}
			if ok, _, err := conn.SendRequest("keepalive@openssh.com", true, nil); err != nil || !ok {
				t.Errorf("keepalive = %v, %v", ok, err)
			}
		})
	}
}
