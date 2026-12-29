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

//go:build js && wasm

package tests

import (
	"bytes"
	"encoding/binary"
	"io"
	"maps"
	"net/http"
	"syscall/js"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/app"
)

const prompt = "sshterm> "

type line struct {
	Type   string
	Expect string
	Reset  bool
	Do     func([]string)
	Wait   time.Duration
}

func script(t *testing.T, lines []line) {
	t.Helper()
	for n, line := range lines {
		if line.Reset {
			t.Logf("[%2d] Reset", n)
			terminalIO.Reset()
		}
		if line.Wait != 0 {
			t.Logf("[%2d] Wait: %s", n, line.Wait)
			time.Sleep(line.Wait)
		}
		if line.Type != "" {
			t.Logf("[%2d] Type: %q", n, line.Type)
			terminalIO.Type(line.Type)
		}
		if line.Expect != "" {
			t.Logf("[%2d] Expect: %q", n, line.Expect)
			m := terminalIO.Expect(t, line.Expect)
			if line.Do != nil {
				line.Do(m)
			}
		}
	}
}

// script1 waits for the terminal output to match re, and returns the match.
func script1(t *testing.T, re string) string {
	t.Helper()
	var out string
	script(t, []line{{Expect: re, Do: func(m []string) { out = m[0] }}})
	return out
}

func TestHelp(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "help\n", Expect: "(?s)agent.*clear.*db.*keys.*reload.*sftp.*ssh.*> "},
		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The commands that create keys, authorities and endpoints refuse names, and
// URLs, that are empty or only spaces.
func TestEmptyNames(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "keys generate ''\n", Expect: "empty key name"},
		{Expect: prompt},
		{Type: "keys generate '  '\n", Expect: "empty key name"},
		{Expect: prompt},
		{Type: "keys import ' '\n", Expect: "empty key name"},
		{Expect: prompt},
		// Refused before the security key is touched.
		{Type: "keys discover ' '\n", Expect: "empty key name"},
		{Expect: prompt},
		{Type: "ca import ' ' test-server\n", Expect: "empty authority name"},
		{Expect: prompt},
		{Type: "ep add ' ' ./websocket\n", Expect: "invalid endpoint name"},
		{Expect: prompt},
		{Type: "ep add test ' '\n", Expect: "empty endpoint URL"},
		{Expect: prompt},
	})
	waitReady(t, a)

	s := a.State()
	if len(s.Keys) != 0 || len(s.Authorities) != 0 || len(s.Endpoints) != 0 {
		t.Errorf("Keys = %+v, Authorities = %+v, Endpoints = %+v, want none", s.Keys, s.Authorities, s.Endpoints)
	}

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestEndpoint(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep list\n", Expect: "<none>"},
		{Type: "ep add test foobar\n", Expect: prompt},
		{Type: "ep list\n", Expect: "test.*foobar.*n/a"},
		{Type: "ep delete test\n", Expect: prompt},
		{Type: "ep list\n", Expect: "<none>"},
		// The escapes of double quotes can't make control characters
		// in a name, other than tabs and newlines.
		{Type: `ep add "a\x1b[31mb" foobar` + "\n", Expect: `invalid character in "a\\x1b\[31mb"`},
		{Type: "ep list\n", Expect: "<none>"},
		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestKeys(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	downloadCh := fileDownloader.wait()

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "keys list\n", Expect: "<none>"},
		{Type: "keys generate -t ecdsa-sk -b 521 --idp=none test\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: "invalid key length 521"},
		{Expect: prompt},
		{Type: "keys list\n", Expect: "<none>"},
		{Type: "keys generate test\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-ed25519 .* test"},
		{Expect: prompt},
		{Type: "keys change-pass test\n", Expect: "Enter the passphrase"},
		{Type: "foobar\n", Expect: "Enter a NEW passphrase"},
		{Type: "blah\n", Expect: "Re-enter the same new passphrase"},
		{Type: "blah\n", Expect: prompt},
		{Type: "keys export --private test\n", Expect: `Continue\?`},
		{Type: "Y\n"},
	})
	file := <-downloadCh
	if got, want := file.Name, "test.key"; got != want {
		t.Errorf("filename = %q, want %q", got, want)
	}

	fileUploader.enqueue(file.Name, file.Type, int64(len(file.Content)), file.Content)

	script(t, []line{
		{Type: "keys import samekey\n", Expect: "Enter the passphrase for samekey"},
		{Type: "blah\n", Expect: prompt},
		{Type: "keys list\n", Expect: "(?s)ssh-ed25519 .* samekey\r\nssh-ed25519 .* test\r\n"},
		{Expect: prompt},
		{Type: "agent add test\n", Expect: "Enter the passphrase for test:"},
		{Type: "blah\n", Expect: prompt},
		{Type: "agent list\n", Expect: "test"},
		{Expect: prompt},
		{Type: "keys delete test\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "agent list\n", Expect: "<none>"},
		{Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-ed25519 .* samekey\r\n"},
		{Expect: prompt},
		{Type: "agent add samekey\n", Expect: "Enter the passphrase for samekey:"},
		{Type: "blah\n", Expect: prompt},
		{Type: "agent list\n", Expect: "samekey"},
		{Expect: prompt},
		{Type: "agent remove samekey\n", Expect: prompt},
		{Type: "agent list\n", Expect: "<none>"},
		{Expect: prompt},
		{Type: "keys delete samekey\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "keys list\n", Expect: "<none>"},
		{Expect: prompt},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestWebAuthnKeys(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "keys list\n", Expect: "<none>"},
		{Type: "keys generate -t ecdsa-sk --idp=./cert test\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: `sk-ecdsa-sha2-nistp256@openssh\.com .* test`},
		{Expect: prompt},
		{Type: "keys show test\n", Expect: `(?s)Public key:  sk-ecdsa-sha2-nistp256@openssh\.com .* test\r\nFingerprint: SHA256:[^\r\n]+\r\nCertificate: sk-ecdsa-sha2-nistp256-cert-v01@openssh\.com `},
		{Expect: prompt},
		{Type: "keys generate -t ecdsa-sk -b 384 --idp=./cert test384\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: `sk-ecdsa-sha2-nistp384@openssh\.com .* test384`},
		{Expect: prompt},
		{Type: "keys show test384\n", Expect: `(?s)Public key:  sk-ecdsa-sha2-nistp384@openssh\.com .* test384\r\nFingerprint: SHA256:[^\r\n]+\r\nCertificate: sk-ecdsa-sha2-nistp384-cert-v01@openssh\.com `},
		{Expect: prompt},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// Authentication with WebAuthn keys, with and without a certificate. The server
// reports the type of the key, and the format of the signature that it verified.
func TestWebAuthnAuth(t *testing.T) {
	for _, bits := range []string{"256", "384"} {
		t.Run("P-"+bits, func(t *testing.T) {
			a, err := app.New(appConfig)
			if err != nil {
				t.Fatalf("app.New: %v", err)
			}
			result := make(chan error)
			go func() {
				result <- a.Run()
			}()
			t.Cleanup(a.Stop)

			alg := "sk-ecdsa-sha2-nistp" + bits

			script(t, []line{
				{Expect: prompt},
				{Type: "db wipe\n", Expect: `Continue\?`},
				{Type: "Y\n", Expect: prompt},

				// The server knows the public key.
				{Type: "ep add test-server websocket\n", Expect: prompt},
				{Type: "keys generate -t ecdsa-sk -b " + bits + " --idp=none plain\n", Expect: "Enter a passphrase"},
				{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
				{Type: "foobar\n", Expect: prompt},
				{Type: "keys list\n", Expect: alg + `@openssh\.com .* plain\r\n`, Do: func(m []string) {
					pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m[0]))
					if err != nil {
						t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
					}
					resp, err := http.Post("/addkey", "text/pem", bytes.NewReader(pub.Marshal()))
					if err != nil {
						t.Fatalf("http.Post: %v", err)
					}
					resp.Body.Close()
				}},
				{Expect: prompt},
				{Type: "ssh -i plain testuser@test-server auth-info\n", Expect: "Enter the passphrase for plain:"},
				{Type: "foobar\n", Expect: `(?s)Host key for test-server.*Choice>`},
				{Type: "3\n", Expect: `auth-info: key=` + alg + `@openssh\.com sig=webauthn-` + alg + `@openssh\.com\r\n`},
				{Wait: time.Second, Type: "\n\n"},

				// The server knows only the authority that signed the certificate.
				{Type: "ep add foo websocket?cert=true\n", Expect: prompt},
				{Type: "keys generate -t ecdsa-sk -b " + bits + " --idp=./cert withcert\n", Expect: "Enter a passphrase"},
				{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
				{Type: "foobar\n", Expect: prompt},
				{Type: "ssh -i withcert testuser@foo auth-info\n", Expect: "Enter the passphrase for withcert:"},
				{Type: "foobar\n", Expect: `(?s)Host certificate for foo is NOT trusted.*3- Continue, and trust this authority.*Choice>`},
				{Type: "3\n", Expect: `auth-info: key=` + alg + `-cert-v01@openssh\.com sig=webauthn-` + alg + `@openssh\.com\r\n`},
				{Wait: time.Second, Type: "\n\n"},

				{Expect: prompt},
				{Type: "exit\n"},
			})

			if err := <-result; err != nil {
				t.Fatalf("Run(): %v", err)
			}
		})
	}
}

// The default identity provider of the new keys.
func TestDefaultIDP(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "set idp\n", Expect: "Default identity provider: <none>"},
		{Type: "set idp ./cert\n", Expect: `Default identity provider: \./cert\r\n`},
		{Type: "set idp 'https://a b'\n", Expect: "invalid identity provider"},
		{Type: "set idp\n", Expect: `Default identity provider: \./cert\r\n`},
		{Type: "keys generate k1\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: `New key "k1" added\r\nIdentity provider: \./cert\r\n`},
		{Type: "keys generate --idp=none k2\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: `New key "k2" added`},
		{Expect: prompt},
		{Type: "keys generate --idp=https://idp.example.com/cert k3\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: `Identity provider: https://idp\.example\.com/cert\r\n`},
		{Type: "keys generate --idp='https://a b' k4\n", Expect: "invalid identity provider"},
		// "none" with tab completion.
		{Type: "set idp no\t\n", Expect: "Default identity provider: <none>"},
		{Type: "keys generate k5\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: `New key "k5" added`},
		{Expect: prompt},
	})
	providers := map[string]string{}
	for _, k := range a.State().Keys {
		providers[k.Name] = k.Provider
	}
	want := map[string]string{"k1": "./cert", "k2": "", "k3": "https://idp.example.com/cert", "k5": ""}
	if !maps.Equal(providers, want) {
		t.Errorf("providers = %v, want %v", providers, want)
	}

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestDB(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	downloadCh := fileDownloader.wait()

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test websocket\n", Expect: prompt},
		{Type: "ep list\n", Expect: "test .* websocket"},
		{Type: "keys generate test\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-ed25519 .* test"},
		{Expect: prompt},
		{Type: "agent add test\n", Expect: "Enter the passphrase for test:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "agent list\n", Expect: "test"},
		// CTRL-ALT-W triggers db wipe but waits for confirmation instead of auto-confirming.
		{Expect: prompt, Do: func([]string) {
			terminalIO.Reset()
			appConfig.Term.Call("input", "\x1b\x17", true)
		}},
		{Expect: `Continue\?`},
		// Shortcuts (like CTRL-L) are ignored while inside a sub-prompt.
		{Type: "\x0cn\n", Expect: prompt},
		{Type: "ep list\n", Expect: "test .* websocket"},
		{Expect: prompt},
		{Type: "db backup --iter=1000\n", Expect: `(?s)invalid iter value.*sshterm> `},
		{Type: "db backup\n", Expect: "Enter a passphrase for the backup:"},
		{Type: "foobar\n", Expect: "Enter the same passphrase:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep list\n", Expect: "<none>"},
		{Type: "keys list\n", Expect: "<none>"},
		{Type: "agent list\n", Expect: "<none>"},
		{Expect: prompt},
	})
	file := <-downloadCh
	if len(file.Content) < 40 {
		t.Fatalf("backup file too short: %d", len(file.Content))
	}
	if got, want := binary.BigEndian.Uint32(file.Content[12:16]), uint32(600000); got != want {
		t.Errorf("backup iterations = %d, want %d", got, want)
	}

	fileUploader.enqueue(file.Name, file.Type, int64(len(file.Content)), file.Content)

	script(t, []line{
		{Type: "db restore\n", Expect: "Enter the passphrase for the backup:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "ep list\n", Expect: "test .* websocket"},
		{Type: "keys list\n", Expect: "ssh-ed25519 .* test"},
		{Type: "agent list\n", Expect: "<none>"},
		{Expect: prompt},
		{Type: "agent add test\n", Expect: "Enter the passphrase for test:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "agent list\n", Expect: "test"},
		{Expect: prompt},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestSSH(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	txt := []byte("Hello World!")
	fileUploader.enqueue("hello.txt", "text/plain", int64(len(txt)), txt)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		// Invalid endpoints.
		{Type: "ep add bad-url ws://[invalid\n", Expect: prompt},
		{Type: "ssh testuser@bad-url\n", Expect: `(?s)websocket: .*sshterm> `},
		{Type: "ep add text-message websocket?text=true\n", Expect: prompt},
		{Type: "ssh testuser@text-message\n", Expect: `(?s)websocket: unexpected message type.*sshterm> `},

		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "ssh testuser@test-server\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "remote> "},
		{Type: "exit\n", Expect: prompt},
		{Wait: time.Second, Type: "\n\n"},

		{Type: "ep add pw-server websocket?pw=true\n", Expect: prompt},
		{Type: "ssh testuser@pw-server\n", Expect: `(?s)Host key for pw-server.*Choice>`},
		{Type: "3\n", Expect: `testuser@pw-server.*'s password: `},
		{Type: "wrongpass\n", Expect: `testuser@pw-server.*'s password: `},
		{Type: "password\n", Expect: "remote> "},
		{Type: "exit\n", Expect: prompt},
		{Wait: time.Second, Type: "\n\n"},

		{Type: "keys generate test\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-ed25519 .* test\r\n", Do: func(m []string) {
			t.Logf("Add key: %s", m[0])
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m[0]))
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
			}
			if _, err := http.Post("/addkey", "text/pem", bytes.NewReader(pub.Marshal())); err != nil {
				t.Fatalf("http.Post: %v", err)
			}
		}},
		{Type: "ssh -i test testuser@test-server\n", Expect: "Enter the passphrase for test:"},
		{Type: "foobar\n", Expect: "remote> "},
		{Type: "exit\n", Expect: prompt},
		{Wait: time.Second, Type: "\n\n"},

		{Type: "agent add test\n", Expect: "Enter the passphrase for test:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "ssh testuser@test-server\n", Expect: "remote> "},
		{Type: "exit\n", Expect: prompt},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "ssh testuser@test-server foo bar\n", Expect: "exec: foo bar"},
		{Wait: time.Second, Type: "\n\n"},

		// The forwarded agent can only list keys and sign.
		{Type: "ssh -A testuser@test-server agent-test\n", Expect: `\[agent\] test-server requested a signature with key "test"`},
		{Expect: `(?s)agent-test: sign: ok.*agent-test: lock: agent: failure.*agent-test: removeall: agent: failure`},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "agent list\n", Expect: `(?s)test .*sshterm> `},

		{Type: "sftp testuser@test-server\n", Expect: "sftp> "},
		{Type: "put .\n", Expect: "100%"},
		{Type: "exit\n"},

		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestDownload(t *testing.T) {
	if js.Global().Get("navigator").Get("serviceWorker").IsUndefined() {
		t.Skip("Service Worker not available")
	}
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	txt := []byte("Hello World!")
	fileUploader.enqueue("hello-again.txt", "text/plain", int64(len(txt)), txt)

	downloadCh := fileDownloader.wait()

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "sftp testuser@test-server\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "sftp> "},
		{Type: "put\n", Expect: "100%"},

		{Type: "get hello-again.txt\n", Expect: "100%"},
		{Expect: "sftp> "},
	})
	file := <-downloadCh
	if got, want := file.Name, "hello-again.txt"; got != want {
		t.Errorf("filename = %q, want %q", got, want)
	}

	// Empty file.
	fileUploader.enqueue("empty.txt", "text/plain", 0, nil)
	downloadCh = fileDownloader.wait()
	script(t, []line{
		{Type: "put\n", Expect: "100%"},
		{Type: "get empty.txt\n", Expect: "100%"},
		{Expect: "sftp> "},
	})
	file = <-downloadCh
	if got, want := file.Name, "empty.txt"; got != want {
		t.Errorf("filename = %q, want %q", got, want)
	}
	if len(file.Content) != 0 {
		t.Errorf("content = %q, want empty", file.Content)
	}

	// Non-ASCII file name.
	txt = []byte("Hello €!")
	fileUploader.enqueue("héllo-€.txt", "text/plain", int64(len(txt)), txt)
	downloadCh = fileDownloader.wait()
	script(t, []line{
		{Type: "put\n", Expect: "100%"},
		{Type: "get héllo-€.txt\n", Expect: "100%"},
		{Expect: "sftp> "},
	})
	file = <-downloadCh
	if got, want := file.Name, "héllo-€.txt"; got != want {
		t.Errorf("filename = %q, want %q", got, want)
	}
	if got, want := string(file.Content), string(txt); got != want {
		t.Errorf("content = %q, want %q", got, want)
	}

	// The server reports a size of 0 for files in /proc, even though they
	// have content.
	downloadCh = fileDownloader.wait()
	script(t, []line{
		{Type: "get /proc/self/status\n", Expect: "100%"},
		{Expect: "sftp> "},
		{Type: "exit\n"},

		{Expect: prompt},
		{Type: "exit\n"},
	})
	file = <-downloadCh
	if got, want := file.Name, "status"; got != want {
		t.Errorf("filename = %q, want %q", got, want)
	}
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestHostCerts(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()

	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	t.Logf("ca key: %s", caKey)

	fileUploader.enqueue("testca.pub", "text/plain", int64(len(caKey)), caKey)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ca import testca test-server\n", Expect: prompt},
		{Type: "ca list\n", Expect: prompt},
		{Type: "ep add test-server websocket?cert=true\n", Expect: prompt},
		{Type: "ssh testuser@test-server foo\n", Expect: `Host certificate for test-server is trusted`},
		{Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// The certificate's principals don't include fooserver.
		{Type: "ep add fooserver websocket?cert=true\n", Expect: prompt},
		{Type: "ca add-hostname testca fooserver\n", Expect: prompt},
		{Type: "ssh testuser@fooserver foo\n", Expect: `(?s)Host certificate for fooserver is NOT trusted.*not valid for hostname "fooserver".*Choice>`},
		{Type: "\n", Expect: prompt},

		{Type: "ssh testuser@fooserver foo\n", Expect: `(?s)Host certificate for fooserver is NOT trusted.*Choice>`},
		{Type: "2\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// Use one of the certificate's principals that the CA is trusted for as the endpoint's hostname.
		{Type: "ssh testuser@fooserver foo\n", Expect: `(?s)Host certificate for fooserver is NOT trusted.*` +
			`3- Continue, and set the hostname of endpoint fooserver to test-server\..*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "ep list\n", Expect: `fooserver +websocket\?cert=true +test-server `},
		{Type: "ssh testuser@fooserver foo\n", Expect: `Host certificate for fooserver \(test-server\) is trusted`},
		{Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// Endpoint with a hostname.
		{Type: "ep add --hostname=myserver.example.com alias websocket?cert=true\n", Expect: prompt},
		{Type: "ssh testuser@alias foo\n", Expect: `(?s)Host certificate for alias \(myserver.example.com\) is NOT trusted.*` +
			`not trusted for hostname myserver\.example\.com.*3- Continue, and trust this authority.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "ssh testuser@alias foo\n", Expect: `Host certificate for alias \(myserver.example.com\) is trusted`},
		{Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// Endpoint with a host:port hostname matches CA trusted for myserver.example.com.
		{Type: "ep add --hostname=myserver.example.com:2222 alias-port websocket?cert=true\n", Expect: prompt},
		{Type: "ssh testuser@alias-port foo\n", Expect: `Host certificate for alias-port \(myserver\.example\.com:2222\) is trusted`},
		{Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// The authority isn't trusted for test-server.
		{Type: "ca remove-hostname testca test-server\n", Expect: prompt},
		{Type: "ssh testuser@test-server foo\n", Expect: `(?s)Host certificate for test-server is NOT trusted.*3- Continue, and trust this authority.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		{Type: "ssh testuser@test-server foo\n", Expect: `Host certificate for test-server is trusted`},
		{Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		{Type: "ca list\n", Expect: "test-server"},

		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestJumpHosts(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()

	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	t.Logf("ca key: %s", caKey)

	fileUploader.enqueue("testca.pub", "text/plain", int64(len(caKey)), caKey)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ca import testca foo bar baz\n", Expect: prompt},
		{Type: "ep add foo websocket?cert=true\n", Expect: prompt},
		{Type: "ssh -J foo,bar testuser@baz hello\n"},
		{Expect: `(?s)Host certificate for foo is trusted.*Password: `},
		{Type: "password\n"},
		{Expect: `(?s)Host certificate for bar is trusted.*Password: `},
		{Type: "password\n"},
		{Expect: `(?s)Host certificate for baz is trusted.*Password: `},
		{Type: "password\n", Expect: "exec: hello"},
		{Wait: time.Second, Type: "\n\n"},

		// Default jump-hosts via `set jump-hosts`.
		{Type: "set jump-hosts\n", Expect: "Default jump hosts: <none>"},
		{Expect: prompt},
		{Type: "set jump-hosts foo\n", Expect: "Default jump hosts: foo"},
		{Expect: prompt},
		// Target "baz" is not an endpoint, so it uses default jump host "foo".
		{Type: "ssh testuser@baz hello\n"},
		{Expect: `(?s)\[1\] Connecting testuser@foo.*Host certificate for foo is trusted.*Password: `},
		{Type: "password\n"},
		{Expect: `(?s)\[2\] Connecting testuser@baz.*Host certificate for baz is trusted.*Password: `},
		{Type: "password\n", Expect: "exec: hello"},
		{Wait: time.Second, Type: "\n\n"},

		// Target "foo" is a configured endpoint, so it connects directly without jumping.
		{Type: "ssh testuser@foo direct-hello\n"},
		{Expect: `(?s)Host certificate for foo is trusted.*Password: `},
		{Type: "password\n", Expect: "exec: direct-hello"},
		{Wait: time.Second, Type: "\n\n"},

		// "-J none" and "--jump-hosts=none" (with tab completion) bypass the default jump host.
		{Type: "ssh -J none testuser@baz hello\n", Expect: `unknown endpoint "baz"`},
		{Expect: prompt},
		{Type: "ssh --jump-hosts=no\ttestuser@baz hello\n", Expect: `unknown endpoint "baz"`},
		{Expect: prompt},
		// "--jump-hosts=user@<endpoint>" tab-completes the endpoint name.
		{Type: "ssh --jump-hosts=testuser@f\ttestuser@baz hello\n"},
		{Expect: `(?s)\[1\] Connecting testuser@foo.*Host certificate for foo is trusted.*Password: `},
		{Type: "password\n"},
		{Expect: `(?s)\[2\] Connecting testuser@baz.*Host certificate for baz is trusted.*Password: `},
		{Type: "password\n", Expect: "exec: hello"},
		{Wait: time.Second, Type: "\n\n"},

		// Clearing default jump-hosts with "set jump-hosts none" (with tab completion).
		{Type: "set jump-hosts no\t\n", Expect: "Default jump hosts: <none>"},
		{Expect: prompt},
		{Type: "ssh testuser@baz hello\n", Expect: `unknown endpoint "baz"`},
		{Expect: prompt},

		// Empty jump-host segments are rejected.
		{Type: "set jump-hosts ,\n", Expect: "invalid jump-hosts"},
		{Expect: prompt},
		{Type: "set jump-hosts foo,\n", Expect: "invalid jump-hosts"},
		{Expect: prompt},
		{Type: "ssh -J , testuser@foo hello\n", Expect: `invalid jump host in ","`},

		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestSFTP(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	txt := []byte("Hello World!")
	fileUploader.enqueue("hello.txt", "text/plain", int64(len(txt)), txt)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "sftp testuser@test-server\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "sftp> "},
		{Type: "mkdir test\n", Expect: "sftp> "},
		{Type: "put test\n", Expect: "100%"},
		{Type: "cd test\n", Expect: "sftp> "},
		{Type: "ls -l\n", Expect: "(?s) hello.txt.*sftp> "},
		{Type: "mv hello.txt hello-world.txt\n", Expect: "sftp> "},
		{Type: "ls -l\n", Expect: "(?s) hello-world.txt.*sftp> "},
		{Type: "cd ..\n", Expect: "sftp> "},
		{Type: "ls -l test\n", Expect: "(?s) hello-world.txt.*sftp> "},
		{Type: "rm test/*\n", Expect: "sftp> "},
		{Type: "rmdir test\n", Expect: "sftp> "},
		{Type: "ls -l test\n", Expect: `(?s)\r\ntest: file does not exist.*sftp> `},
	})

	// File names from the server are sanitized, and uploaded file names have directory components stripped.
	fileUploader.enqueue("../sub/evil\x1b[31m.txt", "text/plain", int64(len(txt)), txt)
	script(t, []line{
		{Type: "put\n", Expect: "100%"},
		{Type: "ls\n", Expect: `(?s)"evil\\x1b\[31m\.txt".*sftp> `},
		{Type: "rm evil*\n", Expect: "sftp> "},
	})

	// Remote file names starting with '-' expanded by globs must not be parsed as flags.
	fileUploader.enqueue("-l", "text/plain", int64(len(txt)), txt)
	script(t, []line{
		{Type: "mkdir flagtest\n", Expect: "sftp> "},
		{Type: "cd flagtest\n", Expect: "sftp> "},
		{Type: "put\n", Expect: "100%"},
		{Type: "ls *\n", Expect: `(?s)-l\r\n.*sftp> `},
		{Type: "rm *\n", Expect: "sftp> "},
		{Type: "cd ..\n", Expect: "sftp> "},
		{Type: "rmdir flagtest\n", Expect: "sftp> "},
	})

	// A file named "~" is not the home directory, whether it's typed as
	// "./~", expanded by a glob, or the base name of an uploaded or moved
	// file. If any of these resolved to the home directory, "dir", which
	// is in the home directory, would be gone at the end.
	fileUploader.enqueue("~", "text/plain", int64(len(txt)), txt)
	script(t, []line{
		{Type: "mkdir tildetest\n", Expect: "sftp> "},
		{Type: "put tildetest\n", Expect: "100%"},
		{Type: "cd tildetest\n", Expect: "sftp> "},
		{Type: "mkdir dir\n", Expect: "sftp> "},
		{Type: "mv ./~ dir\n", Expect: "sftp> "},
		// Shown as it would be typed, see shellwords.QuoteName.
		{Type: "ls dir\n", Expect: "(?s)ls dir\r\n\\./~\r\n.*sftp> "},
		{Type: "mkdir ./~\n", Expect: "sftp> "},
		{Type: "cd ./~\n", Expect: `~/tildetest/~\x1b\[1;32m sftp> `},
		{Type: "cd ..\n", Expect: `~/tildetest\x1b\[1;32m sftp> `},
		{Type: "rm -R ./~*\n", Expect: "sftp> "},
		{Type: "ls\n", Expect: "(?s)ls\r\ndir/?\r\n.*sftp> "},
		{Type: "rm -R dir\n", Expect: "sftp> "},
		{Type: "cd ~\n", Expect: `~\x1b\[1;32m sftp> `},
		{Type: "rmdir tildetest\n", Expect: "sftp> "},
		{Type: "exit\n"},

		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}
