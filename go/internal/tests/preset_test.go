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
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/app"
)

func TestPresetPersist(t *testing.T) {
	for _, tc := range []bool{true, false} {
		t.Run(fmt.Sprintf("Persist=%v", tc), func(t *testing.T) {
			cfg := *appConfig
			cfg.Persist = &tc
			cfg.Term.Call("writeln", t.Name())
			a, err := app.New(&cfg)
			if err != nil {
				t.Fatalf("app.New: %v", err)
			}
			result := make(chan error)
			go func() {
				result <- a.Run()
			}()
			t.Cleanup(a.Stop)

			var expect string
			if tc {
				expect = "The database is persisted to local storage."
			} else {
				expect = "The database is NOT persisted to local storage."
			}
			script(t, []line{
				{Type: "db persist on\n", Expect: expect},
				{Type: "db persist off\n", Expect: expect},
				{Type: "db persist toggle\n", Expect: expect},
				{Type: "db persist\n", Expect: expect},
				{Expect: prompt},
				{Type: "exit\n"},
			})
			if err := <-result; err != nil {
				t.Fatalf("Run(): %v", err)
			}
		})
	}
}

func TestPresetAuthorities(t *testing.T) {
	cfg := *appConfig
	cfg.Term.Call("writeln", t.Name())

	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()

	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(caKey)
	if err != nil {
		t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(key)

	if err := json.Unmarshal(
		[]byte(`{
			"certificateAuthorities": [{
				"name": "testca",
				"publicKey": "`+strings.TrimSpace(string(caKey))+`",
				"hostnames": ["*.example.com"]}
			],
			"endpoints": [{
				"name": "myserver.example.com",
				"url": "./websocket?cert=true"
			}, {
				"name": "myserver",
				"hostname": "myserver.example.com",
				"url": "./websocket?cert=true"
			}]
		}`),
		&cfg,
	); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Type: "db persist on\n", Expect: prompt},
		{Type: "ca list\n", Expect: `testca ` + regexp.QuoteMeta(fp) + ` \*\.example\.com`},
		{Type: "ssh testuser@myserver.example.com foo\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "ssh testuser@myserver foo\n", Expect: `(?s)Host certificate for myserver \(myserver.example.com\) is trusted.*Password: `},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},

		// The hostname set by the user is kept when the config doesn't
		// have one.
		{Type: "ep add --hostname=foo myserver.example.com ./websocket?cert=true\n", Expect: prompt},

		{Type: "ca remove-hostname testca *.example.com\n", Expect: prompt},
		{Type: "ca add-hostname testca foobar\n", Expect: prompt},
		{Type: "ca list\n", Expect: `testca ` + regexp.QuoteMeta(fp) + ` foobar`},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}

	if a, err = app.New(&cfg); err != nil {
		t.Fatalf("app.New: %v", err)
	}
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Type: "ca list\n", Expect: `testca ` + regexp.QuoteMeta(fp) + ` \*\.example\.com`},
		{Type: "ep list\n", Expect: `myserver\.example\.com +\./websocket\?cert=true +foo `},
		{Type: "ssh testuser@myserver.example.com foo\n", Expect: `(?s)Host certificate for myserver\.example\.com \(foo\) is NOT trusted.*not trusted for hostname "foo".*Choice>`},
		{Type: "2\n", Expect: "Password: "},
		{Type: "password\n", Expect: "exec: foo"},
		{Wait: time.Second, Type: "\n\n"},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestPresetKeys(t *testing.T) {
	cfg := *appConfig
	cfg.Term.Call("writeln", t.Name())

	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()

	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}

	if err := json.Unmarshal(
		[]byte(`{
			"certificateAuthorities": [{
				"name": "testca",
				"publicKey": "`+strings.TrimSpace(string(caKey))+`",
				"hostnames": ["*.example.com", "baz"]}
			],
			"jumpHosts": "myserver.example.com",
			"endpoints": [{
				"name": "myserver.example.com",
				"url": "./websocket?cert=true"
			}],
			"generateKeys": [{
				"name": "foo",
				"identityProvider": "./cert",
				"addToAgent": true
			}]
		}`),
		&cfg,
	); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	// Use a new database to start without keys.
	cfg.DBName = fmt.Sprintf("test-preset-keys-%d", time.Now().UnixNano())

	// The key is generated the first time only.
	var fingerprints []string
	for range 2 {
		a, err := app.New(&cfg)
		if err != nil {
			t.Fatalf("app.New: %v", err)
		}
		result := make(chan error)
		go func() {
			result <- a.Run()
		}()
		t.Cleanup(a.Stop)

		script(t, []line{
			{Type: "ssh testuser@myserver.example.com foo\n", Expect: `(?s)Host certificate for myserver.example.com is trusted.\r\n.*exec: foo`},
			{Wait: time.Second, Type: "\n\n"},

			// "baz" is not an endpoint, so it connects via preset jumpHosts ("myserver.example.com").
			{Type: "ssh testuser@baz via-preset-jump\n", Expect: `(?s)\[1\] Connecting testuser@myserver\.example\.com.*\[2\] Connecting testuser@baz.*Host certificate for baz is trusted\.\r\n.*exec: via-preset-jump`},
			{Wait: time.Second, Type: "\n\n"},

			{Type: "keys show foo\n", Expect: `(?s)Fingerprint: (SHA256:[^\r\n]+).*Certificate: ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/=]+\r\n.*Validity:\.+ .* \(UTC\)`, Do: func(m []string) {
				fingerprints = append(fingerprints, m[1])
			}},
			{Expect: prompt},
			{Type: "exit\n"},
		})
		if err := <-result; err != nil {
			t.Fatalf("Run(): %v", err)
		}
	}
	if fingerprints[0] != fingerprints[1] {
		t.Errorf("key changed after restart: %v", fingerprints)
	}
}

// The generateKeys of the config use the default identity provider like
// "keys generate" does: unset is the default, and "none" is none.
func TestPresetDefaultIDP(t *testing.T) {
	cfg := *appConfig
	cfg.Term.Call("writeln", t.Name())
	if err := json.Unmarshal(
		[]byte(`{
			"identityProvider": "./cert",
			"generateKeys": [
				{"name": "a"},
				{"name": "b", "identityProvider": "none"},
				{"name": "c", "identityProvider": "https://idp.example.com/cert"}
			]
		}`),
		&cfg,
	); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	// Use a new database to start without keys.
	cfg.DBName = fmt.Sprintf("test-preset-idp-%d", time.Now().UnixNano())

	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Type: "set idp\n", Expect: `Default identity provider: \./cert\r\n`},
		{Expect: prompt},
	})
	providers := map[string]string{}
	for _, k := range a.State().Keys {
		providers[k.Name] = k.Provider
	}
	want := map[string]string{"a": "./cert", "b": "", "c": "https://idp.example.com/cert"}
	if !maps.Equal(providers, want) {
		t.Errorf("providers = %v, want %v", providers, want)
	}
	if got := a.State().IDP; got != "./cert" {
		t.Errorf("State().IDP = %q, want ./cert", got)
	}

	// The user's setting comes first.
	script(t, []line{
		{Type: "set idp none\n", Expect: "Default identity provider: <none>"},
		{Type: "set idp\n", Expect: "Default identity provider: <none>"},
		{Expect: prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestSSOReauth(t *testing.T) {
	cfg := *appConfig
	cfg.Term.Call("writeln", t.Name())

	doc := js.Global().Get("document")
	t.Cleanup(func() {
		doc.Set("cookie", "sso_expired=; path=/; max-age=0")
		doc.Set("cookie", "require_csrf=; path=/; max-age=0")
		doc.Set("cookie", "__tlsproxySid=; path=/; max-age=0")
	})

	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()

	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}

	if err := json.Unmarshal(
		[]byte(`{
			"certificateAuthorities": [{
				"name": "testca",
				"publicKey": "`+strings.TrimSpace(string(caKey))+`",
				"hostnames": ["*.example.com"]}
			],
			"endpoints": [{
				"name": "myserver.example.com",
				"url": "./websocket?cert=true"
			}],
			"generateKeys": [{
				"name": "sso-key",
				"identityProvider": "./cert",
				"addToAgent": true
			}]
		}`),
		&cfg,
	); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	cfg.DBName = fmt.Sprintf("test-sso-reauth-%d", time.Now().UnixNano())

	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt, Do: func([]string) {
			// Simulate expired SSO session + stale CSRF cookie when fetching ./cert.
			doc.Set("cookie", "sso_expired=1; path=/")
			doc.Set("cookie", "require_csrf=1; path=/")
			doc.Set("cookie", "__tlsproxySid=stale-sid; path=/")
		}},
		{Type: "ssh testuser@myserver.example.com sso-cert-ok\n", Expect: `Authentication required\. Open login window\? \[Y/n\] `},
		{Type: "\n", Expect: `(?s)Authentication required\. Waiting for login\.\.\..*Host certificate for myserver\.example\.com is trusted\.\r\n.*exec: sso-cert-ok`},
		{Wait: time.Second, Type: "\n\n"},

		{Expect: prompt, Do: func([]string) {
			// Certificate is now cached and valid; simulate expired SSO session on ./websocket.
			doc.Set("cookie", "sso_expired=1; path=/")
		}},
		{Type: "ssh testuser@myserver.example.com sso-ws-ok\n", Expect: `Authentication required\. Open login window\? \[Y/n\] `},
		{Type: "y\n", Expect: `(?s)Authentication required\. Waiting for login\.\.\..*Host certificate for myserver\.example\.com is trusted\.\r\n.*exec: sso-ws-ok`},
		{Wait: time.Second, Type: "\n\n"},

		{Expect: prompt, Do: func([]string) {
			// Declining the login fails the command with the original error.
			doc.Set("cookie", "sso_expired=1; path=/")
		}},
		{Type: "ssh testuser@myserver.example.com sso-declined\n", Expect: `Authentication required\. Open login window\? \[Y/n\] `},
		{Type: "n\n", Expect: `(?s)websocket.*\r\n.*` + prompt},
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}
