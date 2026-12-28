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

//go:build js && wasm

package tests

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/app"
	"github.com/c2FmZQ/sshterm/internal/indexeddb"
)

// colorPrompt is the prompt, right after the output of a command.
const colorPrompt = `\x1b\[32m` + prompt

// multiKeysHostKeys returns the ed25519 and the ecdsa host keys of the test
// server that has several, in the authorized_keys format.
func multiKeysHostKeys(t *testing.T) (ed25519Key, ecdsaKey string) {
	t.Helper()
	resp, err := http.Get("/hostkeys")
	if err != nil {
		t.Fatalf("/hostkeys: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	for line := range strings.Lines(string(body)) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, ssh.KeyAlgoED25519+" "):
			ed25519Key = line
		case strings.HasPrefix(line, ssh.KeyAlgoECDSA256+" "):
			ecdsaKey = line
		}
	}
	if ed25519Key == "" || ecdsaKey == "" {
		t.Fatalf("unexpected host keys %q", body)
	}
	return ed25519Key, ecdsaKey
}

// runHostKeysTest runs lines with a new database that has the endpoint multi,
// and these known host keys.
func runHostKeysTest(t *testing.T, hosts []string, lines []line) {
	t.Helper()
	runHostKeysTestDB(t, newHostKeysDBName(), hosts, lines)
}

func newHostKeysDBName() string {
	return fmt.Sprintf("test-host-keys-%d", time.Now().UnixNano())
}

func runHostKeysTestDB(t *testing.T, dbName string, hosts []string, lines []line) {
	t.Helper()
	cfg := *appConfig
	cfg.DBName = dbName
	cfg.Endpoints = append(cfg.Endpoints, struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Hostname string `json:"hostname,omitempty"`
	}{Name: "multi", URL: "./websocket?multikeys=true"})
	cfg.Hosts = nil
	for _, key := range hosts {
		cfg.Hosts = append(cfg.Hosts, struct {
			Name string `json:"name"`
			Key  string `json:"key,omitempty"`
		}{Name: "multi", Key: key})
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
	script(t, append(slices.Clone(lines), line{Type: "exit\n"}))
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// A server that has a trusted key uses it, whatever its other keys are.
func TestKnownHostKeyIsPreferred(t *testing.T) {
	appConfig.Term.Call("writeln", t.Name())
	ed25519Key, ecdsaKey := multiKeysHostKeys(t)
	for _, key := range []string{ed25519Key, ecdsaKey} {
		runHostKeysTest(t, []string{key}, []line{
			{Expect: prompt},
			{Type: "ssh testuser@multi hello\n", Expect: `Host key for multi is trusted\.[^$]*password: `},
			{Type: "password\n", Expect: `exec: hello`},
			{Wait: time.Second, Type: "\n\n"},
			{Expect: prompt},
			// The known keys of the hosts in the config don't change.
			{Type: "hosts list\n", Expect: `(?s)Host key fingerprint\r\n` + hostKeyLine(t, key) + colorPrompt},
		})
	}
}

// hostKeyLine returns a regexp for the line of `hosts list` for a key of multi.
func hostKeyLine(t *testing.T, key string) string {
	t.Helper()
	return `multi ` + regexp.QuoteMeta(hostKeyFingerprint(t, key)+" ("+strings.Fields(key)[0]+")") + `\r\n`
}

func hostKeyFingerprint(t *testing.T, key string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey(%q): %v", key, err)
	}
	return ssh.FingerprintSHA256(pub)
}

// The keys of a host in the config are all known.
func TestPresetHostKeys(t *testing.T) {
	appConfig.Term.Call("writeln", t.Name())
	ed25519Key, ecdsaKey := multiKeysHostKeys(t)
	runHostKeysTest(t, []string{ed25519Key, "invalid", ecdsaKey, ed25519Key}, []line{
		{Expect: `(?s)hosts\[1\]: .*` + prompt},
		{Type: "hosts list\n", Expect: `(?s)Host key fingerprint\r\n` + hostKeyLine(t, ed25519Key) + hostKeyLine(t, ecdsaKey) + colorPrompt},
	})
}

// hostKeySession returns the lines of a session with multi. choice is the answer
// when the host key isn't trusted, if any.
func hostKeySession(choice, expect string) []line {
	var lines []line
	if choice != "" {
		lines = []line{
			{Type: "ssh testuser@multi\n", Expect: expect + `.*Choice> `},
			{Type: choice + "\n", Expect: `password: `},
		}
	} else {
		lines = []line{{Type: "ssh testuser@multi\n", Expect: expect + `.*password: `}}
	}
	return append(lines,
		line{Type: "password\n", Expect: "remote> "},
		line{Wait: time.Second, Type: "exit\n", Expect: prompt},
		line{Wait: time.Second, Type: "\n\n"},
		line{Expect: prompt},
	)
}

// hostKeyList returns the line that checks that these are the only known keys.
func hostKeyList(t *testing.T, keys ...string) line {
	t.Helper()
	var want strings.Builder
	for _, k := range keys {
		want.WriteString(hostKeyLine(t, k))
	}
	return line{Type: "hosts list\n", Expect: `(?s)Host key fingerprint\r\n` + want.String() + colorPrompt}
}

// The keys of a trusted server are learned, and forgotten when it retires them.
func TestLearnHostKeys(t *testing.T) {
	appConfig.Term.Call("writeln", t.Name())
	ed25519Key, ecdsaKey := multiKeysHostKeys(t)
	ed25519FP, ecdsaFP := hostKeyFingerprint(t, ed25519Key), hostKeyFingerprint(t, ecdsaKey)

	runHostKeysTest(t, nil, slices.Concat(
		[]line{{Expect: prompt}},
		// The server isn't trusted.
		hostKeySession("2", `(?s)Host key for multi is not trusted`),
		[]line{{Type: "hosts list\n", Expect: `<none>\r\n`}, {Expect: prompt}},
		// The server uses its ecdsa key, and has another one.
		hostKeySession("3", `(?s)Host key for multi is not trusted`),
		[]line{hostKeyList(t, ecdsaKey, ed25519Key)},
		hostKeySession("", `(?s)Host key for multi is trusted`),
		[]line{
			hostKeyList(t, ecdsaKey, ed25519Key),
			{Type: "ep list\n", Expect: `(?s)multi [^\r\n]*` + regexp.QuoteMeta(ecdsaFP) + `\r\n +` + regexp.QuoteMeta(ed25519FP) + `\r\n`},
			{Expect: prompt},
			// The server retires its ed25519 key.
			{Type: "ep add multi ./websocket?multikeys=rotated\n", Expect: prompt},
		},
		hostKeySession("", `(?s)Host key for multi is trusted`),
		[]line{
			hostKeyList(t, ecdsaKey),
			{Type: "ep add multi ./websocket?multikeys=true\n", Expect: prompt},
		},
		hostKeySession("", `(?s)Host key for multi is trusted`),
		[]line{
			hostKeyList(t, ecdsaKey, ed25519Key),
			// Another server: the key that the user accepts replaces both.
			{Type: "ep add multi ./websocket?pw=true\n", Expect: prompt},
		},
		hostKeySession("3", `(?s)host key for multi changed, was `+regexp.QuoteMeta(ecdsaFP+" or "+ed25519FP)+`, now is SHA256:`),
		[]line{{Type: "hosts list\n", Expect: `(?s)Host key fingerprint\r\nmulti SHA256:\S+ \(ssh-ed25519\)\r\n` + colorPrompt}},
	))
}

// No keys are learned when the server uses a certificate, even if the host has a
// known key.
func TestHostKeysNotLearnedWithCertificate(t *testing.T) {
	appConfig.Term.Call("writeln", t.Name())
	ed25519Key, ecdsaKey := multiKeysHostKeys(t)
	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	defer resp.Body.Close()
	caKey, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	fileUploader.enqueue("testca.pub", "text/plain", int64(len(caKey)), caKey)

	runHostKeysTest(t, nil, slices.Concat(
		[]line{
			{Expect: prompt},
			{Type: "ep add multi ./websocket?multikeys=rotated\n", Expect: prompt},
		},
		hostKeySession("3", `(?s)Host key for multi is not trusted`),
		[]line{
			hostKeyList(t, ecdsaKey),
			{Type: "ca import testca test-server\n", Expect: prompt},
			{Type: "ep add --hostname=test-server multi ./websocket?multikeys=cert\n", Expect: prompt},
		},
		hostKeySession("", `(?s)Host certificate for multi \(test-server\) is trusted`),
		[]line{
			hostKeyList(t, ecdsaKey),
			{Type: "ca delete testca\n", Expect: `Continue\?`},
			{Type: "Y\n", Expect: prompt},
		},
		// The same server uses the known key without the authority.
		hostKeySession("", `(?s)Host key for multi is trusted`),
		[]line{hostKeyList(t, ecdsaKey, ed25519Key)},
	))
}

// A host key can be saved when another tab changed the data while the user was
// choosing, and the changes of the other tab are kept.
func TestTrustHostKeyAfterOtherTabChange(t *testing.T) {
	appConfig.Term.Call("writeln", t.Name())
	ed25519Key, ecdsaKey := multiKeysHostKeys(t)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ed25519Key))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	dbName := newHostKeysDBName()
	otherTab := func([]string) {
		db, err := indexeddb.New(dbName)
		if err != nil {
			t.Fatalf("indexeddb.New: %v", err)
		}
		defer db.Close()
		// In the format of the older versions.
		if err := db.Set("hosts", map[string]any{"elsewhere": map[string]any{"name": "elsewhere", "key": pub.Marshal()}}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		bc := js.Global().Get("BroadcastChannel").New("update:" + dbName)
		defer bc.Call("close")
		ts, _ := time.Now().UTC().Add(time.Second).MarshalText()
		bc.Call("postMessage", string(ts))
		time.Sleep(500 * time.Millisecond)
	}
	runHostKeysTestDB(t, dbName, nil, []line{
		{Expect: prompt},
		{Type: "ssh testuser@multi hello\n", Expect: `(?s)Host key for multi is not trusted.*Choice> `, Do: otherTab},
		{Type: "3\n", Expect: `password: `},
		{Type: "password\n", Expect: `exec: hello`},
		{Wait: time.Second, Type: "\n\n"},
		{Expect: prompt},
		{Type: "hosts list\n", Expect: `(?s)Host key fingerprint\r\nelsewhere ` + regexp.QuoteMeta(hostKeyFingerprint(t, ed25519Key)) +
			` \(ssh-ed25519\)\r\nmulti +` + regexp.QuoteMeta(hostKeyFingerprint(t, ecdsaKey)) + ` `},
		{Expect: prompt},
	})
}
