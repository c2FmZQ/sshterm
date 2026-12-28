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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"syscall/js"
	"testing"
	"time"

	"github.com/c2FmZQ/sshterm/internal/app"
	"github.com/c2FmZQ/sshterm/internal/indexeddb"
	"github.com/c2FmZQ/sshterm/internal/terminal"
)

// execAsync calls a.Exec in the background, because commands may need the
// test to answer prompts in the terminal.
func execAsync(a *app.App, args ...string) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ch <- a.Exec(ctx, args)
	}()
	return ch
}

func waitExec(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Exec timed out")
	}
	return nil
}

func waitReady(t *testing.T, a *app.App) {
	t.Helper()
	for range 100 {
		if a.State().Ready {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("app not ready")
}

func TestGUIExec(t *testing.T) {
	cfg := *appConfig
	cfg.GUI = new(true)
	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	changes := make(chan app.GUIState, 100)
	a.SetChangeListener(func(s app.GUIState) {
		select {
		case changes <- s:
		default:
		}
	})
	defer a.SetChangeListener(nil)

	script(t, []line{{Expect: prompt}})
	waitReady(t, a)

	// Commands that prompt for input still use the terminal.
	terminalIO.Reset()
	ch := execAsync(a, "db", "wipe")
	script(t, []line{{Expect: `db wipe\r\n(?s).*Continue\?`}})

	// The app is busy while the command waits for input.
	if err := a.Exec(context.Background(), []string{"keys", "list"}); !errors.Is(err, app.ErrBusy) {
		t.Errorf("Exec() while busy = %v, want ErrBusy", err)
	}
	if a.State().Ready {
		t.Error("State().Ready is true while a command is running")
	}
	script(t, []line{{Type: "Y\n", Expect: prompt}})
	if err := waitExec(t, ch); err != nil {
		t.Fatalf("Exec(db wipe) = %v", err)
	}
	waitReady(t, a)

	// The command is echoed with the arguments quoted as needed.
	terminalIO.Reset()
	ch = execAsync(a, "ep", "add", "--hostname=real.example.com", "test", "./websocket")
	if err := waitExec(t, ch); err != nil {
		t.Fatalf("Exec(ep add) = %v", err)
	}
	script(t, []line{{Expect: `ep add --hostname=real\.example\.com test \./websocket\r\n`}})

	terminalIO.Reset()
	ch = execAsync(a, "set", "jump-hosts", "it's a host")
	if err := waitExec(t, ch); err != nil {
		t.Fatalf("Exec(set jump-hosts) = %v", err)
	}
	script(t, []line{{Expect: `set jump-hosts "it's a host"\r\nDefault jump hosts: it's a host`}})

	state := a.State()
	if got, want := state.JumpHosts, "it's a host"; got != want {
		t.Errorf("JumpHosts = %q, want %q", got, want)
	}
	if len(state.Endpoints) != 1 || state.Endpoints[0].Name != "test" || state.Endpoints[0].URL != "./websocket" || state.Endpoints[0].Hostname != "real.example.com" {
		t.Errorf("Endpoints = %+v", state.Endpoints)
	}
	if !state.GUI {
		t.Error("GUI is false, want true from the config")
	}

	// Errors are returned.
	ch = execAsync(a, "nosuchcommand")
	if err := waitExec(t, ch); err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("Exec(nosuchcommand) = %v, want unknown command", err)
	}
	ch = execAsync(a, "ep", "add", "x", "./web\x1bsocket")
	if err := waitExec(t, ch); err == nil || !strings.Contains(err.Error(), "invalid character") {
		t.Errorf("Exec() with control character = %v, want invalid character", err)
	}
	// Tabs and newlines are not rejected, like in a typed command, e.g.
	// for the remote commands: the command runs.
	ch = execAsync(a, "nosuchcommand", "a\tb\nc")
	if err := waitExec(t, ch); err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("Exec() with a tab and a newline = %v, want unknown command", err)
	}
	ch = execAsync(a, "ep", "add", "x", strings.Repeat("a", terminal.MaxLineLength))
	if err := waitExec(t, ch); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("Exec() with long line = %v, want too long", err)
	}

	// The text that the user already typed is replaced, even when it ends
	// with the start of an escape sequence.
	script(t, []line{{Type: "keys gen\x1b", Expect: "keys gen"}})
	terminalIO.Reset()
	ch = execAsync(a, "set", "gui", "off")
	if err := waitExec(t, ch); err != nil {
		t.Fatalf("Exec(set gui off) = %v", err)
	}
	script(t, []line{{Expect: `GUI is off`}})
	if a.State().GUI {
		t.Error("GUI is true after set gui off")
	}

	// The command is in the history.
	waitReady(t, a)
	script(t, []line{
		{Type: "\x1b[A", Expect: "set gui off$"},
		{Type: "\r", Expect: `GUI is off\r\n`},
		{Expect: prompt},
		{Type: "set gui toggle\n", Expect: `GUI is on\r\n`},
		{Expect: prompt},
	})

	// Listeners see the changes.
	waitReady(t, a)
	deadline := time.After(5 * time.Second)
	for done := false; !done; {
		select {
		case s := <-changes:
			done = s.GUI && s.Ready && len(s.Endpoints) == 1
		case <-deadline:
			t.Fatal("no change notification with gui on")
		}
	}

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
	if err := a.Exec(context.Background(), []string{"keys", "list"}); !errors.Is(err, app.ErrBusy) {
		t.Errorf("Exec() after exit = %v, want ErrBusy", err)
	}
	// The panel may still ask for the state, after the database is closed.
	if got, want := a.State().JumpHosts, "it's a host"; got != want {
		t.Errorf("JumpHosts after exit = %q, want %q", got, want)
	}
}

// fakePrompts answers the prompts of the commands that Exec runs, like the
// dialogs of the GUI.
type fakePrompts struct {
	mu       sync.Mutex
	requests []terminal.PromptRequest
	answers  []*string
}

// answer queues answers. A nil answer cancels the prompt. The answer
// waitForCancel doesn't answer until the command is canceled.
func (p *fakePrompts) answer(answers ...*string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers = append(p.answers, answers...)
}

var waitForCancel = str("<wait for cancel>")

func (p *fakePrompts) handle(ctx context.Context, req terminal.PromptRequest) (string, bool) {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	var a *string
	if len(p.answers) > 0 {
		a = p.answers[0]
		p.answers = p.answers[1:]
	}
	p.mu.Unlock()
	if a == waitForCancel {
		<-ctx.Done()
		return "", false
	}
	if a == nil {
		return "", false
	}
	return *a, true
}

// take returns the requests since the last call.
func (p *fakePrompts) take() []terminal.PromptRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.requests
	p.requests = nil
	return r
}

func str(s string) *string {
	return &s
}

func TestGUIPrompts(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	prompts := &fakePrompts{}
	a.SetGUIPromptHandler(prompts.handle)

	script(t, []line{{Expect: prompt}})
	waitReady(t, a)

	// Confirm.
	terminalIO.Reset()
	prompts.answer(str("yes"))
	if err := waitExec(t, execAsync(a, "db", "wipe")); err != nil {
		t.Fatalf("Exec(db wipe) = %v", err)
	}
	script(t, []line{{Expect: `Continue\?  \[y/N\] y\r\n`}})
	if got := prompts.take(); len(got) != 1 || got[0].Kind != terminal.PromptConfirm || got[0].Message != "You are about to WIPE the database." || got[0].Question != "Continue?" || got[0].Default != "no" {
		t.Errorf("requests = %+v", got)
	}
	waitReady(t, a)

	// Passwords are not shown in the terminal.
	terminalIO.Reset()
	prompts.answer(str("s3cr3t"), str("s3cr3t"))
	if err := waitExec(t, execAsync(a, "keys", "generate", "k1")); err != nil {
		t.Fatalf("Exec(keys generate) = %v", err)
	}
	m := script1(t, `(?s)Enter a passphrase for the private key: \r\nRe-enter the same passphrase: \r\n.*added`)
	if strings.Contains(m, "s3cr3t") {
		t.Errorf("The passphrase is in the terminal: %q", m)
	}
	if got := prompts.take(); len(got) != 2 || got[0].Kind != terminal.PromptPassword || got[0].Question != "Enter a passphrase for the private key" {
		t.Errorf("requests = %+v", got)
	}
	waitReady(t, a)

	// Canceled confirmation.
	prompts.answer(nil)
	if err := waitExec(t, execAsync(a, "keys", "delete", "k1")); err == nil || err.Error() != "aborted" {
		t.Errorf("Exec(keys delete) = %v, want aborted", err)
	}
	prompts.take()
	if keys := a.State().Keys; len(keys) != 1 {
		t.Errorf("Keys = %+v, want k1", keys)
	}
	waitReady(t, a)

	// Canceled password.
	terminalIO.Reset()
	prompts.answer(nil)
	if err := waitExec(t, execAsync(a, "keys", "change-pass", "k1")); !errors.Is(err, context.Canceled) {
		t.Errorf("Exec(keys change-pass) = %v, want canceled", err)
	}
	script(t, []line{{Expect: `Enter the passphrase for k1: \^C\r\n.*Aborted`}})
	prompts.take()
	waitReady(t, a)

	// A prompt is canceled with its command, e.g. with CTRL-C. The names
	// that the GUI passes after "--" may start with "-".
	terminalIO.Reset()
	prompts.answer(waitForCancel)
	ch := execAsync(a, "keys", "change-pass", "--", "k1")
	script(t, []line{
		{Expect: `keys change-pass -- k1\r\nEnter the passphrase for k1: `},
		{Type: "\x03", Expect: `\^C\r\n.*Aborted`},
		// CTRL-C is also an empty command line.
		{Expect: `(?s)` + prompt + `.*` + prompt},
	})
	if err := waitExec(t, ch); !errors.Is(err, context.Canceled) {
		t.Errorf("Exec(keys change-pass) = %v, want canceled", err)
	}
	prompts.take()
	waitReady(t, a)

	// The keys of a locked agent are not shown.
	prompts.answer(str("s3cr3t"))
	if err := waitExec(t, execAsync(a, "agent", "add", "--", "k1")); err != nil {
		t.Fatalf("Exec(agent add) = %v", err)
	}
	waitReady(t, a)
	if s := a.State(); s.Agent.Locked || len(s.Agent.Keys) != 1 || len(s.Keys) != 1 || !s.Keys[0].InAgent {
		t.Errorf("State() = %+v, want k1 in the agent", s)
	}
	prompts.answer(str("lock"))
	if err := waitExec(t, execAsync(a, "agent", "lock")); err != nil {
		t.Fatalf("Exec(agent lock) = %v", err)
	}
	waitReady(t, a)
	if s := a.State(); !s.Agent.Locked || len(s.Agent.Keys) != 0 || len(s.Keys) != 1 || s.Keys[0].InAgent {
		t.Errorf("State() = %+v, want a locked agent without keys", s)
	}
	prompts.answer(str("lock"))
	if err := waitExec(t, execAsync(a, "agent", "unlock")); err != nil {
		t.Fatalf("Exec(agent unlock) = %v", err)
	}
	waitReady(t, a)
	if err := waitExec(t, execAsync(a, "agent", "remove", "--all")); err != nil {
		t.Fatalf("Exec(agent remove --all) = %v", err)
	}
	prompts.take()
	waitReady(t, a)

	// The commands that the user types use the terminal.
	script(t, []line{
		{Type: "keys delete k1\n", Expect: `Continue\?`},
		{Type: "y\n", Expect: prompt},
	})
	if got := prompts.take(); len(got) != 0 {
		t.Errorf("requests = %+v, want none", got)
	}
	waitReady(t, a)

	// Choice, and keyboard-interactive password.
	if err := waitExec(t, execAsync(a, "ep", "add", "test-server", "websocket")); err != nil {
		t.Fatalf("Exec(ep add) = %v", err)
	}
	waitReady(t, a)
	terminalIO.Reset()
	prompts.answer(str("3"), str("password"))
	if err := waitExec(t, execAsync(a, "ssh", "testuser@test-server", "foo bar")); err != nil {
		t.Fatalf("Exec(ssh) = %v", err)
	}
	script(t, []line{{Expect: `(?s)Host key for test-server is not trusted.* 1- Abort the connection \(default\)\r\n.*Choice> 3\r\n.*exec: foo bar`}})
	got := prompts.take()
	if len(got) != 2 {
		t.Fatalf("requests = %+v", got)
	}
	if c := got[0]; c.Kind != terminal.PromptChoice || !strings.HasPrefix(c.Message, "Host key for test-server is not trusted") || c.Default != "1" || len(c.Options) != 3 || c.Options[2].Label != "Continue, and trust this host key in the future." {
		t.Errorf("choice request = %+v", c)
	}
	if p := got[1]; p.Kind != terminal.PromptPassword || p.Question != "[test-server] Password" {
		t.Errorf("password request = %+v", p)
	}
	if hosts := a.State().Hosts; len(hosts) != 1 || hosts[0].Name != "test-server" || len(hosts[0].Keys) != 1 || !regexp.MustCompile(`^ssh-ed25519 AAAA\S+ test-server$`).MatchString(hosts[0].Keys[0].PublicKey) {
		t.Errorf("Hosts = %+v", hosts)
	}

	script(t, []line{{Wait: time.Second, Type: "\n\n"}, {Expect: prompt}, {Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The state has the public keys that the panel copies.
func TestGUIPublicKeys(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	// The test server's CA, which also signs the certificates of ./cert.
	resp, err := http.Get("/cakey")
	if err != nil {
		t.Fatalf("/cakey: %v", err)
	}
	caKey, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("Body: %v", err)
	}
	caPub := strings.Join(strings.Fields(string(caKey))[:2], " ")
	fileUploader.enqueue("testca.pub", "text/plain", int64(len(caKey)), caKey)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ca import testca test-server\n", Expect: prompt},
		{Type: "keys generate k1\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys generate --idp=./cert k2\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		// Gets the certificate.
		{Type: "keys show k2\n", Expect: "Certificate: "},
		{Expect: prompt},
	})
	waitReady(t, a)

	s := a.State()
	if len(s.Keys) != 2 {
		t.Fatalf("Keys = %+v", s.Keys)
	}
	k1, k2 := s.Keys[0], s.Keys[1]
	if !regexp.MustCompile(`^ssh-ed25519 AAAA\S+ k1$`).MatchString(k1.PublicKey) || k1.AuthorityKey != "" || k1.CertAuthority != "" {
		t.Errorf("k1 = %+v", k1)
	}
	if !regexp.MustCompile(`^ssh-ed25519 AAAA\S+ k2$`).MatchString(k2.PublicKey) {
		t.Errorf("k2.PublicKey = %q", k2.PublicKey)
	}
	if got, want := k2.AuthorityKey, caPub+" ./cert"; got != want {
		t.Errorf("k2.AuthorityKey = %q, want %q", got, want)
	}
	if got, want := k2.CertAuthority, `cert-authority,principals="testuser" `+caPub+" ./cert"; got != want {
		t.Errorf("k2.CertAuthority = %q, want %q", got, want)
	}
	if len(s.Authorities) != 1 || s.Authorities[0].PublicKey != caPub+" testca" {
		t.Errorf("Authorities = %+v, want the public key %q", s.Authorities, caPub+" testca")
	}

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The keyboard shortcut of the panel calls the open handler, but only at a
// prompt, sshterm> or sftp>, see TestSFTPGUI.
func TestGUIOpenShortcut(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	opened := make(chan struct{}, 10)
	a.SetGUIOpenHandler(func() { opened <- struct{}{} })
	defer a.SetGUIOpenHandler(nil)
	// The key must be sent in one piece, as the browser does.
	pressAltC := func() { appConfig.Term.Call("input", "\x1bc", true) }
	wantOpened := func(want bool) {
		t.Helper()
		select {
		case <-opened:
			if !want {
				t.Error("The open handler was called")
			}
		case <-time.After(500 * time.Millisecond):
			if want {
				t.Error("The open handler was not called")
			}
		}
	}

	script(t, []line{{Expect: prompt}})
	waitReady(t, a)
	pressAltC()
	wantOpened(true)
	script(t, []line{{Type: "help shortcuts\n", Expect: `(?s)help shortcuts\r\n.*\(open the command panel\) +- ALT-C\r\n.*` + prompt}})

	// Not while a command runs.
	script(t, []line{{Type: "db wipe\n", Expect: `Continue\?`}})
	pressAltC()
	wantOpened(false)
	script(t, []line{{Type: "n\n", Expect: prompt}})

	// Not after the handler is removed.
	a.SetGUIOpenHandler(nil)
	pressAltC()
	wantOpened(false)

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// "set shortcuts off" turns off the shortcuts at the command prompt, and
// tells the page to turn off the ones of the tabs.
func TestShortcutsSetting(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	changes := make(chan app.GUIState, 100)
	a.SetChangeListener(func(s app.GUIState) {
		select {
		case changes <- s:
		default:
		}
	})
	defer a.SetChangeListener(nil)
	// waitShortcuts waits for the listener to report the setting, which
	// it reports even while the GUI is off.
	waitShortcuts := func(want bool) {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for {
			select {
			case s := <-changes:
				if s.Shortcuts == want {
					return
				}
			case <-timeout:
				t.Fatalf("Shortcuts is not %v", want)
			}
		}
	}
	// ALT-H types "help shortcuts". The key must be sent in one piece.
	pressAltH := func() { appConfig.Term.Call("input", "\x1bh", true) }

	script(t, []line{{Expect: prompt}})
	waitShortcuts(true)
	pressAltH()
	script(t, []line{{Expect: `(?s)Available shortcuts at the command prompt:.*ALT-H.*` +
		`Available shortcuts in the tabs, also during SSH sessions:\r\n.*\(new tab\) +- CTRL-SHIFT-ENTER.*` + prompt}})

	script(t, []line{{Type: "set shortcuts off\n", Expect: "Shortcuts are off\r\n.*" + prompt}})
	waitShortcuts(false)
	if a.State().Shortcuts {
		t.Error("State().Shortcuts is true")
	}
	terminalIO.Reset()
	pressAltH()
	time.Sleep(500 * time.Millisecond)
	if out := terminalIO.String(); strings.Contains(out, "Available shortcuts") {
		t.Errorf("ALT-H works while the shortcuts are off: %q", out)
	}
	script(t, []line{{Type: "help shortcuts\n", Expect: `The shortcuts are off. Turn them on with "set shortcuts on".`}})

	script(t, []line{
		{Type: "set shortcuts toggle\n", Expect: "Shortcuts are on\r\n.*" + prompt},
		{Type: "set shortcuts\n", Expect: "Shortcuts are on\r\n.*" + prompt},
	})
	waitShortcuts(true)
	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The gui and shortcuts settings are the user's, then the config's, and are
// on by default.
func TestSettingsDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *bool
		want bool
		// set is the value that the user sets, after checking want.
		set string
	}{
		{name: "unset", cfg: nil, want: true, set: "off"},
		{name: "config off", cfg: new(false), want: false, set: "on"},
		{name: "config on", cfg: new(true), want: true, set: "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *appConfig
			// A new database, without the settings of the other tests.
			cfg.DBName = fmt.Sprintf("sshtermtest-defaults-%d", time.Now().UnixNano())
			cfg.GUI = tc.cfg
			cfg.Shortcuts = tc.cfg
			a, err := app.New(&cfg)
			if err != nil {
				t.Fatalf("app.New: %v", err)
			}
			result := make(chan error)
			go func() {
				result <- a.Run()
			}()
			t.Cleanup(a.Stop)

			script(t, []line{{Expect: prompt}})
			waitReady(t, a)
			if s := a.State(); s.GUI != tc.want || s.Shortcuts != tc.want {
				t.Errorf("GUI = %v, Shortcuts = %v, want %v", s.GUI, s.Shortcuts, tc.want)
			}
			script(t, []line{
				{Type: "set gui " + tc.set + "\n", Expect: "GUI is " + tc.set + "\r\n.*" + prompt},
				{Type: "set shortcuts " + tc.set + "\n", Expect: "Shortcuts are " + tc.set + "\r\n.*" + prompt},
			})
			waitReady(t, a)
			if s, want := a.State(), tc.set == "on"; s.GUI != want || s.Shortcuts != want {
				t.Errorf("GUI = %v, Shortcuts = %v after set, want %v", s.GUI, s.Shortcuts, want)
			}
			script(t, []line{{Type: "exit\n"}})
			if err := <-result; err != nil {
				t.Fatalf("Run(): %v", err)
			}
		})
	}
}

// db wipe removes the theme, and the terminal gets the default colors again.
func TestThemeResetByWipe(t *testing.T) {
	cfg := *appConfig
	// A new database, without the settings of the other tests.
	cfg.DBName = fmt.Sprintf("sshtermtest-theme-%d", time.Now().UnixNano())
	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)
	background := func() string {
		return cfg.Term.Get("options").Get("theme").Get("background").String()
	}

	script(t, []line{
		{Expect: prompt},
		{Type: "set theme light\n", Expect: prompt},
	})
	waitReady(t, a)
	if got, bg := a.State().Theme, background(); got != "light" || bg != "#e0e0e0" {
		t.Errorf("Theme = %q, background = %q, want light, #e0e0e0", got, bg)
	}
	script(t, []line{
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	})
	// db wipe resets the colors itself: without the GUI bridge, nothing
	// else does before State is called.
	if bg := background(); bg != "black" {
		t.Errorf("background = %q after wipe, before State, want black", bg)
	}
	waitReady(t, a)
	if got, bg := a.State().Theme, background(); got != "" || bg != "black" {
		t.Errorf("Theme = %q, background = %q after wipe, want \"\", black", got, bg)
	}
	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The entries that another tab deletes go away in this tab: the theme, and
// the endpoints.
func TestRefreshDeletedByOtherTab(t *testing.T) {
	cfg := *appConfig
	// A new database, without the settings of the other tests.
	cfg.DBName = fmt.Sprintf("sshtermtest-refresh-%d", time.Now().UnixNano())
	cfg.Persist = new(true)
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
		{Expect: prompt},
		{Type: "set theme light\n", Expect: prompt},
		{Type: "ep add other ./websocket\n", Expect: prompt},
	})
	waitReady(t, a)
	if s := a.State(); s.Theme != "light" || len(s.Endpoints) != 1 {
		t.Fatalf("Theme = %q, Endpoints = %+v, want light and one endpoint", s.Theme, s.Endpoints)
	}

	// The other tab deletes them, and tells this one.
	db, err := indexeddb.New(cfg.DBName)
	if err != nil {
		t.Fatalf("indexeddb.New: %v", err)
	}
	for _, key := range []string{"params", "endpoints"} {
		if err := db.Set(key, map[string]any{}); err != nil {
			t.Fatalf("Set(%q): %v", key, err)
		}
	}
	db.Close()
	bc := js.Global().Get("BroadcastChannel").New("update:" + cfg.DBName)
	defer bc.Call("close")
	ts, _ := time.Now().UTC().Add(time.Second).MarshalText()
	bc.Call("postMessage", string(ts))

	var s app.GUIState
	for range 100 {
		if s = a.State(); s.Theme == "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Theme != "" || len(s.Endpoints) != 0 {
		t.Errorf("Theme = %q, Endpoints = %+v after the other tab deleted them, want none", s.Theme, s.Endpoints)
	}
	if bg := cfg.Term.Get("options").Get("theme").Get("background").String(); bg != "black" {
		t.Errorf("background = %q, want black", bg)
	}
	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

// The width of the file manager is saved when the database is persisted.
func TestFilesWidth(t *testing.T) {
	cfg := *appConfig
	// A new database, without the settings of the other tests.
	cfg.DBName = fmt.Sprintf("sshtermtest-fileswidth-%d", time.Now().UnixNano())
	a, err := app.New(&cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)
	waitWidth := func(want int) {
		t.Helper()
		var got int
		for range 250 {
			if got = a.State().FilesWidth; got == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("FilesWidth = %d, want %d", got, want)
	}

	script(t, []line{
		{Expect: prompt},
		{Type: "db persist off\n", Expect: "NOT persisted"},
		{Expect: prompt},
	})
	waitReady(t, a)
	// Not saved without persistence.
	a.SetFilesWidth(500)
	time.Sleep(200 * time.Millisecond)
	waitWidth(0)

	script(t, []line{{Type: "db persist on\n", Expect: "is persisted"}, {Expect: prompt}})
	waitReady(t, a)
	a.SetFilesWidth(500)
	waitWidth(500)
	// Out of range: ignored.
	a.SetFilesWidth(10)
	a.SetFilesWidth(1 << 20)
	time.Sleep(200 * time.Millisecond)
	waitWidth(500)
	// The last one wins.
	for _, w := range []int{510, 520, 530} {
		a.SetFilesWidth(w)
	}
	waitWidth(530)

	// db wipe removes it.
	script(t, []line{
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	})
	waitReady(t, a)
	waitWidth(0)
	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}
