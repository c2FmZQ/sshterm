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
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"github.com/c2FmZQ/sshterm/internal/app"
)

// execSFTP runs an sftp command with a.ExecSFTP, like the graphical panel: it
// waits until the session is ready first, if there is one.
func execSFTP(t *testing.T, a *app.App, args ...string) error {
	t.Helper()
	if a.State().SFTP != nil {
		waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.ExecSFTP(ctx, args)
}

// waitSFTP waits until the state of the sftp session satisfies cond, and
// returns it.
func waitSFTP(t *testing.T, a *app.App, desc string, cond func(s *app.GUISFTP) bool) *app.GUISFTP {
	t.Helper()
	var s *app.GUISFTP
	for range 500 {
		if s = a.State().SFTP; s != nil && cond(s) {
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for the sftp state: %s; last state: %+v", desc, s)
	return nil
}

// listed waits until the entries of dir are read, and the entries satisfy
// cond, and returns the entries by name.
func listed(t *testing.T, a *app.App, dir string, cond func(m map[string]app.GUIFileEntry) bool) map[string]app.GUIFileEntry {
	t.Helper()
	var m map[string]app.GUIFileEntry
	waitSFTP(t, a, "entries of "+dir, func(s *app.GUISFTP) bool {
		if s.Loading || s.Dir != dir || s.Cwd != dir {
			return false
		}
		m = make(map[string]app.GUIFileEntry)
		for _, e := range s.Entries {
			m[e.Name] = e
		}
		return cond(m)
	})
	return m
}

func TestSFTPGUI(t *testing.T) {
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

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
	})
	waitReady(t, a)

	// Without a session, there is no sftp prompt.
	if err := execSFTP(t, a, "pwd"); !errors.Is(err, app.ErrBusy) {
		t.Errorf("ExecSFTP() without a session = %v, want ErrBusy", err)
	}
	if s := a.State().SFTP; s != nil {
		t.Errorf("SFTP = %+v without a session, want nil", s)
	}

	script(t, []line{
		{Type: "sftp testuser@test-server\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: "Password: "},
		{Type: "password\n", Expect: "sftp> "},
	})
	s := waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready && !s.Loading })
	home := s.Cwd
	if s.Target != "testuser@test-server" || s.Home != home || !s.CwdSafe || s.Dir != home || !strings.HasPrefix(home, "/") {
		t.Fatalf("SFTP = %+v", s)
	}

	// The main prompt is busy during the session.
	if err := a.Exec(context.Background(), []string{"keys", "list"}); !errors.Is(err, app.ErrBusy) {
		t.Errorf("Exec() during the sftp session = %v, want ErrBusy", err)
	}
	if a.State().Ready {
		t.Error("State().Ready is true during the sftp session")
	}

	// The commands are echoed, and their errors are returned.
	dir := home + "/sftpgui"
	terminalIO.Reset()
	if err := execSFTP(t, a, "mkdir", dir); err != nil {
		t.Fatalf("ExecSFTP(mkdir) = %v", err)
	}
	script(t, []line{{Expect: `mkdir ` + regexp.QuoteMeta(dir) + `\r\n`}})
	if err := execSFTP(t, a, "cd", dir); err != nil {
		t.Fatalf("ExecSFTP(cd) = %v", err)
	}
	// The state has the command's changes when ExecSFTP returns.
	if s := a.State().SFTP; s == nil || s.Cwd != dir || (!s.Loading && s.Dir != dir) {
		t.Errorf("SFTP = %+v right after cd, want Cwd %q, and Loading or Dir %[2]q", s, dir)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return len(m) == 0 })
	if err := execSFTP(t, a, "nosuchcommand"); err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("ExecSFTP(nosuchcommand) = %v, want unknown command", err)
	}
	if err := execSFTP(t, a, "rm", dir+"/nosuchfile"); err == nil {
		t.Error("ExecSFTP(rm nosuchfile) succeeded")
	}

	// The text that the user already typed is replaced, and the command is
	// in the history.
	script(t, []line{{Type: "ls typed-text", Expect: "ls typed-text"}})
	terminalIO.Reset()
	if err := execSFTP(t, a, "pwd"); err != nil {
		t.Fatalf("ExecSFTP(pwd) = %v", err)
	}
	script(t, []line{
		{Expect: `pwd\r\n` + regexp.QuoteMeta(dir) + `\r\n`},
		{Type: "\x1b[A", Expect: "pwd$"},
		{Type: "\r", Expect: regexp.QuoteMeta(dir) + `\r\n`},
	})

	// Hostile names. The targets are removed one at a time, each with the
	// command that the panel would build, and nothing else may go with
	// them. The decoys are the names that a misquoted target would match,
	// e.g. "*" everything, "?" x and y, "[x]" x, and `a\b` ab.
	targets := []string{"*", "?", "[x]", `a\b`, `\*`, "~", "~x", "-R", "it's", `"dq"`, " sp ", "日本"}
	decoys := []string{"x", "y", "ab", "plain"}
	unsafe := []string{"evil\x1b[31m.txt", "invoice‮fdp.exe"}
	txt := []byte("Hello World!")
	for _, name := range slices.Concat(targets, decoys, unsafe) {
		fileUploader.enqueue(name, "text/plain", int64(len(txt)), txt)
	}
	if err := execSFTP(t, a, "put", dir); err != nil {
		t.Fatalf("ExecSFTP(put) = %v", err)
	}
	all := len(targets) + len(decoys) + len(unsafe)
	m := listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return len(m) == all })
	for _, name := range slices.Concat(targets, decoys) {
		if e, ok := m[name]; !ok || !e.Safe || e.Type != "file" || e.Size != int64(len(txt)) {
			t.Errorf("Entry %q = %+v, %v", name, e, ok)
		}
	}
	for _, name := range unsafe {
		if e, ok := m[name]; !ok || e.Safe {
			t.Errorf("Entry %q = %+v, %v, want unsafe", name, e, ok)
		}
	}
	for _, name := range targets {
		want := maps.Clone(m)
		delete(want, name)
		if err := execSFTP(t, a, "rm", dir+"/"+name); err != nil {
			t.Fatalf("ExecSFTP(rm %q) = %v", name, err)
		}
		m = listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool {
			_, ok := m[name]
			return !ok
		})
		if got, want := slices.Sorted(maps.Keys(m)), slices.Sorted(maps.Keys(want)); !slices.Equal(got, want) {
			t.Fatalf("After rm %q: entries = %q, want %q", name, got, want)
		}
	}

	// A file dropped on the terminal goes to the current directory, and
	// the panel sees it without another command.
	dt := js.Global().Get("DataTransfer").New()
	dt.Get("items").Call("add", js.Global().Get("File").New(js.ValueOf([]any{"dropped"}), "dropped.txt"))
	appConfig.Term.Get("element").Call("dispatchEvent", js.Global().Get("DragEvent").New("drop", map[string]any{
		"dataTransfer": dt,
		"bubbles":      true,
		"cancelable":   true,
	}))
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool {
		e, ok := m["dropped.txt"]
		return ok && e.Size == int64(len("dropped"))
	})
	if err := execSFTP(t, a, "rm", dir+"/dropped.txt"); err != nil {
		t.Fatalf("ExecSFTP(rm dropped.txt) = %v", err)
	}

	// mv -T never moves into a directory, and mv -n never replaces.
	if err := execSFTP(t, a, "mkdir", dir+"/sub"); err != nil {
		t.Fatalf("ExecSFTP(mkdir sub) = %v", err)
	}
	if err := execSFTP(t, a, "mv", "-T", dir+"/x", dir+"/sub"); err == nil {
		t.Error("ExecSFTP(mv -T x sub) succeeded, want an error")
	}
	if err := execSFTP(t, a, "mv", "-T", "-n", dir+"/x", dir+"/sub"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("ExecSFTP(mv -T -n x sub) = %v, want exists", err)
	}
	if err := execSFTP(t, a, "mv", "-T", "-n", dir+"/x", dir+"/renamed"); err != nil {
		t.Errorf("ExecSFTP(mv -T -n x renamed) = %v", err)
	}
	if err := execSFTP(t, a, "mv", "-n", dir+"/y", dir+"/renamed"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("ExecSFTP(mv -n y renamed) = %v, want exists", err)
	}
	if err := execSFTP(t, a, "mv", dir+"/ab", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(mv ab sub) = %v", err)
	}
	if err := execSFTP(t, a, "ln", "-s", "sub", dir+"/lnk"); err != nil {
		t.Errorf("ExecSFTP(ln -s) = %v", err)
	}
	m = listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool {
		_, ok := m["lnk"]
		return ok
	})
	if got, want := slices.Sorted(maps.Keys(m)), []string{"invoice‮fdp.exe", "evil\x1b[31m.txt", "lnk", "plain", "renamed", "sub", "y"}; !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("Entries = %q, want %q", got, want)
	}
	if e := m["sub"]; e.Type != "dir" {
		t.Errorf("Entry sub = %+v", e)
	}
	if e := m["lnk"]; e.Type != "link" || e.Link != "sub" || e.LinkType != "dir" {
		t.Errorf("Entry lnk = %+v", e)
	}
	if err := execSFTP(t, a, "cd", dir+"/sub"); err != nil {
		t.Fatalf("ExecSFTP(cd sub) = %v", err)
	}
	m = listed(t, a, dir+"/sub", func(m map[string]app.GUIFileEntry) bool { return len(m) == 1 })
	if _, ok := m["ab"]; !ok {
		t.Errorf("Entries of sub = %v", slices.Collect(maps.Keys(m)))
	}

	// Clean up, and end the session.
	if err := execSFTP(t, a, "cd", home); err != nil {
		t.Fatalf("ExecSFTP(cd home) = %v", err)
	}
	if err := execSFTP(t, a, "rm", "-R", dir); err != nil {
		t.Fatalf("ExecSFTP(rm -R) = %v", err)
	}
	if err := execSFTP(t, a, "exit"); err != nil {
		t.Fatalf("ExecSFTP(exit) = %v", err)
	}
	script(t, []line{{Expect: prompt}})
	waitReady(t, a)
	if s := a.State().SFTP; s != nil {
		t.Errorf("SFTP = %+v after the session, want nil", s)
	}
	if err := execSFTP(t, a, "pwd"); !errors.Is(err, app.ErrBusy) {
		t.Errorf("ExecSFTP() after the session = %v, want ErrBusy", err)
	}

	script(t, []line{{Type: "exit\n"}})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}
