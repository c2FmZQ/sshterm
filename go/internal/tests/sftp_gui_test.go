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
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall/js"
	"testing"
	"time"

	"github.com/c2FmZQ/sshterm/internal/app"
	"github.com/c2FmZQ/sshterm/internal/shellwords"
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
	if s.Target != "testuser@test-server" || s.Home != home || !s.CwdSafe || !strings.HasPrefix(home, "/") {
		t.Fatalf("SFTP = %+v", s)
	}
	// The directory isn't read until the file manager is shown.
	time.Sleep(200 * time.Millisecond)
	if s := a.State().SFTP; s.Dir != "" || s.Loading || len(s.Entries) != 0 {
		t.Errorf("SFTP = %+v before the files are shown, want no entries", s)
	}
	a.SetFilesShown(true)
	t.Cleanup(func() { a.SetFilesShown(false) })
	if s := waitSFTP(t, a, "home is read", func(s *app.GUISFTP) bool { return !s.Loading && s.Dir != "" }); s.Dir != home {
		t.Fatalf("SFTP = %+v", s)
	}

	// The panel's shortcut opens the file manager at the sftp> prompt.
	opened := make(chan struct{}, 10)
	a.SetGUIOpenHandler(func() { opened <- struct{}{} })
	defer a.SetGUIOpenHandler(nil)
	appConfig.Term.Call("input", "\x1bc", true)
	select {
	case <-opened:
	case <-time.After(2 * time.Second):
		t.Error("ALT-C at the sftp> prompt didn't call the open handler")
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

	// Hostile names. The targets are removed with the command that the
	// panel would build, and nothing else may go with them. The decoys are
	// the names that a misquoted target would match: "*" matches
	// everything. A name with a no-break space, which can't be seen, is
	// safe: the panel can select it, and the app quotes it. TestExpandArgs
	// and TestCheckLiteral check the other names, in hostile directories
	// too.
	targets := []string{"*", "a\u00a0b"}
	decoys := []string{"x", "y", "ab", "plain"}
	unsafe := []string{"evil\x1b[31m.txt", "invoice\u202efdp.exe"}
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

	// view hands regular files to the viewer, and nothing else.
	if err := execSFTP(t, a, "view", dir+"/plain"); err == nil || !strings.Contains(err.Error(), "no viewer") {
		t.Errorf("ExecSFTP(view) without a viewer = %v, want no viewer", err)
	}
	type viewed struct {
		file    app.ViewFile
		content string
	}
	views := make(chan viewed, 10)
	// With useCache, the handler keeps the files that it showed, like the
	// page, and shows them again as "(cached)".
	var useCache atomic.Bool
	cached := make(map[string]bool)
	a.SetGUIViewHandler(func(f app.ViewFile, content []byte) (bool, error) {
		key := fmt.Sprintf("%d %s %d %d", f.Session, f.Path, f.Size, f.ModTime)
		if content == nil {
			if !f.PathSafe {
				t.Errorf("view of %q asked the cache: its path isn't safe", f.Path)
			}
			if useCache.Load() && cached[key] {
				views <- viewed{f, "(cached)"}
				return true, nil
			}
			return false, nil
		}
		cached[key] = true
		views <- viewed{f, string(content)}
		return false, nil
	})
	defer a.SetGUIViewHandler(nil)
	view := func(name string) (viewed, error) {
		t.Helper()
		if err := execSFTP(t, a, "view", name); err != nil {
			return viewed{}, err
		}
		select {
		case v := <-views:
			return v, nil
		case <-time.After(5 * time.Second):
			t.Fatalf("view %q: no file", name)
			return viewed{}, nil
		}
	}
	if v, err := view(dir + "/plain"); err != nil || v.content != string(txt) || v.file.Name != "plain" || v.file.Path != dir+"/plain" || !v.file.PathSafe || v.file.Size != int64(len(txt)) || v.file.ModTime == 0 || v.file.Session == 0 {
		t.Errorf("view plain = %+v, %v", v, err)
	}
	// A relative name.
	if v, err := view("plain"); err != nil || v.file.Path != dir+"/plain" {
		t.Errorf("view plain = %+v, %v", v, err)
	}
	// The panel can't send a name with control characters, but a glob that
	// the user types can match one: its path isn't safe.
	waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	script(t, []line{{Type: "view " + dir + "/evil*\n"}})
	select {
	case v := <-views:
		if v.file.PathSafe || v.file.Name != "evil\x1b[31m.txt" || v.content != string(txt) {
			t.Errorf("view evil* = %+v", v)
		}
	case <-time.After(5 * time.Second):
		t.Error("view evil*: no file")
	}
	// A link to a regular file.
	if err := execSFTP(t, a, "ln", "-s", "plain", dir+"/plainlnk"); err != nil {
		t.Fatalf("ExecSFTP(ln -s plain) = %v", err)
	}
	if v, err := view(dir + "/plainlnk"); err != nil || v.content != string(txt) || v.file.Name != "plainlnk" {
		t.Errorf("view plainlnk = %+v, %v", v, err)
	}
	if err := execSFTP(t, a, "rm", dir+"/plainlnk"); err != nil {
		t.Fatalf("ExecSFTP(rm plainlnk) = %v", err)
	}
	if _, err := view(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("view dir = %v, want not a regular file", err)
	}
	if _, err := view(dir + "/nosuchfile"); err == nil {
		t.Error("view nosuchfile succeeded")
	}
	// One file at a time: the usage is shown.
	if err := execSFTP(t, a, "view", dir+"/plain", dir+"/y"); err != nil {
		t.Errorf("ExecSFTP(view 2 files) = %v", err)
	}
	select {
	case v := <-views:
		t.Errorf("view of 2 files showed %+v", v)
	default:
	}

	// The page may still have the file: it isn't read again, unless it
	// changed.
	useCache.Store(true)
	if v, err := view(dir + "/plain"); err != nil || v.content != "(cached)" {
		t.Errorf("view plain again = %+v, %v, want (cached)", v, err)
	}
	// put never replaces a file.
	if err := execSFTP(t, a, "rm", dir+"/plain"); err != nil {
		t.Fatalf("ExecSFTP(rm plain) = %v", err)
	}
	changed := []byte("Changed!")
	fileUploader.enqueue("plain", "text/plain", int64(len(changed)), changed)
	if err := execSFTP(t, a, "put", dir); err != nil {
		t.Fatalf("ExecSFTP(put plain) = %v", err)
	}
	if v, err := view(dir + "/plain"); err != nil || v.content != string(changed) {
		t.Errorf("view changed plain = %+v, %v", v, err)
	}
	if v, err := view(dir + "/plain"); err != nil || v.content != "(cached)" {
		t.Errorf("view changed plain again = %+v, %v, want (cached)", v, err)
	}
	useCache.Store(false)

	// rm -R deletes a link to another directory, not what it points to.
	for _, d := range []string{"/del", "/keep"} {
		if err := execSFTP(t, a, "mkdir", dir+d); err != nil {
			t.Fatalf("ExecSFTP(mkdir %s) = %v", d, err)
		}
	}
	kept := []byte("Kept")
	fileUploader.enqueue("kept", "text/plain", int64(len(kept)), kept)
	if err := execSFTP(t, a, "put", dir+"/keep"); err != nil {
		t.Fatalf("ExecSFTP(put keep) = %v", err)
	}
	if err := execSFTP(t, a, "ln", "-s", dir+"/keep", dir+"/del/lnk"); err != nil {
		t.Fatalf("ExecSFTP(ln -s keep del/lnk) = %v", err)
	}
	if err := execSFTP(t, a, "rm", "-R", dir+"/del"); err != nil {
		t.Errorf("ExecSFTP(rm -R del) = %v", err)
	}
	if v, err := view(dir + "/keep/kept"); err != nil || v.content != string(kept) {
		t.Errorf("view keep/kept after rm -R del = %+v, %v", v, err)
	}
	if _, err := view(dir + "/del"); err == nil {
		t.Error("del still exists")
	}
	if err := execSFTP(t, a, "rm", "-R", dir+"/keep"); err != nil {
		t.Errorf("ExecSFTP(rm -R keep) = %v", err)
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
	if got, want := slices.Sorted(maps.Keys(m)), []string{"invoice\u202efdp.exe", "evil\x1b[31m.txt", "lnk", "plain", "renamed", "sub", "y"}; !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("Entries = %q, want %q", got, want)
	}
	if e := m["sub"]; e.Type != "dir" {
		t.Errorf("Entry sub = %+v", e)
	}
	if e := m["lnk"]; e.Type != "link" || e.Link != "sub" || e.LinkType != "dir" {
		t.Errorf("Entry lnk = %+v", e)
	}
	// chmod keeps the setuid, setgid, and sticky bits that it is given.
	if err := execSFTP(t, a, "chmod", "2750", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod 2750 sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o2750 })
	// A symbolic mode changes only the bits that it names.
	if err := execSFTP(t, a, "chmod", "g-r,o+x", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod g-r,o+x sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o2711 })
	if err := execSFTP(t, a, "chmod", "g+q", dir+"/sub"); err == nil || !strings.Contains(err.Error(), "invalid mode") {
		t.Errorf("ExecSFTP(chmod g+q sub) = %v, want invalid mode", err)
	}
	// Like GNU chmod, an octal mode of at most four digits keeps the
	// setgid bit of a directory, and one of five doesn't.
	if err := execSFTP(t, a, "chmod", "755", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod 755 sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o2755 })
	if err := execSFTP(t, a, "chmod", "00755", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod 00755 sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o755 })
	// A mode can start with a dash, like chmod(1)'s: it isn't a flag.
	if err := execSFTP(t, a, "chmod", "-w", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod -w sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o555 })
	if err := execSFTP(t, a, "chmod", "--", "u+w", dir+"/sub"); err != nil {
		t.Errorf("ExecSFTP(chmod -- u+w sub) = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Perm == 0o755 })
	if err := execSFTP(t, a, "cd", dir+"/sub"); err != nil {
		t.Fatalf("ExecSFTP(cd sub) = %v", err)
	}
	m = listed(t, a, dir+"/sub", func(m map[string]app.GUIFileEntry) bool { return len(m) == 1 })
	if _, ok := m["ab"]; !ok {
		t.Errorf("Entries of sub = %v", slices.Collect(maps.Keys(m)))
	}

	// While the file manager is closed, the directory isn't read: the
	// state keeps the entries of sub, with their Dir. They are read again
	// when it is shown.
	a.SetFilesShown(false)
	if err := execSFTP(t, a, "cd", dir); err != nil {
		t.Fatalf("ExecSFTP(cd dir) = %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if s := waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready }); s.Cwd != dir || s.Dir != dir+"/sub" || s.Loading || len(s.Entries) != 1 {
		t.Errorf("SFTP = %+v while the files aren't shown", s)
	}
	a.SetFilesShown(true)
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["sub"].Type == "dir" })

	// ls shows the names quoted, so that they can be pasted, see
	// shellwords.QuoteName: rm <name> removes that file, and no other, e.g.
	// one with an invisible character. TestExpandArgs checks the others.
	paste := dir + "/paste"
	pasteNames := []string{
		"report.pdf", "report\u200b.pdf", "a\u00a0b", "my file.txt", "a*b", "aXb", "a?b", "[a]b",
		"it's", `"dq"`, `a\b`, "ab", "-R", "~", "x\x1by", "日本",
		"report\u034f.pdf", "a  b", "a b ", "-", "~x", "caf\ufffd",
	}
	for _, name := range pasteNames {
		fileUploader.enqueue(name, "text/plain", int64(len(txt)), txt)
	}
	for _, args := range [][]string{{"mkdir", paste}, {"cd", paste}, {"put", paste}} {
		if err := execSFTP(t, a, args...); err != nil {
			t.Fatalf("ExecSFTP(%q) = %v", args, err)
		}
	}
	listed(t, a, paste, func(m map[string]app.GUIFileEntry) bool { return len(m) == len(pasteNames) })
	waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	script(t, []line{{Type: "ls\r"}})
	lsOut := script1(t, `(?s)ls\r\n.*sftp> `)
	for _, name := range pasteNames {
		if shown := shellwords.QuoteName(name); !strings.Contains(lsOut, shown) {
			t.Errorf("ls doesn't show %s: %q", shown, lsOut)
		}
	}
	pasted := "report\u200b.pdf"
	shown := shellwords.QuoteName(pasted)
	script(t, []line{{Type: "rm " + shown + "\r", Expect: `(?s)rm ` + regexp.QuoteMeta(shown) + `\r\n.*sftp> `}})
	m = listed(t, a, paste, func(m map[string]app.GUIFileEntry) bool {
		_, ok := m[pasted]
		return !ok
	})
	left := slices.DeleteFunc(slices.Clone(pasteNames), func(n string) bool { return n == pasted })
	if got, want := slices.Sorted(maps.Keys(m)), slices.Sorted(slices.Values(left)); !slices.Equal(got, want) {
		t.Fatalf("After rm %s: entries = %q, want %q", shown, got, want)
	}
	for _, args := range [][]string{{"cd", dir}, {"rm", "-R", paste}} {
		if err := execSFTP(t, a, args...); err != nil {
			t.Fatalf("ExecSFTP(%q) = %v", args, err)
		}
	}

	// Ctrl-C at the sftp> prompt clears the line: it doesn't run it, and
	// the session goes on, e.g. the directory is still read.
	waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	script(t, []line{
		{Type: "rm plain", Expect: "rm plain$"},
		{Type: "\x03"},
		{Type: "pwd\r", Expect: `\r\n` + regexp.QuoteMeta(dir) + `\r\n`},
	})
	if err := execSFTP(t, a, "pwd"); err != nil {
		t.Fatalf("ExecSFTP(pwd) after Ctrl-C = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["plain"].Type == "file" })
	if s := a.State().SFTP; s.Error != "" {
		t.Errorf("SFTP = %+v after Ctrl-C", s)
	}

	// A U+FFFD typed as is: the line editor of golang.org/x/term would
	// wait for the rest of the character, for good, see
	// terminal.lineInput.
	lookalike := dir + "/caf\ufffd"
	fileUploader.enqueue("x.log", "text/plain", int64(len(txt)), txt)
	for _, args := range [][]string{{"mkdir", lookalike}, {"put", lookalike}} {
		if err := execSFTP(t, a, args...); err != nil {
			t.Fatalf("ExecSFTP(%q) = %v", args, err)
		}
	}
	waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	script(t, []line{{Type: "cd " + lookalike + "\r", Expect: `(?s)cd .*\r\n.*sftp> `}})
	listed(t, a, lookalike, func(m map[string]app.GUIFileEntry) bool { return m["x.log"].Type == "file" })
	for _, args := range [][]string{{"cd", dir}, {"rm", "-R", lookalike}} {
		if err := execSFTP(t, a, args...); err != nil {
			t.Fatalf("ExecSFTP(%q) = %v", args, err)
		}
	}

	// A directory named "-" is that directory when the panel builds its
	// path, or when the name that ls shows is pasted: only "-", as typed,
	// is the previous directory.
	for _, args := range [][]string{{"cd", dir}, {"mkdir", dir + "/-"}, {"mkdir", dir + "/~"}, {"cd", dir + "/-"}} {
		if err := execSFTP(t, a, args...); err != nil {
			t.Fatalf("ExecSFTP(%q) = %v", args, err)
		}
	}
	if s := a.State().SFTP; s.Cwd != dir+"/-" {
		t.Fatalf("cd %s/-: cwd = %q", dir, s.Cwd)
	}
	waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	script(t, []line{
		{Type: "cd -\r", Expect: `cd -\r\n.*sftp> `},
		{Type: "pwd\r", Expect: `\r\n` + regexp.QuoteMeta(dir) + `\r\n`},
		{Type: "cd ./-\r", Expect: `cd \./-\r\n.*sftp> `},
		{Type: "pwd\r", Expect: `\r\n` + regexp.QuoteMeta(dir+"/-") + `\r\n`},
		{Type: "cd ..\r", Expect: `cd \.\.\r\n.*sftp> `},
	})
	// A quoted or escaped ~ is a file named ~, like in a shell, not the
	// home directory.
	script(t, []line{
		{Type: `rm -R "~"` + "\r", Expect: `rm -R "~"\r\n.*sftp> `},
	})
	m = listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool {
		_, ok := m["~"]
		return !ok
	})
	if m["-"].Type != "dir" {
		t.Fatalf("After rm -R \"~\": entries = %v", slices.Sorted(maps.Keys(m)))
	}
	if err := execSFTP(t, a, "cd", home); err != nil {
		t.Fatalf("ExecSFTP(cd home) after rm -R \"~\" = %v", err)
	}
	// An empty argument is no file, not the current directory.
	if err := execSFTP(t, a, "cd", dir); err != nil {
		t.Fatalf("ExecSFTP(cd) = %v", err)
	}
	if err := execSFTP(t, a, "rm", "-R", ""); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("ExecSFTP(rm -R \"\") = %v, want an error", err)
	}
	// The target of a symbolic link is a path, as is.
	if err := execSFTP(t, a, "ln", "-s", dir+"/-", dir+"/l"); err != nil {
		t.Fatalf("ExecSFTP(ln -s) = %v", err)
	}
	m = listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool { return m["l"].Type == "link" })
	if got := m["l"].Link; got != dir+"/-" {
		t.Errorf("ln -s %s/- l: target = %q", dir, got)
	}
	// A command for another session, or another directory, doesn't run.
	s = waitSFTP(t, a, "ready", func(s *app.GUISFTP) bool { return s.Ready })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.ExecSFTPIn(ctx, s.Session+1, dir, []string{"rm", dir + "/l"}); !errors.Is(err, app.ErrBusy) {
		t.Errorf("ExecSFTPIn(another session) = %v, want ErrBusy", err)
	}
	if err := a.ExecSFTPIn(ctx, s.Session, home, []string{"rm", dir + "/l"}); !errors.Is(err, app.ErrBusy) {
		t.Errorf("ExecSFTPIn(another directory) = %v, want ErrBusy", err)
	}
	if err := a.ExecSFTPIn(ctx, s.Session, dir, []string{"rm", dir + "/l"}); err != nil {
		t.Errorf("ExecSFTPIn() = %v", err)
	}
	listed(t, a, dir, func(m map[string]app.GUIFileEntry) bool {
		_, ok := m["l"]
		return !ok
	})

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
