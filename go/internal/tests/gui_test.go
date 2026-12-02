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

package tests

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/sshterm/internal/app"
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
	cfg.GUI = true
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
	cancelOnChange := a.OnChange(func(s app.GUIState) {
		select {
		case changes <- s:
		default:
		}
	})
	defer cancelOnChange()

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
	script(t, []line{{Expect: `set jump-hosts 'it'\\''s a host'\r\nDefault jump hosts: it's a host`}})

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
	ch = execAsync(a, "ep", "add", "x", "./web\nsocket")
	if err := waitExec(t, ch); err == nil || !strings.Contains(err.Error(), "invalid character") {
		t.Errorf("Exec() with control character = %v, want invalid character", err)
	}

	// The text that the user already typed is replaced.
	script(t, []line{{Type: "keys gen"}})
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
}
