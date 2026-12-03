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

package app

// This file is the interface between the app and the optional graphical
// panel (docroot/gui.mjs). The panel never changes the app's data directly.
// It reads a snapshot of the data with State, and makes changes by running
// CLI commands with Exec, which types them at the command prompt. That way,
// the CLI remains the only implementation of every operation, and every
// command that the panel runs is visible in the terminal and its history.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"syscall/js"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/jsutil"
	"github.com/c2FmZQ/sshterm/internal/shellwords"
	"github.com/c2FmZQ/sshterm/internal/terminal"
)

// ErrBusy is returned by Exec when the app is not at the command prompt, e.g.
// because another command is running.
var ErrBusy = errors.New("busy")

// errInvalidCommand is returned by Exec when the command can't be run.
var errInvalidCommand = errors.New("invalid command")

// GUIState is a snapshot of the app's state for the graphical panel. It never
// contains private key material.
type GUIState struct {
	// GUI is true when the graphical panel should be shown.
	GUI bool `json:"gui"`
	// Ready is true when the app is at the command prompt, i.e. Exec can
	// run a command.
	Ready         bool   `json:"ready"`
	Version       string `json:"version"`
	Persist       bool   `json:"persist"`
	PersistLocked bool   `json:"persistLocked"`
	Theme         string `json:"theme"`
	// JumpHosts is the default jump hosts, or empty if there are none.
	JumpHosts   string         `json:"jumpHosts"`
	Keys        []GUIKey       `json:"keys"`
	Endpoints   []GUIEndpoint  `json:"endpoints"`
	Hosts       []GUIHost      `json:"hosts"`
	Authorities []GUIAuthority `json:"authorities"`
	Agent       GUIAgent       `json:"agent"`
}

type GUIKey struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Provider    string `json:"provider,omitempty"`
	WebAuthn    bool   `json:"webauthn,omitempty"`
	Certificate bool   `json:"certificate,omitempty"`
	InAgent     bool   `json:"inAgent,omitempty"`
}

type GUIEndpoint struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Hostname string `json:"hostname,omitempty"`
}

type GUIHost struct {
	Name        string `json:"name"`
	Type        string `json:"type,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type GUIAuthority struct {
	Name        string   `json:"name"`
	Fingerprint string   `json:"fingerprint"`
	Hostnames   []string `json:"hostnames"`
}

type GUIAgent struct {
	Locked bool          `json:"locked"`
	Keys   []GUIAgentKey `json:"keys"`
}

type GUIAgentKey struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// GUIPromptHandler answers a prompt of a command that Exec runs, e.g. with a
// dialog. It returns ok=false when the user cancels the prompt. ctx is
// canceled when the command is, e.g. when the tab is closed: the handler
// should then stop asking.
type GUIPromptHandler func(ctx context.Context, req terminal.PromptRequest) (answer string, ok bool)

type execRequest struct {
	line string
	done chan error
}

func (a *App) guiEnabled() bool {
	if a.cfg.AutoConnect != nil {
		return false
	}
	if v, ok := a.data.Params["gui"].(bool); ok {
		return v
	}
	return a.cfg.GUI
}

// Exec runs a CLI command as if the user typed it at the command prompt: it
// is echoed in the terminal and added to the history. The arguments are
// quoted as needed. Exec returns when the command is done, with the error
// that the command returned, if any. The error is also shown in the terminal.
// Exec returns ErrBusy if the app is not at the command prompt.
func (a *App) Exec(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: empty command", errInvalidCommand)
	}
	for _, arg := range args {
		for _, r := range arg {
			if unicode.IsControl(r) {
				return fmt.Errorf("%w: invalid character in %q", errInvalidCommand, arg)
			}
		}
	}
	req := &execRequest{
		line: shellwords.Join(args),
		done: make(chan error, 1),
	}
	a.execMu.Lock()
	if a.term == nil || a.execReq != nil || !a.atPrompt.Load() || a.inShell.Load() {
		a.execMu.Unlock()
		return ErrBusy
	}
	if !a.term.Inject(req.line) {
		a.execMu.Unlock()
		return ErrBusy
	}
	a.execReq = req
	a.execMu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-req.done:
		return err
	}
}

// SetGUIPromptHandler sets the handler that answers the prompts of the
// commands that Exec runs, e.g. with dialogs, instead of the terminal. The
// commands that the user types always use the terminal. A nil handler
// restores the default.
func (a *App) SetGUIPromptHandler(h GUIPromptHandler) {
	a.execMu.Lock()
	defer a.execMu.Unlock()
	a.guiPrompt = h
}

func (a *App) guiPromptHandler() GUIPromptHandler {
	a.execMu.Lock()
	defer a.execMu.Unlock()
	return a.guiPrompt
}

// takeExecRequest is called by the command loop after it reads line. It
// returns the pending Exec request if line is the request's command.
func (a *App) takeExecRequest(line string, readErr error) *execRequest {
	a.execMu.Lock()
	defer a.execMu.Unlock()
	req := a.execReq
	a.execReq = nil
	if req == nil {
		return nil
	}
	// If the queued line is still there, the user typed this line first,
	// and the queued line must not run later. When the user typed the same
	// command, it is fine to report its result to the request.
	a.term.DropInjected()
	if readErr != nil {
		req.done <- readErr
		return nil
	}
	if line != req.line {
		req.done <- ErrBusy
		return nil
	}
	return req
}

// OnChange registers f to be called with a new snapshot of the state when the
// state may have changed. The returned function unregisters f.
func (a *App) OnChange(f func(GUIState)) (cancel func()) {
	a.listenersMu.Lock()
	defer a.listenersMu.Unlock()
	id := a.listenerCount
	a.listenerCount++
	a.listeners[id] = f
	a.notifyChange()
	return func() {
		a.listenersMu.Lock()
		defer a.listenersMu.Unlock()
		delete(a.listeners, id)
	}
}

// allApps are the apps that run in this page, one per tab. They share the SSH
// agent, and their data when it is saved in the browser.
var (
	allAppsMu sync.Mutex
	allApps   = make(map[*App]struct{})
)

func (a *App) register() (unregister func()) {
	allAppsMu.Lock()
	defer allAppsMu.Unlock()
	allApps[a] = struct{}{}
	return func() {
		allAppsMu.Lock()
		defer allAppsMu.Unlock()
		delete(allApps, a)
	}
}

// notifyOtherApps tells the listeners of the other apps in this page that
// their state may have changed, e.g. after a command changed the SSH agent.
func (a *App) notifyOtherApps() {
	allAppsMu.Lock()
	defer allAppsMu.Unlock()
	for other := range allApps {
		if other != a {
			other.notifyChange()
		}
	}
}

// notifyChange tells the listeners that the state may have changed. Changes
// that happen in quick succession are reported together.
func (a *App) notifyChange() {
	select {
	case a.changeCh <- struct{}{}:
	default:
	}
}

// changeNotifier calls the listeners when the state changes, until ctx is
// canceled.
func (a *App) changeNotifier(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.changeCh:
		}
		a.listenersMu.Lock()
		n := len(a.listeners)
		a.listenersMu.Unlock()
		if n == 0 {
			continue
		}
		state := a.State()
		a.listenersMu.Lock()
		ids := make([]int, 0, len(a.listeners))
		for id := range a.listeners {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		listeners := make([]func(GUIState), 0, len(ids))
		for _, id := range ids {
			listeners = append(listeners, a.listeners[id])
		}
		a.listenersMu.Unlock()
		for _, f := range listeners {
			// A listener may call javascript, which may throw.
			jsutil.TryCatch(
				func() { f(state) },
				func(err any) { fmt.Fprintf(os.Stderr, "state listener: %v\n", err) },
			)
		}
	}
}

// State returns a snapshot of the app's state.
func (a *App) State() GUIState {
	// Reload the data that other tabs may have changed, but not while a
	// command is using it.
	if a.cmdMu.TryLock() {
		a.refreshDB()
		a.cmdMu.Unlock()
	}

	state := GUIState{
		GUI:           a.guiEnabled(),
		Ready:         a.atPrompt.Load() && !a.inShell.Load() && a.cfg.AutoConnect == nil,
		Version:       a.cfg.Version,
		Persist:       a.data.Persist,
		PersistLocked: a.cfg.Persist != nil,
		Theme:         a.cfg.Theme,
		JumpHosts:     a.defaultJumpHosts(),
		Keys:          []GUIKey{},
		Endpoints:     []GUIEndpoint{},
		Hosts:         []GUIHost{},
		Authorities:   []GUIAuthority{},
		Agent:         GUIAgent{Keys: []GUIAgentKey{}},
	}
	if theme, ok := a.data.Params["theme"].(string); ok {
		state.Theme = theme
	}

	inAgent := make(map[string]bool)
	if kr, ok := globalAgent.(*keyRing); ok {
		kr.mu.Lock()
		state.Agent.Locked = kr.locked
		// Like the agent itself, don't reveal the keys while it is
		// locked.
		if !kr.locked {
			for _, k := range kr.keys {
				pub := rawPublicKey(k.signer)
				fp := ssh.FingerprintSHA256(pub)
				inAgent[fp] = true
				state.Agent.Keys = append(state.Agent.Keys, GUIAgentKey{
					Name:        k.comment,
					Type:        pub.Type(),
					Fingerprint: fp,
				})
			}
		}
		kr.mu.Unlock()
	}

	for _, k := range a.data.Keys {
		gk := GUIKey{
			Name:        k.Name,
			Provider:    k.Provider,
			WebAuthn:    k.isWebAuthn(),
			Certificate: k.parseCert() != nil,
		}
		if pub, err := k.sshPublicKey(); err == nil {
			gk.Type = pub.Type()
			gk.Fingerprint = ssh.FingerprintSHA256(pub)
			gk.InAgent = inAgent[gk.Fingerprint]
		}
		state.Keys = append(state.Keys, gk)
	}
	for _, ep := range a.data.Endpoints {
		state.Endpoints = append(state.Endpoints, GUIEndpoint{
			Name:     ep.Name,
			URL:      ep.URL,
			Hostname: ep.Hostname,
		})
	}
	for _, h := range a.data.Hosts {
		gh := GUIHost{Name: h.Name}
		if pub, err := ssh.ParsePublicKey(h.Key); err == nil {
			gh.Type = pub.Type()
			gh.Fingerprint = ssh.FingerprintSHA256(pub)
		}
		state.Hosts = append(state.Hosts, gh)
	}
	for _, ca := range a.data.Authorities {
		hostnames := append([]string{}, ca.Hostnames...)
		state.Authorities = append(state.Authorities, GUIAuthority{
			Name:        ca.Name,
			Fingerprint: ca.Fingerprint,
			Hostnames:   hostnames,
		})
	}
	sort.Slice(state.Keys, func(i, j int) bool { return state.Keys[i].Name < state.Keys[j].Name })
	sort.Slice(state.Endpoints, func(i, j int) bool { return state.Endpoints[i].Name < state.Endpoints[j].Name })
	sort.Slice(state.Hosts, func(i, j int) bool { return state.Hosts[i].Name < state.Hosts[j].Name })
	sort.Slice(state.Authorities, func(i, j int) bool { return state.Authorities[i].Name < state.Authorities[j].Name })
	return state
}

// GUIBridge returns the javascript functions that the graphical panel uses:
//
//   - exec(argv): runs a command, see Exec. It returns a Promise that is
//     rejected with the command's error. The error's notRun property is true
//     when the command didn't run, e.g. because another command is running.
//     These errors are not shown in the terminal.
//   - state(): returns a Promise for a snapshot of the state, see State.
//   - onChange(cb): calls cb(state) when the state may have changed. It
//     returns a function that unregisters cb.
//   - onPrompt(cb): calls cb(request, signal) to answer the prompts of the
//     commands that exec runs, see terminal.PromptRequest. cb returns a
//     Promise for the answer, a string, or null if the user canceled. signal
//     is an AbortSignal that is aborted when the command is canceled, e.g.
//     when the tab is closed: cb should then stop asking. onPrompt returns a
//     function that unregisters cb.
func (a *App) GUIBridge() map[string]any {
	return map[string]any{
		"exec": js.FuncOf(func(this js.Value, args []js.Value) any {
			var argv []string
			if len(args) == 1 && args[0].InstanceOf(jsutil.Array) {
				for i := range args[0].Length() {
					v := args[0].Index(i)
					if v.Type() != js.TypeString {
						argv = nil
						break
					}
					argv = append(argv, v.String())
				}
			}
			var cb js.Func
			cb = js.FuncOf(func(this js.Value, args []js.Value) any {
				cb.Release()
				resolve, reject := args[0], args[1]
				go func() {
					var err error
					if len(argv) == 0 {
						err = fmt.Errorf("%w: expected an array of strings", errInvalidCommand)
					} else {
						err = a.Exec(context.Background(), argv)
					}
					if err == nil {
						resolve.Invoke()
						return
					}
					e := jsutil.Error.New(err.Error())
					e.Set("notRun", errors.Is(err, ErrBusy) || errors.Is(err, errInvalidCommand))
					reject.Invoke(e)
				}()
				return nil
			})
			return jsutil.Promise.New(cb)
		}),
		"state": js.FuncOf(func(this js.Value, args []js.Value) any {
			return jsutil.NewPromise(func() (any, error) {
				return stateToJS(a.State())
			})
		}),
		"onChange": js.FuncOf(func(this js.Value, args []js.Value) any {
			if len(args) != 1 || args[0].Type() != js.TypeFunction {
				return jsutil.Error.New("onChange: expected a function")
			}
			cb := args[0]
			cancel := a.OnChange(func(state GUIState) {
				v, err := stateToJS(state)
				if err != nil {
					return
				}
				cb.Invoke(v)
			})
			var unregister js.Func
			unregister = js.FuncOf(func(this js.Value, args []js.Value) any {
				cancel()
				unregister.Release()
				return nil
			})
			return unregister
		}),
		"onPrompt": js.FuncOf(func(this js.Value, args []js.Value) any {
			if len(args) != 1 || args[0].Type() != js.TypeFunction {
				return jsutil.Error.New("onPrompt: expected a function")
			}
			cb := args[0]
			a.SetGUIPromptHandler(func(ctx context.Context, req terminal.PromptRequest) (string, bool) {
				return jsPrompt(ctx, cb, req)
			})
			var unregister js.Func
			unregister = js.FuncOf(func(this js.Value, args []js.Value) any {
				a.SetGUIPromptHandler(nil)
				unregister.Release()
				return nil
			})
			return unregister
		}),
	}
}

// jsPrompt asks the javascript function cb to answer req. See onPrompt in
// GUIBridge.
func jsPrompt(ctx context.Context, cb js.Value, req terminal.PromptRequest) (answer string, ok bool) {
	b, err := json.Marshal(req)
	if err != nil {
		return "", false
	}
	abort := js.Global().Get("AbortController").New()
	stop := context.AfterFunc(ctx, func() { abort.Call("abort") })
	defer stop()

	var p js.Value
	var threw bool
	jsutil.TryCatch(
		func() { p = cb.Invoke(js.Global().Get("JSON").Call("parse", string(b)), abort.Get("signal")) },
		func(err any) {
			fmt.Fprintf(os.Stderr, "prompt: %v\n", err)
			threw = true
		},
	)
	if threw {
		return "", false
	}
	type result struct {
		v   js.Value
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := jsutil.Await(p)
		ch <- result{v, err}
	}()
	select {
	case <-ctx.Done():
		return "", false
	case r := <-ch:
		if r.err != nil || r.v.Type() != js.TypeString {
			return "", false
		}
		return r.v.String(), true
	}
}

func stateToJS(state GUIState) (js.Value, error) {
	b, err := json.Marshal(state)
	if err != nil {
		return js.Undefined(), err
	}
	return js.Global().Get("JSON").Call("parse", string(b)), nil
}
