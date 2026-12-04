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
// It gets a snapshot of the data with SetChangeListener, and makes changes by
// running CLI commands with Exec, which types them at the command prompt. That
// way, the CLI remains the only implementation of every operation, and every
// command that the panel runs is visible in the terminal and its history.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"syscall/js"
	"unicode"
	"unicode/utf8"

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
	// Shortcuts is true when the keyboard shortcuts are on. The page
	// handles the shortcuts of the tabs. It is set even while the GUI is
	// off.
	Shortcuts bool `json:"shortcuts"`
	// Ready is true when the app is at the command prompt, i.e. Exec can
	// run a command. It is false during an sftp session: see SFTP.Ready.
	Ready         bool   `json:"ready"`
	Version       string `json:"version"`
	Persist       bool   `json:"persist"`
	PersistLocked bool   `json:"persistLocked"`
	Theme         string `json:"theme"`
	// JumpHosts is the default jump hosts, or empty if there are none.
	JumpHosts string `json:"jumpHosts"`
	// IDP is the URL of the default identity provider of the new keys, or
	// empty if there is none.
	IDP         string         `json:"idp"`
	Keys        []GUIKey       `json:"keys"`
	Endpoints   []GUIEndpoint  `json:"endpoints"`
	Hosts       []GUIHost      `json:"hosts"`
	Authorities []GUIAuthority `json:"authorities"`
	Agent       GUIAgent       `json:"agent"`
	// SFTP is the state of the sftp session that runs in the tab, or nil
	// if there is none.
	SFTP *GUISFTP `json:"sftp,omitempty"`
}

type GUIKey struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Provider    string `json:"provider,omitempty"`
	WebAuthn    bool   `json:"webauthn,omitempty"`
	Certificate bool   `json:"certificate,omitempty"`
	InAgent     bool   `json:"inAgent,omitempty"`
	// PublicKey is the public key in authorized_keys format.
	PublicKey string `json:"publicKey,omitempty"`
	// AuthorityKey is the public key of the authority that signed the
	// key's certificate, e.g. the identity provider's, if it has one.
	AuthorityKey string `json:"authorityKey,omitempty"`
	// CertAuthority is an authorized_keys line that trusts the
	// certificates of AuthorityKey for the first principal of the key's
	// certificate.
	CertAuthority string `json:"certAuthority,omitempty"`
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
	PublicKey   string `json:"publicKey,omitempty"`
}

type GUIAuthority struct {
	Name        string   `json:"name"`
	Fingerprint string   `json:"fingerprint"`
	Hostnames   []string `json:"hostnames"`
	PublicKey   string   `json:"publicKey,omitempty"`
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

// promptKind identifies the command prompt that an exec request is for.
type promptKind int

const (
	// promptMain is the sshterm> prompt.
	promptMain promptKind = iota
	// promptSFTP is the sftp> prompt of an sftp session.
	promptSFTP
)

type execRequest struct {
	prompt promptKind
	line   string
	done   chan error
}

// guiEnabled returns whether the graphical panel is on. The user's setting
// comes first, then the config's, and it is on by default, except with
// autoConnect.
func (a *App) guiEnabled() bool {
	if a.cfg.AutoConnect != nil {
		return false
	}
	if v, ok := a.data.Params["gui"].(bool); ok {
		return v
	}
	if a.cfg.GUI != nil {
		return *a.cfg.GUI
	}
	return true
}

// Exec runs a CLI command as if the user typed it at the command prompt: it
// is echoed in the terminal and added to the history. The arguments are
// quoted as needed. Exec returns when the command is done, with the error
// that the command returned, if any. The error is also shown in the terminal.
// Exec returns ErrBusy if the app is not at the command prompt.
func (a *App) Exec(ctx context.Context, args []string) error {
	return a.exec(ctx, promptMain, args)
}

// ExecSFTP is like Exec, but it runs an sftp command at the sftp> prompt of
// the sftp session that runs in the tab. It returns ErrBusy if there is no
// session, or if it isn't at its prompt. The command never runs at another
// prompt, e.g. if the session ends first.
func (a *App) ExecSFTP(ctx context.Context, args []string) error {
	return a.exec(ctx, promptSFTP, args)
}

// atPromptKind returns whether the app waits for a command at prompt p.
func (a *App) atPromptKind(p promptKind) bool {
	switch p {
	case promptMain:
		return a.atPrompt.Load() && !a.inShell.Load()
	case promptSFTP:
		return a.sftpAtPrompt.Load()
	}
	return false
}

func (a *App) exec(ctx context.Context, prompt promptKind, args []string) error {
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
		prompt: prompt,
		line:   shellwords.Join(args),
		done:   make(chan error, 1),
	}
	if utf8.RuneCountInString(req.line) > terminal.MaxLineLength {
		return fmt.Errorf("%w: command too long", errInvalidCommand)
	}
	a.guiMu.Lock()
	// The prompt is checked first: Run sets a.term before it sets atPrompt,
	// and before it runs the sftp command, so a.term is the current
	// terminal when the app is at a prompt.
	if !a.atPromptKind(prompt) || a.term == nil || a.execReq != nil {
		a.guiMu.Unlock()
		return ErrBusy
	}
	if !a.term.Inject(req.line) {
		a.guiMu.Unlock()
		return ErrBusy
	}
	a.execReq = req
	a.guiMu.Unlock()

	select {
	case <-ctx.Done():
		// The caller stops waiting. The line is usually read as soon as
		// it is queued, and then the command runs to its end, like one
		// that the user typed. If it is still queued, it doesn't run.
		a.guiMu.Lock()
		if a.execReq == req {
			a.execReq = nil
			a.term.DropInjected()
		}
		a.guiMu.Unlock()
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
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	a.guiPrompt = h
}

func (a *App) guiPromptHandler() GUIPromptHandler {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	return a.guiPrompt
}

// SetGUIOpenHandler sets f to be called when the user asks to open the
// graphical panel with its keyboard shortcut. A nil f removes the handler.
func (a *App) SetGUIOpenHandler(f func()) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	a.onOpenGUI = f
}

// openGUI asks the graphical panel to open. The panel ignores it while it is
// off.
func (a *App) openGUI() {
	a.guiMu.Lock()
	f := a.onOpenGUI
	a.guiMu.Unlock()
	if f == nil {
		return
	}
	// The handler may call javascript, which may throw. It runs after the
	// key event, outside of the terminal's input handler.
	go jsutil.TryCatch(
		f,
		func(err any) { fmt.Fprintf(os.Stderr, "open handler: %v\n", err) },
	)
}

// takeExecRequest is called by the command loop of prompt after it reads line.
// It returns the pending Exec request if line is the request's command. It
// returns skip=true if line must not run: it is the command of a request for
// another prompt. That can't happen when each loop cancels its requests when
// it ends, see cancelExecRequest, but a command must never run at the wrong
// prompt.
func (a *App) takeExecRequest(prompt promptKind, line string, readErr error) (req *execRequest, skip bool) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	req = a.execReq
	a.execReq = nil
	if req == nil {
		return nil, false
	}
	// If the queued line is still there, the user typed this line first,
	// and the queued line must not run later. When the user typed the same
	// command, it is fine to report its result to the request.
	a.term.DropInjected()
	if readErr != nil {
		// The command didn't run.
		req.done <- fmt.Errorf("%w: %w", ErrBusy, readErr)
		return nil, false
	}
	if line != req.line {
		req.done <- ErrBusy
		return nil, false
	}
	if req.prompt != prompt {
		req.done <- ErrBusy
		return nil, true
	}
	return req, false
}

// cancelExecRequest cancels the pending Exec request for prompt, if any, and
// its queued line. The command loop of prompt calls it when it ends, so that
// the line can't be read by another prompt.
func (a *App) cancelExecRequest(prompt promptKind) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	req := a.execReq
	if req == nil || req.prompt != prompt {
		return
	}
	a.execReq = nil
	a.term.DropInjected()
	req.done <- ErrBusy
}

// SetChangeListener sets f to be called with a new snapshot of the state when
// the state may have changed, and once now. While the GUI is off, the snapshot
// only has GUI=false and Shortcuts. A nil f removes the listener.
func (a *App) SetChangeListener(f func(GUIState)) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	a.onChange = f
	a.notifyChange()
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

// notifyOtherApps tells the listener of the other apps in this page that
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

// notifyChange tells the listener that the state may have changed. Changes
// that happen in quick succession are reported together.
func (a *App) notifyChange() {
	select {
	case a.changeCh <- struct{}{}:
	default:
	}
}

// changeNotifier calls the listener when the state changes, until ctx is
// canceled.
func (a *App) changeNotifier(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.changeCh:
			if ctx.Err() != nil {
				return
			}
		}
		a.guiMu.Lock()
		f := a.onChange
		a.guiMu.Unlock()
		if f == nil {
			continue
		}
		state := a.State()
		// While the GUI is off, the page only needs to know that, and
		// whether the shortcuts are on.
		if !state.GUI {
			state = GUIState{Shortcuts: state.Shortcuts}
		}
		// The listener may call javascript, which may throw.
		jsutil.TryCatch(
			func() { f(state) },
			func(err any) { fmt.Fprintf(os.Stderr, "state listener: %v\n", err) },
		)
	}
}

// State returns a snapshot of the app's state. While a command runs, the
// data in it is what it was before the command, see dataState.
func (a *App) State() GUIState {
	state := a.dataState()
	state.Ready = a.atPrompt.Load() && !a.inShell.Load() && a.cfg.AutoConnect == nil
	state.Version = a.cfg.Version
	state.PersistLocked = a.cfg.Persist != nil
	state.Agent = GUIAgent{Keys: []GUIAgentKey{}}
	state.SFTP = a.sftpSnapshot()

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
	// The keys are shared with the cached state of dataState.
	state.Keys = slices.Clone(state.Keys)
	for i := range state.Keys {
		state.Keys[i].InAgent = inAgent[state.Keys[i].Fingerprint]
	}
	return state
}

// dataState returns the part of the state that comes from a.data, after it
// reloads the data that other tabs may have changed. A command changes the
// data, and it may yield while it does, e.g. to save it or to prompt the
// user, so the data is only read while no command runs. While one does,
// dataState returns the state that it last read.
func (a *App) dataState() GUIState {
	a.dataStateMu.Lock()
	defer a.dataStateMu.Unlock()
	if !a.cmdMu.TryLock() {
		return a.dataStateCache
	}
	defer a.cmdMu.Unlock()

	a.refreshDB()
	// Another tab may have changed the theme, or `db wipe` removed it.
	if theme := a.savedTheme(); theme != a.theme {
		a.setTheme(theme)
	}

	state := GUIState{
		GUI:         a.guiEnabled(),
		Shortcuts:   a.shortcutsEnabled(),
		Persist:     a.data.Persist,
		Theme:       a.savedTheme(),
		JumpHosts:   a.defaultJumpHosts(),
		IDP:         a.defaultIDP(),
		Keys:        []GUIKey{},
		Endpoints:   []GUIEndpoint{},
		Hosts:       []GUIHost{},
		Authorities: []GUIAuthority{},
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
			gk.PublicKey = authorizedKey(pub, k.Name)
		}
		if cert := k.parseCert(); cert != nil {
			gk.AuthorityKey = authorizedKey(cert.SignatureKey, k.Provider)
			gk.CertAuthority = certAuthorityLine(cert, gk.AuthorityKey)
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
			gh.PublicKey = authorizedKey(pub, h.Name)
		}
		state.Hosts = append(state.Hosts, gh)
	}
	for _, ca := range a.data.Authorities {
		hostnames := append([]string{}, ca.Hostnames...)
		gca := GUIAuthority{
			Name:        ca.Name,
			Fingerprint: ca.Fingerprint,
			Hostnames:   hostnames,
		}
		if pub, err := ssh.ParsePublicKey(ca.Public); err == nil {
			gca.PublicKey = authorizedKey(pub, ca.Name)
		}
		state.Authorities = append(state.Authorities, gca)
	}
	sort.Slice(state.Keys, func(i, j int) bool { return state.Keys[i].Name < state.Keys[j].Name })
	sort.Slice(state.Endpoints, func(i, j int) bool { return state.Endpoints[i].Name < state.Endpoints[j].Name })
	sort.Slice(state.Hosts, func(i, j int) bool { return state.Hosts[i].Name < state.Hosts[j].Name })
	sort.Slice(state.Authorities, func(i, j int) bool { return state.Authorities[i].Name < state.Authorities[j].Name })
	a.dataStateCache = state
	return state
}

// GUIBridge returns the javascript functions that the graphical panel uses:
//
//   - exec(argv, prompt): runs a command, see Exec. prompt is optional: with
//     'sftp', the command runs at the sftp> prompt of the tab's sftp session,
//     see ExecSFTP. It returns a Promise that is rejected with the command's
//     error. The error's notRun property is true when the command didn't run,
//     e.g. because another command is running. These errors are not shown in
//     the terminal.
//   - onChange(cb): calls cb(state) when the state may have changed, see
//     SetChangeListener. It returns a function that unregisters cb.
//   - onPrompt(cb): calls cb(request, signal) to answer the prompts of the
//     commands that exec runs, see terminal.PromptRequest. cb returns a
//     Promise for the answer, a string, or null if the user canceled. signal
//     is an AbortSignal that is aborted when the command is canceled, e.g.
//     when the tab is closed: cb should then stop asking. onPrompt returns a
//     function that unregisters cb.
//   - onOpen(cb): calls cb() when the user presses the keyboard shortcut that
//     opens the panel, see SetGUIOpenHandler. It returns a function that
//     unregisters cb.
//
// release releases the functions. They must not be called after that.
func (a *App) GUIBridge() (funcs map[string]any, release func()) {
	exec := js.FuncOf(func(this js.Value, args []js.Value) any {
		var argv []string
		if len(args) >= 1 && args[0].InstanceOf(jsutil.Array) {
			for i := range args[0].Length() {
				v := args[0].Index(i)
				if v.Type() != js.TypeString {
					argv = nil
					break
				}
				argv = append(argv, v.String())
			}
		}
		prompt, promptOK := promptMain, true
		if len(args) >= 2 && !args[1].IsUndefined() {
			switch {
			case args[1].Type() == js.TypeString && args[1].String() == "sftp":
				prompt = promptSFTP
			case args[1].Type() == js.TypeString && args[1].String() == "sshterm":
			default:
				promptOK = false
			}
		}
		var cb js.Func
		cb = js.FuncOf(func(this js.Value, args []js.Value) any {
			cb.Release()
			resolve, reject := args[0], args[1]
			go func() {
				var err error
				switch {
				case len(argv) == 0:
					err = fmt.Errorf("%w: expected an array of strings", errInvalidCommand)
				case !promptOK:
					err = fmt.Errorf("%w: unknown prompt", errInvalidCommand)
				default:
					err = a.exec(context.Background(), prompt, argv)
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
	})
	// register returns a javascript function that calls set with its
	// argument, a function, and returns a function that calls set with
	// null, unless the javascript function was called again since.
	register := func(name string, set func(cb js.Value)) js.Func {
		var last int
		return js.FuncOf(func(this js.Value, args []js.Value) any {
			if len(args) != 1 || args[0].Type() != js.TypeFunction {
				return jsutil.Error.New(name + ": expected a function")
			}
			last++
			id := last
			set(args[0])
			var unregister js.Func
			unregister = js.FuncOf(func(this js.Value, args []js.Value) any {
				if last == id {
					set(js.Null())
				}
				unregister.Release()
				return nil
			})
			return unregister
		})
	}
	onChange := register("onChange", func(cb js.Value) {
		if cb.IsNull() {
			a.SetChangeListener(nil)
			return
		}
		a.SetChangeListener(func(state GUIState) {
			v, err := stateToJS(state)
			if err != nil {
				return
			}
			cb.Invoke(v)
		})
	})
	onPrompt := register("onPrompt", func(cb js.Value) {
		if cb.IsNull() {
			a.SetGUIPromptHandler(nil)
			return
		}
		a.SetGUIPromptHandler(func(ctx context.Context, req terminal.PromptRequest) (string, bool) {
			return jsPrompt(ctx, cb, req)
		})
	})
	onOpen := register("onOpen", func(cb js.Value) {
		if cb.IsNull() {
			a.SetGUIOpenHandler(nil)
			return
		}
		a.SetGUIOpenHandler(func() { cb.Invoke() })
	})
	funcs = map[string]any{
		"exec":     exec,
		"onChange": onChange,
		"onPrompt": onPrompt,
		"onOpen":   onOpen,
	}
	release = func() {
		exec.Release()
		onChange.Release()
		onPrompt.Release()
		onOpen.Release()
	}
	return funcs, release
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
