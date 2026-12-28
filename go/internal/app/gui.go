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
	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

// ErrBusy is returned by Exec when the app is not at the command prompt, e.g.
// because another command is running.
var ErrBusy = errors.New("busy")

// errInvalidCommand is returned by Exec when the command can't be run.
var errInvalidCommand = errors.New("invalid command")

// errMoved is returned by ExecSFTPIn when the session, or its current
// directory, isn't the one that the command was built for.
var errMoved = fmt.Errorf("%w: the sftp session or its folder changed", ErrBusy)

// sftpWhere is where a command of the panel must run: the sftp session,
// see GUISFTP.Session, and its current directory.
type sftpWhere struct {
	session int
	cwd     string
}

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
	// MaxLineLength is the length, in runes, of the longest command line,
	// see terminal.MaxLineLength: the panel splits longer commands.
	MaxLineLength int `json:"maxLineLength"`
	// FilesWidth is the width of the file manager, in CSS pixels, that
	// the user chose, or 0. See SetFilesWidth.
	FilesWidth int `json:"filesWidth,omitempty"`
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
	Name string       `json:"name"`
	Keys []GUIHostKey `json:"keys"`
}

type GUIHostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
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
	// args are the arguments that line is built from, see
	// sftpPaths.checkLiteral.
	args []string
	// files are the files of a drop, which put uploads instead of asking
	// the user for them, see dropFiles.
	files []jsutil.ImportedFile
	done  chan error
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
	return a.exec(ctx, promptMain, args, nil, nil)
}

// ExecSFTP is like Exec, but it runs an sftp command at the sftp> prompt of
// the sftp session that runs in the tab. It returns ErrBusy if there is no
// session, or if it isn't at its prompt. The command never runs at another
// prompt, e.g. if the session ends first.
func (a *App) ExecSFTP(ctx context.Context, args []string) error {
	return a.exec(ctx, promptSFTP, args, nil, nil)
}

// ExecSFTPIn is like ExecSFTP, but the command runs only in the session
// whose number is session, see GUISFTP.Session, when its current directory
// is cwd: e.g. the panel builds a command from the state, and the user may
// change directory, or start another session, meanwhile. Otherwise, it
// returns an error that wraps ErrBusy.
func (a *App) ExecSFTPIn(ctx context.Context, session int, cwd string, args []string) error {
	return a.exec(ctx, promptSFTP, args, &sftpWhere{session: session, cwd: cwd}, nil)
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

func (a *App) exec(ctx context.Context, prompt promptKind, args []string, where *sftpWhere, files []jsutil.ImportedFile) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: empty command", errInvalidCommand)
	}
	for _, arg := range args {
		for _, r := range arg {
			// Like a typed command, see runCommandLine: tabs and
			// newlines at the main prompt, e.g. for the remote
			// commands. Never at the sftp> prompt.
			if unicode.IsControl(r) && (prompt != promptMain || (r != '\t' && r != '\n')) {
				return &shownError{msg: errInvalidCommand.Error() + ": invalid character in " + termsafe.DisplayName(arg), err: errInvalidCommand}
			}
		}
	}
	req := &execRequest{
		prompt: prompt,
		line:   shellwords.Join(args),
		args:   slices.Clone(args),
		files:  files,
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
	// At the sftp> prompt, the session's state is that of its current
	// directory: the loop updates it before the prompt, and a line that
	// the user types meanwhile cancels the request, see takeExecRequest.
	if where != nil {
		a.sftpMu.Lock()
		s := a.sftpState
		moved := s == nil || s.Session != where.session || !s.isCwd(where.cwd)
		a.sftpMu.Unlock()
		if moved {
			a.guiMu.Unlock()
			return errMoved
		}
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

// SetFilesShown tells the app whether the panel shows the files of the sftp
// session, i.e. whether the file manager is open. The session's directory is
// only read while it is: when it opens, the directory is read again, and
// then after each command. While it is closed, State has the entries that
// were read last, with their Dir, which may not be the current directory.
func (a *App) SetFilesShown(shown bool) {
	a.sftpMu.Lock()
	changed := a.sftpShown != shown
	a.sftpShown = shown
	relist := a.sftpRelist
	a.sftpMu.Unlock()
	if changed && shown && relist != nil {
		relist()
	}
}

// The limits of the width of the file manager: minFilesWidth is the page's
// minFilesWidth. The page also keeps it smaller than the window.
const (
	minFilesWidth = 260
	maxFilesWidth = 10000
)

// savedFilesWidth returns the width of the file manager that the user chose,
// or 0.
func (a *App) savedFilesWidth() int {
	// The params that are read from the database have float64 numbers.
	if v, ok := a.data.Params["filesWidth"].(float64); ok && v >= minFilesWidth && v <= maxFilesWidth {
		return int(v)
	}
	return 0
}

// SetFilesWidth saves the width of the file manager, in CSS pixels, that the
// user chose by resizing it, when the database is persisted. It is a layout
// preference, saved like a setting, but not by a command: it changes during
// sftp sessions, while the main prompt is busy. The data belongs to the
// command that runs, so it is saved when no command runs, e.g. after the
// session; the last width wins. The state then has it, see
// GUIState.FilesWidth, also in the other tabs.
func (a *App) SetFilesWidth(width int) {
	if width < minFilesWidth || width > maxFilesWidth {
		return
	}
	a.filesWidthMu.Lock()
	defer a.filesWidthMu.Unlock()
	a.filesWidth = width
	if a.filesWidthSaving {
		return
	}
	a.filesWidthSaving = true
	go func() {
		a.cmdMu.Lock()
		a.filesWidthMu.Lock()
		width := a.filesWidth
		a.filesWidthSaving = false
		a.filesWidthMu.Unlock()
		// The database is gone when the app is done.
		if a.db != nil && a.refreshDB() == nil && a.data.Persist && a.savedFilesWidth() != width {
			a.data.Params["filesWidth"] = float64(width)
			if err := a.saveParams(true); err != nil {
				fmt.Fprintf(os.Stderr, "filesWidth: %v\n", err)
			}
		}
		a.cmdMu.Unlock()
		// Also when nothing was saved: a change, e.g. the end of the
		// sftp session, may have been notified meanwhile, and its state
		// read while this held cmdMu, i.e. the one before, see dataState.
		a.notifyChange()
	}()
}

// SetGUIOpenHandler sets f to be called when the user asks to open the
// graphical panel with its keyboard shortcut. A nil f removes the handler.
func (a *App) SetGUIOpenHandler(f func()) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	a.onOpenGUI = f
}

// SetGUIViewHandler sets f to show the files of the sftp view command, e.g.
// in a dialog of the page. f is first called with a nil content: if it still
// has the content of the same file, i.e. the same session, path, size, and
// modification time, it shows it, and returns true. Otherwise, f is called
// again with the file's content, which comes from the server: it is
// untrusted. It returns whether it showed the file: view fails if it didn't,
// e.g. the tab is closed. A nil f removes the handler: view then fails.
func (a *App) SetGUIViewHandler(f func(ViewFile, []byte) (bool, error)) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	a.onView = f
}

// viewHandler returns the handler of the view command, or nil.
func (a *App) viewHandler() func(ViewFile, []byte) (bool, error) {
	a.guiMu.Lock()
	defer a.guiMu.Unlock()
	return a.onView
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
		// While the GUI is off, the page only needs to know that,
		// whether the shortcuts are on, and the theme, for the dialogs
		// that it still shows, e.g. the viewer.
		if !state.GUI {
			state = GUIState{Shortcuts: state.Shortcuts, Theme: state.Theme}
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
		MaxLineLength: terminal.MaxLineLength,
		GUI:           a.guiEnabled(),
		Shortcuts:     a.shortcutsEnabled(),
		Persist:       a.data.Persist,
		Theme:         a.savedTheme(),
		FilesWidth:    a.savedFilesWidth(),
		JumpHosts:     a.defaultJumpHosts(),
		IDP:           a.defaultIDP(),
		Keys:          []GUIKey{},
		Endpoints:     []GUIEndpoint{},
		Hosts:         []GUIHost{},
		Authorities:   []GUIAuthority{},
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
		gh := GUIHost{Name: h.Name, Keys: []GUIHostKey{}}
		for _, pub := range h.publicKeys() {
			gh.Keys = append(gh.Keys, GUIHostKey{
				Type:        pub.Type(),
				Fingerprint: ssh.FingerprintSHA256(pub),
				PublicKey:   authorizedKey(pub, h.Name),
			})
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
//   - exec(argv, prompt, where): runs a command, see Exec. prompt is
//     optional: with 'sftp', the command runs at the sftp> prompt of the
//     tab's sftp session, see ExecSFTP. where, also optional, is {session,
//     cwd}: the command runs only in that session, in that directory, see
//     ExecSFTPIn. It returns a Promise that is rejected with the command's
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
//   - setFilesShown(shown): tells the app whether the panel shows the files
//     of the sftp session, see SetFilesShown.
//   - setFilesWidth(width): saves the width of the file manager, see
//     SetFilesWidth.
//   - onView(cb): calls cb(file, content) to show a file of the sftp view
//     command, see SetGUIViewHandler. file is a ViewFile, and content a
//     Uint8Array, or null: cb then returns true if it showed the file from
//     its cache. onView returns a function that unregisters cb.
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
		// The session and the directory where an sftp command must run,
		// if given, see ExecSFTPIn.
		var where *sftpWhere
		if len(args) >= 3 && args[2].Type() == js.TypeObject {
			s, c := args[2].Get("session"), args[2].Get("cwd")
			if prompt != promptSFTP || s.Type() != js.TypeNumber || c.Type() != js.TypeString {
				promptOK = false
			} else {
				where = &sftpWhere{session: s.Int(), cwd: c.String()}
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
					err = a.exec(context.Background(), prompt, argv, where, nil)
				}
				if err == nil {
					resolve.Invoke()
					return
				}
				// The page shows the message as is.
				e := jsutil.Error.New(errorText(err))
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
	setFilesShown := js.FuncOf(func(this js.Value, args []js.Value) any {
		a.SetFilesShown(len(args) >= 1 && args[0].Type() == js.TypeBoolean && args[0].Bool())
		return nil
	})
	onView := register("onView", func(cb js.Value) {
		if cb.IsNull() {
			a.SetGUIViewHandler(nil)
			return
		}
		a.SetGUIViewHandler(func(f ViewFile, content []byte) (bool, error) {
			b, err := json.Marshal(f)
			if err != nil {
				return false, err
			}
			c := js.Null()
			if content != nil {
				c = jsutil.Uint8ArrayFromBytes(content)
			}
			var shown bool
			var jsErr error
			jsutil.TryCatch(
				func() {
					v := cb.Invoke(js.Global().Get("JSON").Call("parse", string(b)), c)
					shown = v.Type() == js.TypeBoolean && v.Bool()
				},
				func(err any) { jsErr = fmt.Errorf("viewer: %v", err) },
			)
			return shown, jsErr
		})
	})
	setFilesWidth := js.FuncOf(func(this js.Value, args []js.Value) any {
		if len(args) >= 1 && args[0].Type() == js.TypeNumber {
			if w := args[0].Float(); w >= minFilesWidth && w <= maxFilesWidth {
				a.SetFilesWidth(int(w))
			}
		}
		return nil
	})
	funcs = map[string]any{
		"setFilesWidth": setFilesWidth,
		"exec":          exec,
		"onChange":      onChange,
		"onPrompt":      onPrompt,
		"onOpen":        onOpen,
		"setFilesShown": setFilesShown,
		"onView":        onView,
	}
	release = func() {
		onView.Release()
		setFilesWidth.Release()
		setFilesShown.Release()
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
