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

package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"
	"unicode"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh/agent"

	"github.com/c2FmZQ/sshterm/config"
	"github.com/c2FmZQ/sshterm/internal/indexeddb"
	"github.com/c2FmZQ/sshterm/internal/jsutil"
	"github.com/c2FmZQ/sshterm/internal/shellwords"
	"github.com/c2FmZQ/sshterm/internal/terminal"
	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

var backupMagic = []byte{0xe2, 0x9b, 0x94, '0'}

// maxBackupSize is the largest backup that `db backup` makes and `db restore`
// reads. A key with a certificate is about 1 KB with ed25519, but up to about
// 23 KB with ML-DSA.
const maxBackupSize = 4 << 20

const defaultDBName = "sshterm"

type Config struct {
	Term    js.Value `json:"-"`
	Version string   `json:"-"`
	config.Config

	// Used in tests
	UploadHook   func(accept string, multiple bool) []jsutil.ImportedFile `json:"-"`
	DownloadHook func(content []byte, name, typ string) error             `json:"-"`
	StreamHook   func(url string) error                                   `json:"-"`
}

var globalAgent agent.Agent = &keyRing{}
var globalLastDBChange time.Time

func New(cfg *Config) (*App, error) {
	app := &App{
		cfg: *cfg,
		data: appData{
			Persist:     true,
			Authorities: make(map[string]*authority),
			Endpoints:   make(map[string]*endpoint),
			Hosts:       make(map[string]*host),
			Keys:        make(map[string]*key),
			Params:      make(map[string]any),
		},
		inShell:      new(atomic.Bool),
		atPrompt:     new(atomic.Bool),
		sftpAtPrompt: new(atomic.Bool),
		changeCh:     make(chan struct{}, 1),
	}
	app.commands = []*cli.App{
		{
			Name:            "clear",
			Usage:           "Clear the terminal",
			UsageText:       "clear",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				app.term.Clear()
				return nil
			},
		},
		{
			Name:            "reload",
			Usage:           "Reload the page",
			UsageText:       "reload",
			HideHelpCommand: true,
			Action: func(ctx *cli.Context) error {
				js.Global().Get("location").Call("reload")
				return nil
			},
		},
		{
			Name:            "version",
			Usage:           "Show version",
			UsageText:       "version",
			HideHelpCommand: true,
			Flags: []cli.Flag{
				&cli.BoolFlag{
					Name:  "build",
					Value: false,
					Usage: "Display build information",
				},
			},
			Action: func(ctx *cli.Context) error {
				app.term.Printf("%s\n", app.cfg.Version)
				if ctx.Bool("build") {
					app.term.Printf("\nBuildInfo:\n")
					if info, ok := debug.ReadBuildInfo(); ok {
						app.term.Printf("%s", termsafe.Text(info.String()))
					}
				}
				return nil
			},
		},
		app.sshCommand(),
		app.sftpCommand(),
		app.caCommand(),
		app.epCommand(),
		app.hostsCommand(),
		app.keysCommand(),
		app.agentCommand(),
		app.dbCommand(),
		app.setCommand(),
	}
	app.autoCompleter = &autoCompleter{
		cmds:      app.commands,
		moreWords: app.autoCompleteWords,
	}
	sort.Slice(app.commands, func(i, j int) bool {
		return app.commands[i].Name < app.commands[j].Name
	})
	return app, nil
}

type App struct {
	cfg           Config
	ctx           context.Context
	cancel        context.CancelFunc
	term          *terminal.Terminal
	autoCompleter *autoCompleter
	db            *indexeddb.DB
	data          appData
	lastDBRefresh time.Time
	// dbLoaded is true once the data was read from a.db, see refreshDB.
	dbLoaded bool
	// ssoDeclined is set when the user declined to log in during the
	// current command.
	ssoDeclined bool
	bc          js.Value

	commands     []*cli.App
	streamHelper *jsutil.StreamHelper

	inShell  *atomic.Bool
	atPrompt *atomic.Bool
	// sftpAtPrompt is set while an sftp session waits at its sftp> prompt.
	sftpAtPrompt *atomic.Bool
	presetDone   bool

	// sftpMu protects sftpState, the state of the sftp session that runs
	// in this tab, if any, sftpGen, which identifies the last time that
	// the session's directory was read, sftpShown, whether the panel shows
	// the session's files, see SetFilesShown, and sftpRelist, which reads
	// the directory again during the session.
	sftpMu     sync.Mutex
	sftpState  *GUISFTP
	sftpGen    int
	sftpShown  bool
	sftpRelist func()
	// sftpSessions counts the sftp sessions of the tab, see
	// ViewFile.Session. Only the sftp command uses it.
	sftpSessions int

	// filesWidthMu protects filesWidth, the width of the file manager to
	// save, and filesWidthSaving, which is set while a goroutine waits to
	// save it. See SetFilesWidth.
	filesWidthMu     sync.Mutex
	filesWidth       int
	filesWidthSaving bool

	// cmdMu is held while a command runs, and while dataState reads the
	// data.
	cmdMu sync.Mutex
	// hostKeysMu is held while a connection uses or changes the known host
	// keys: they may also be updated during a session, see learnHostKeys.
	hostKeysMu sync.Mutex
	// dataStateMu protects dataStateCache, the state that dataState last
	// read.
	dataStateMu    sync.Mutex
	dataStateCache GUIState
	// guiMu protects execReq, the command that Exec is waiting for,
	// guiPrompt, which answers the prompts of the commands that Exec runs,
	// onChange, which is notified when the state changes, onOpenGUI,
	// which opens the panel, and onView, which shows the files of the view
	// command.
	guiMu     sync.Mutex
	execReq   *execRequest
	guiPrompt GUIPromptHandler
	onChange  func(GUIState)
	onOpenGUI func()
	onView    func(ViewFile, []byte) (bool, error)
	changeCh  chan struct{}

	// theme is the color theme of the terminal, see setTheme.
	theme string
}

type appData struct {
	Persist     bool                  `json:"persist"`
	Authorities map[string]*authority `json:"authorities"`
	Endpoints   map[string]*endpoint  `json:"endpoints"`
	Hosts       map[string]*host      `json:"hosts"`
	Keys        map[string]*key       `json:"keys"`
	Params      map[string]any        `json:"params"`
}

type authority struct {
	Name        string   `json:"name"`
	Fingerprint string   `json:"fingerprint"`
	Public      []byte   `json:"public"`
	Hostnames   []string `json:"hostnames"`
}

type endpoint struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Hostname is the server's real hostname, used to validate host
	// certificates. If empty, Name is used.
	Hostname string `json:"hostname,omitempty"`
	HostKey  []byte `json:"hostKey,omitempty"` // deprecated
}

// certHostname returns the hostname that host certificates must be valid for.
func (ep *endpoint) certHostname() string {
	if ep.Hostname != "" {
		return ep.Hostname
	}
	return ep.Name
}

func (a *App) initPresetConfig() error {
	if a.presetDone {
		return nil
	}
	a.presetDone = true
	// What was added before an error, e.g. a key that the user didn't
	// create, is saved too: the data in memory is the saved data, see
	// refreshDB.
	return errors.Join(a.addPresetConfig(), a.saveAll())
}

// addPresetConfig adds the preset authorities, endpoints, hosts, and keys of
// the config to the data, see initPresetConfig.
func (a *App) addPresetConfig() error {
	for i, ca := range a.cfg.Authorities {
		if err := a.addAuthority(ca.Name, ca.PublicKey, ca.Hostnames); err != nil {
			return fmt.Errorf("certificateAuthorities[%d]: %w", i, err)
		}
	}
	for i, ep := range a.cfg.Endpoints {
		if ep.Name == "" {
			// Report the bad entry, but keep processing the rest of
			// the preset config.
			a.term.Errorf("endpoints[%d]: empty endpoint name", i)
			continue
		}
		hostname := ep.Hostname
		// Keep the hostname that the user set, unless the config has one.
		if old, exists := a.data.Endpoints[ep.Name]; exists && hostname == "" {
			hostname = old.Hostname
		}
		// Preset endpoint names are not validated: existing deployments
		// may use names that "ep add" would reject, and they still work
		// as direct targets.
		a.setEndpoint(ep.Name, ep.URL, hostname)
	}
	// The keys of a host in the config replace the saved ones. A host with
	// several keys has several entries.
	presetHosts := make(map[string]bool)
	for i, h := range a.cfg.Hosts {
		key, err := parseHostKey(h.Key)
		if err != nil {
			// Report the bad entry, but keep processing the rest of
			// the preset config.
			a.term.Errorf("hosts[%d]: %v", i, err)
			continue
		}
		if !presetHosts[h.Name] {
			presetHosts[h.Name] = true
			a.data.Hosts[h.Name] = &host{Name: h.Name}
		}
		if key != nil {
			a.data.Hosts[h.Name].addKey(key)
		}
	}
	for i, k := range a.cfg.GenerateKeys {
		// Keep existing keys. This runs every time the app starts, and
		// re-creating a resident key would replace the credential on the
		// security key.
		key, exists := a.data.Keys[k.Name]
		if !exists {
			var err error
			// Like --idp: unset is the default, and "none" is none.
			if key, err = a.generateKey(k.Name, "", a.keyIDP(k.IdentityProvider), k.Type, k.Bits, k.Resident); err != nil {
				return fmt.Errorf("generateKeys[%d]: %w", i, err)
			}
		}
		if k.AddToAgent {
			signer, err := key.Signer(nil)
			if err != nil {
				return fmt.Errorf("generateKeys[%d]: %w", i, err)
			}
			if err := globalAgent.(*keyRing).AddSigner(signer, k.Name); err != nil {
				return fmt.Errorf("generateKeys[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func (a *App) initDB() error {
	if a.cfg.DBName == "" {
		a.cfg.DBName = defaultDBName
	}
	if a.cfg.Persist != nil {
		a.data.Persist = *a.cfg.Persist
	}
	if a.db != nil {
		a.db.Close()
		a.db = nil
	}
	if !a.data.Persist {
		return indexeddb.Delete(a.cfg.DBName)
	}
	db, err := indexeddb.New(a.cfg.DBName)
	if err != nil {
		return fmt.Errorf("indexeddb.New: %w", err)
	}
	a.db = db
	a.dbLoaded = false
	return a.refreshDB()
}

// loadMap replaces *m with the map saved under key, so that the entries that
// another tab deleted go away: json.Unmarshal into an existing map only adds
// to it. With merge, the saved entries are added to *m instead, see
// refreshDB. *m is kept if nothing is saved under key, e.g. when the database
// was just created by `db persist on`.
func loadMap[V any](db *indexeddb.DB, key string, m *map[string]V, merge bool) error {
	var v map[string]V
	if err := db.Get(key, &v); err != nil {
		if err == indexeddb.ErrNotFound {
			return nil
		}
		return err
	}
	if merge && *m != nil {
		maps.Copy(*m, v)
		return nil
	}
	if v == nil {
		v = make(map[string]V)
	}
	*m = v
	return nil
}

// refreshDB reads the data from the database, if it changed since it was
// last read, e.g. another tab saved it. The saved data replaces the data in
// memory, which was all saved, or read: the commands save what they change.
// The first time that a database is read, see initDB, the data in memory was
// never saved in it, e.g. with `db persist on` when another tab made the
// database: the saved data is added to it, and replaces the entries with the
// same names.
func (a *App) refreshDB() error {
	if a.db == nil || !a.data.Persist {
		return nil
	}
	ts := globalLastDBChange
	if a.dbLoaded && a.lastDBRefresh.Equal(ts) {
		return nil
	}
	merge := !a.dbLoaded
	a.dbLoaded = true
	a.lastDBRefresh = ts
	if err := loadMap(a.db, "authorities", &a.data.Authorities, merge); err != nil {
		return fmt.Errorf("authorities load: %w", err)
	}
	if err := loadMap(a.db, "endpoints", &a.data.Endpoints, merge); err != nil {
		return fmt.Errorf("endpoints load: %w", err)
	}
	if err := loadMap(a.db, "hosts", &a.data.Hosts, merge); err != nil {
		return fmt.Errorf("hosts load: %w", err)
	}
	// The agent holds references to keys. Keep the existing key objects so
	// that the agent and a.data.Keys stay in sync, and only update their
	// persisted fields.
	var keys map[string]*key
	if err := a.db.Get("keys", &keys); err != nil {
		if err != indexeddb.ErrNotFound {
			return fmt.Errorf("keys load: %w", err)
		}
		// Nothing was saved yet, e.g. the database was just created by
		// `db persist on`. Keep the keys that are in memory.
	} else {
		for name, k := range keys {
			if old, exists := a.data.Keys[name]; exists && bytes.Equal(old.Public, k.Public) {
				old.Private, old.Provider = k.Private, k.Provider
				// A certificate from an identity provider is refreshed
				// in memory, and the saved one may be older.
				if old.Provider == "" || !old.certValid() {
					old.CertBytes = k.CertBytes
				}
				continue
			}
			a.data.Keys[name] = k
		}
		// Drop keys that were deleted or renamed by another tab.
		for name := range a.data.Keys {
			if _, exists := keys[name]; !exists && !merge {
				delete(a.data.Keys, name)
			}
		}
	}
	if err := loadMap(a.db, "params", &a.data.Params, merge); err != nil {
		return fmt.Errorf("params load: %w", err)
	}
	for k, v := range a.data.Endpoints {
		if len(v.HostKey) == 0 {
			continue
		}
		a.data.Hosts[k] = &host{
			Name: k,
			Keys: [][]byte{v.HostKey},
		}
		v.HostKey = nil
	}
	return nil
}

func (a *App) Stop() {
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *App) Run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.ctx = ctx
	a.cancel = cancel
	a.term = terminal.New(ctx, a.cfg.Term)
	defer a.term.Close()
	t := a.term
	t.Focus()

	if broadcastChannel := js.Global().Get("BroadcastChannel"); !broadcastChannel.IsUndefined() {
		a.bc = broadcastChannel.New("update:" + a.cfg.DBName)
		bcCb := js.FuncOf(a.onBroadcastDBChange)
		defer func() {
			a.bc.Call("close")
			bcCb.Release()
		}()
		a.bc.Set("onmessage", bcCb)
	}

	if err := a.initDB(); err != nil {
		t.Errorf("%v", err)
	}
	if err := a.initPresetConfig(); err != nil {
		t.Errorf("%v", err)
	}
	if theme := a.savedTheme(); theme != "" {
		a.setTheme(theme)
	}
	defer func() {
		// State may still be called, e.g. by the panel. It must not use
		// the closed database, or close it while it reads it.
		a.cmdMu.Lock()
		defer a.cmdMu.Unlock()
		if a.db != nil {
			a.db.Close()
			a.db = nil
		}
	}()
	// State has the data even if a command is running when it is first
	// called.
	a.dataState()
	notifierDone := make(chan struct{})
	go func() {
		defer close(notifierDone)
		a.changeNotifier(ctx)
	}()
	// The notifier reads the database. It must be gone before the
	// database is closed.
	defer func() {
		cancel()
		<-notifierDone
	}()
	defer a.register()()

	if a.cfg.AutoConnect != nil {
		// Like a command, the connection changes the data, see dataState.
		a.cmdMu.Lock()
		defer a.cmdMu.Unlock()
		jsutil.TryCatch(
			func() { // try
				ctx, cancel := context.WithCancel(ctx)
				defer a.ctrlC(cancel)()
				username := a.cfg.AutoConnect.Username
				for username == "" {
					username, _ = t.Prompt("Username: ")
				}
				target := username + "@" + a.cfg.AutoConnect.Hostname
				if err := a.runSSH(ctx, target, a.cfg.AutoConnect.Identity, a.cfg.AutoConnect.Command, a.cfg.AutoConnect.ForwardAgent, a.cfg.AutoConnect.JumpHosts, a.cfg.AutoConnect.ZModem); err != nil {
					t.Errorf("%s", errorText(err))
				}
			},
			func(err any) { // catch
				t.Errorf("%T %v", err, err)
				t.Errorf("%s", debug.Stack())
			},
		)
		t.Greenf("Goodbye\n")
		a.cfg.Term.Call("input", "\n")
		a.cfg.Term.Call("input", "\n")
		return nil
	}

	shortcuts := map[string]shortcut{
		"\x12":     {cmd: "reload\r", desc: "CTRL-R"},
		"\x0c":     {cmd: "clear\r", desc: "CTRL-L"},
		"\x1bh":    {cmd: "help shortcuts\r", desc: "ALT-H"},
		"\x1bp":    {cmd: "db persist toggle\r", desc: "ALT-P"},
		"\x1bb":    {cmd: "db restore\r", desc: "ALT-B"},
		"\x1b\x02": {cmd: "db backup\r", desc: "CTRL-ALT-B"},
		"\x1b\x17": {cmd: "db wipe\r", desc: "CTRL-ALT-W"},
		"\x1bg":    {cmd: "set gui toggle\r", desc: "ALT-G"},
		"\x1bc":    {cmd: "(open the command panel)", desc: "ALT-C", run: a.openGUI},
	}
	done := t.OnData(func(k string) any {
		if a.inShell.Load() || !a.shortcutsEnabled() {
			return nil
		}
		// At the sftp> prompt, the panel's shortcut opens the file
		// manager. The other shortcuts are only for the main prompt.
		if a.sftpAtPrompt.Load() && k == "\x1bc" {
			a.openGUI()
			return ""
		}
		if !a.atPrompt.Load() {
			return nil
		}
		if k == "\x12" {
			js.Global().Get("window").Get("location").Call("reload")
			return nil
		}
		if v, exists := shortcuts[k]; exists {
			if v.run != nil {
				v.run()
				return ""
			}
			return v.cmd
		}
		return nil
	})
	defer done()
	t.SetAutoComplete(a.autoCompleter.autoComplete)

	commandMap := make(map[string]*cli.App)
	for _, c := range a.commands {
		c.Writer = t
		c.CommandNotFound = func(ctx *cli.Context, name string) {
			t.Errorf("%s. Try \"help\"", errorText(errUnknownCommand(name)))
		}
		commandMap[c.Name] = c
	}

	for {
		a.atPrompt.Store(true)
		a.notifyChange()
		line, err := t.ReadCommandLine()
		a.atPrompt.Store(false)
		a.notifyChange()
		req, skip := a.takeExecRequest(promptMain, line, err)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		a.cmdMu.Lock()
		cmdErr := a.runCommandLine(line, req != nil, shortcuts, commandMap)
		a.cmdMu.Unlock()
		// The command may have changed state that the tabs share, e.g.
		// the SSH agent.
		a.notifyOtherApps()
		exit := errors.Is(cmdErr, errExit)
		if exit {
			cmdErr = nil
		}
		if req != nil {
			req.done <- cmdErr
		}
		if exit {
			return nil
		}
	}
}

var errExit = errors.New("exit")

// tabShortcuts are the shortcuts of the tabs. The page handles them, see
// TabManager in docroot/ssh.mjs. They are only listed here.
var tabShortcuts = []shortcut{
	{cmd: "(new tab)", desc: "CTRL-SHIFT-ENTER"},
	{cmd: "(next tab)", desc: "CTRL-SHIFT-]"},
	{cmd: "(previous tab)", desc: "CTRL-SHIFT-["},
}

type shortcut struct {
	cmd, desc string
	// run, if set, is called instead of typing cmd. cmd then describes
	// what run does.
	run func()
}

// runCommandLine runs one command line typed at the command prompt. The
// command's error is shown in the terminal, and returned. fromGUI is true
// when the command was started by the graphical panel with Exec.
func (a *App) runCommandLine(line string, fromGUI bool, shortcuts map[string]shortcut, commandMap map[string]*cli.App) (cmdErr error) {
	t := a.term
	args, _ := shellwords.Parse(line)
	if len(args) == 0 {
		return nil
	}
	// The escapes in double quotes, e.g. "\x1b", can make any character,
	// and the names of keys, hosts, and endpoints are shown as they are:
	// no control characters but tabs and newlines, e.g. for the remote
	// commands.
	for _, arg := range args {
		if strings.ContainsFunc(arg, func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' }) {
			err := &shownError{msg: errInvalidCommand.Error() + ": invalid character in " + termsafe.DisplayName(arg), err: errInvalidCommand}
			t.Errorf("%s", errorText(err))
			return err
		}
	}
	a.refreshDB()
	switch name := args[0]; name {
	case "help", "?":
		if len(args) == 2 && args[1] == "shortcuts" {
			if !a.shortcutsEnabled() {
				t.Printf("The shortcuts are off. Turn them on with \"set shortcuts on\".\n")
			}
			t.Printf("Available shortcuts at the command prompt:\n")
			type pair struct {
				a, b string
			}
			var h []pair
			maxLen := 0
			for _, v := range shortcuts {
				cmd := strings.Trim(fmt.Sprintf("%q", v.cmd), `"`)
				maxLen = max(maxLen, len(cmd))
				h = append(h, pair{cmd, v.desc})
			}
			for _, v := range tabShortcuts {
				maxLen = max(maxLen, len(v.cmd))
			}
			sort.Slice(h, func(i, j int) bool {
				return h[i].a < h[j].a
			})
			for _, c := range h {
				t.Printf("  %*s - %s\n", -maxLen, c.a, c.b)
			}
			t.Printf("Available shortcuts in the tabs, also during SSH sessions:\n")
			for _, v := range tabShortcuts {
				t.Printf("  %*s - %s\n", -maxLen, v.cmd, v.desc)
			}
			if a.shortcutsEnabled() {
				t.Printf("Turn them off with \"set shortcuts off\" if they interfere with an application.\n")
			}
			return nil
		}
		t.Printf("Available commands:\n")
		maxLen := 0
		for _, c := range a.commands {
			maxLen = max(maxLen, len(c.Name))
		}
		for _, c := range a.commands {
			t.Printf("  %*s - %s\n", -maxLen, c.Name, c.Usage)
		}
		t.Printf("Run any command with --help for more details.\n")

	case "exit":
		t.Greenf("Goodbye\n")
		return errExit

	default:
		cmd, ok := commandMap[name]
		if !ok {
			err := errUnknownCommand(name)
			t.Errorf("%s. Try \"help\"", errorText(err))
			return err
		}
		jsutil.TryCatch(
			func() { // try
				ctx, cancel := context.WithCancel(a.ctx)
				defer a.ctrlC(cancel)()
				// The prompts of the commands that the GUI runs are
				// shown in dialogs.
				var h GUIPromptHandler
				if fromGUI {
					h = a.guiPromptHandler()
				}
				if h != nil {
					t.SetPromptHandler(func(req terminal.PromptRequest) (string, bool) {
						return h(ctx, req)
					})
					defer t.SetPromptHandler(nil)
				}
				a.ssoDeclined = false
				if err := cmd.RunContext(ctx, args); err != nil {
					cmdErr = err
					if errors.Is(err, context.Canceled) {
						t.Errorf("Aborted")
					} else {
						// Errors may contain text from the remote server.
						t.Errorf("%s", errorText(err))
					}
				}
			},
			func(err any) { // catch
				t.Errorf("%T %v", err, err)
				t.Errorf("%s", debug.Stack())
				cmdErr = fmt.Errorf("%v", err)
			},
		)
	}
	return cmdErr
}

// ssoLogin is called when a request to rawURL failed with cause. If the
// server wants the user to authenticate, e.g. because the SSO session
// expired, the user is offered to log in again in a popup window. It returns
// nil when the login completed and the request should be retried, cause when
// the failure is unrelated to authentication or the user declined, and the
// login error otherwise.
func (a *App) ssoLogin(ctx context.Context, rawURL string, cause error) error {
	if ctx.Err() != nil || a.ssoDeclined || !jsutil.CheckAuthRequired(ctx, rawURL) {
		return cause
	}
	ok := a.term.Confirm("Authentication required. Open login window?", true)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !ok {
		a.ssoDeclined = true
		return cause
	}
	return jsutil.LoginPopup(ctx, rawURL, a.term)
}

func (a *App) ctrlC(cancel context.CancelFunc) context.CancelFunc {
	done := a.term.OnData(func(k string) any {
		if a.inShell.Load() {
			return nil
		}
		if k == "\x03" {
			cancel()
			return "\r"
		}
		return nil
	})
	return func() {
		done()
		cancel()
	}
}

func (a *App) broadcastDBChange() {
	globalLastDBChange = time.Now().UTC()
	a.lastDBRefresh = globalLastDBChange
	if a.bc.IsUndefined() {
		return
	}
	if v, err := globalLastDBChange.MarshalText(); err == nil {
		a.bc.Call("postMessage", string(v))
	}
}

func (a *App) onBroadcastDBChange(_ js.Value, args []js.Value) any {
	if len(args) == 0 {
		return nil
	}
	t := new(time.Time)
	if err := t.UnmarshalText([]byte(args[0].Get("data").String())); err != nil {
		return err
	}
	if t.After(globalLastDBChange) {
		globalLastDBChange = *t
	}
	// Another tab or window changed the data. State reloads it.
	a.notifyChange()
	return nil
}

func (a *App) checkRefresh() error {
	if a.lastDBRefresh != globalLastDBChange {
		return errors.New("out of sync")
	}
	return nil
}

func (a *App) saveAll() error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	defer a.broadcastDBChange()
	if err := a.saveAuthorities(false); err != nil {
		return err
	}
	if err := a.saveEndpoints(false); err != nil {
		return err
	}
	if err := a.saveHosts(false); err != nil {
		return err
	}
	if err := a.saveKeys(false); err != nil {
		return err
	}
	if err := a.saveParams(false); err != nil {
		return err
	}
	return nil
}

func (a *App) saveAuthorities(broadcast bool) error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	if broadcast {
		defer a.broadcastDBChange()
	}
	return a.db.Set("authorities", a.data.Authorities)
}

func (a *App) saveEndpoints(broadcast bool) error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	if broadcast {
		defer a.broadcastDBChange()
	}
	return a.db.Set("endpoints", a.data.Endpoints)
}

func (a *App) saveHosts(broadcast bool) error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	if broadcast {
		defer a.broadcastDBChange()
	}
	return a.db.Set("hosts", a.data.Hosts)
}

func (a *App) saveKeys(broadcast bool) error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	if broadcast {
		defer a.broadcastDBChange()
	}
	return a.db.Set("keys", a.data.Keys)
}

func (a *App) saveParams(broadcast bool) error {
	if a.db == nil {
		return nil
	}
	if err := a.checkRefresh(); err != nil {
		return err
	}
	if broadcast {
		defer a.broadcastDBChange()
	}
	return a.db.Set("params", a.data.Params)
}

func (a *App) importFiles(accept string, multiple bool) []jsutil.ImportedFile {
	if a.cfg.UploadHook != nil {
		return a.cfg.UploadHook(accept, multiple)
	}
	return jsutil.ImportFiles(accept, multiple)
}

func (a *App) exportFile(data []byte, filename, mimeType string) error {
	if a.cfg.DownloadHook != nil {
		return a.cfg.DownloadHook(data, filename, mimeType)
	}
	return jsutil.ExportFile(data, filename, mimeType)
}

func (a *App) autoCompleteWords(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	last := args[len(args)-1]
	if args[0] == "ep" && slices.Contains(args, "delete") {
		var words []string
		for _, ep := range a.data.Endpoints {
			if strings.HasPrefix(ep.Name, last) {
				words = append(words, ep.Name)
			}
		}
		return words
	}
	if args[0] == "hosts" && slices.Contains(args, "delete") {
		var words []string
		for _, h := range a.data.Hosts {
			if strings.HasPrefix(h.Name, last) {
				words = append(words, h.Name)
			}
		}
		return words
	}
	if args[0] == "keys" {
		if slices.Contains(args, "delete") || slices.Contains(args, "export") || slices.Contains(args, "show") || slices.Contains(args, "import-cert") {
			var words []string
			for _, k := range a.data.Keys {
				if strings.HasPrefix(k.Name, last) {
					words = append(words, k.Name)
				}
			}
			return words
		}
		if slices.Contains(args, "generate") {
			if strings.HasPrefix(last, "--type=") {
				var words []string
				for _, v := range []string{"ed25519", "ecdsa", "ecdsa-sk", "mldsa44-ed25519", "rsa"} {
					w := "--type=" + v
					if strings.HasPrefix(w, last) {
						words = append(words, w)
					}
				}
				return words
			}
			if slices.Contains(args, "--type=rsa") && strings.HasPrefix(last, "--bits=") {
				var words []string
				for _, v := range []string{"2048", "3072", "4096"} {
					w := "--bits=" + v
					if strings.HasPrefix(w, last) {
						words = append(words, w)
					}
				}
				return words
			}
			if slices.Contains(args, "--type=ecdsa") && strings.HasPrefix(last, "--bits=") {
				var words []string
				for _, v := range []string{"256", "384", "521"} {
					w := "--bits=" + v
					if strings.HasPrefix(w, last) {
						words = append(words, w)
					}
				}
				return words
			}
			if slices.Contains(args, "--type=ecdsa-sk") && strings.HasPrefix(last, "--bits=") {
				var words []string
				for _, v := range []string{"256", "384"} {
					w := "--bits=" + v
					if strings.HasPrefix(w, last) {
						words = append(words, w)
					}
				}
				return words
			}
		}
	}
	if args[0] == "ca" && len(args) == 3 && (args[1] == "delete" || args[1] == "add-hostname" || args[1] == "remove-hostname") {
		var words []string
		for _, k := range a.data.Authorities {
			if strings.HasPrefix(k.Name, last) {
				words = append(words, k.Name)
			}
		}
		return words
	}
	if args[0] == "agent" && (slices.Contains(args, "add") || slices.Contains(args, "remove")) {
		var words []string
		for _, k := range a.data.Keys {
			if strings.HasPrefix(k.Name, last) {
				words = append(words, k.Name)
			}
		}
		return words
	}
	if args[0] == "set" && len(args) == 3 {
		switch args[1] {
		case "gui", "shortcuts":
			var words []string
			for _, v := range []string{"off", "on", "toggle"} {
				if strings.HasPrefix(v, last) {
					words = append(words, v)
				}
			}
			return words
		case "theme":
			var words []string
			for _, v := range []string{"dark", "green", "light"} {
				if strings.HasPrefix(v, last) {
					words = append(words, v)
				}
			}
			return words
		case "idp":
			var words []string
			if strings.HasPrefix("none", last) {
				words = append(words, "none")
			}
			if idp := a.defaultIDP(); idp != "" && strings.HasPrefix(idp, last) {
				words = append(words, idp)
			}
			return words
		case "jump-hosts":
			var words []string
			if strings.HasPrefix("none", last) {
				words = append(words, "none")
			}
			prefix := ""
			h := last
			if u, rest, ok := parseUserHost(last); ok {
				prefix = u + "@"
				h = rest
			}
			for _, ep := range a.data.Endpoints {
				if strings.HasPrefix(ep.Name, h) {
					words = append(words, prefix+ep.Name)
				}
			}
			return words
		}
	}
	// Flag values must be handled before the generic user@host branch
	// below, which would otherwise catch "--jump-hosts=user@..." words.
	if strings.HasPrefix(last, "--identity=") {
		var words []string
		for _, k := range a.data.Keys {
			w := "--identity=" + k.Name
			if strings.HasPrefix(w, last) {
				words = append(words, w)
			}
		}
		return words
	}
	if strings.HasPrefix(last, "--jump-hosts=") {
		var words []string
		if w := "--jump-hosts=none"; strings.HasPrefix(w, last) {
			words = append(words, w)
		}
		prefix := "--jump-hosts="
		h := strings.TrimPrefix(last, "--jump-hosts=")
		if u, rest, ok := parseUserHost(h); ok {
			prefix += u + "@"
			h = rest
		}
		for _, ep := range a.data.Endpoints {
			if strings.HasPrefix(ep.Name, h) {
				words = append(words, prefix+ep.Name)
			}
		}
		return words
	}
	if (args[0] == "ssh" || args[0] == "sftp") && !strings.HasPrefix(last, "-") && strings.Index(last, "@") > 0 {
		u, h, _ := strings.Cut(last, "@")
		var words []string
		for _, ep := range a.data.Endpoints {
			if strings.HasPrefix(ep.Name, h) {
				words = append(words, u+"@"+ep.Name)
			}
		}
		for _, host := range a.data.Hosts {
			if _, exists := a.data.Endpoints[host.Name]; exists {
				continue
			}
			if strings.HasPrefix(host.Name, h) {
				words = append(words, u+"@"+host.Name)
			}
		}
		return words
	}
	return nil
}
