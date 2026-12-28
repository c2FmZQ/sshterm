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
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/c2FmZQ/sshterm/internal/hostkeys"
	"github.com/c2FmZQ/sshterm/internal/termsafe"
	"github.com/c2FmZQ/sshterm/internal/websocket"
)

func (a *App) sshCommand() *cli.App {
	return &cli.App{
		Name:            "ssh",
		Usage:           "Start an SSH connection",
		UsageText:       "ssh [-i <keyname>] <username>@<hostname> [command]",
		Description:     "The ssh command starts an SSH connection with a remote server.\nUse the -i flag to select a key (see the keys command). If a key\nwith the name 'default' exists, it will be used by default.\n\nThe <hostname> must have been configured with the ep command,\nunless --jump-hosts is used or default jump hosts are configured,\nin which case the first jump host must be a configured endpoint.",
		HideHelpCommand: true,
		Action:          a.ssh,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "identity",
				Aliases: []string{"i"},
				Usage:   "The key to use for authentication.",
			},
			&cli.StringFlag{
				Name:    "jump-hosts",
				Aliases: []string{"J"},
				Usage:   "Connect by going through jump hosts.",
			},
			&cli.BoolFlag{
				Name:    "forward-agent",
				Aliases: []string{"A"},
				Value:   false,
				Usage:   "Forward access to the local SSH agent. Use with caution.",
			},
			&cli.BoolFlag{
				Name:    "zmodem",
				Aliases: []string{"z"},
				Value:   false,
				Usage:   "Enable ZMODEM support for file transfers (rz/sz).",
			},
		},
	}
}

func (a *App) ssh(ctx *cli.Context) error {
	if ctx.Args().Len() == 0 {
		cli.ShowSubcommandHelp(ctx)
		return nil
	}
	var command string
	if ctx.Args().Len() >= 2 {
		command = strings.Join(ctx.Args().Slice()[1:], " ")
	}

	return a.runSSH(ctx.Context, ctx.Args().Get(0), ctx.String("identity"), command, ctx.Bool("forward-agent"), ctx.String("jump-hosts"), ctx.Bool("zmodem"))
}

func (a *App) runSSH(ctx context.Context, target, keyName, command string, forwardAgent bool, jumpHosts string, enableZmodem bool) (err error) {
	t := a.term
	ctx, cancel := context.WithCancelCause(ctx)
	defer func() {
		if e := context.Cause(ctx); e != nil {
			err = e
		}
		cancel(nil)
		a.waitHostKeys()
	}()

	client, err := a.sshClient(ctx, target, keyName, jumpHosts)
	if err != nil {
		return err
	}
	// Once connected, the terminal is used for the session. Prompts are no
	// longer shown in dialogs.
	t.SetPromptHandler(nil)
	go sshKeepAlive(ctx, client, cancel)

	t.Printf("\x1b]0;ssh %s\x07", target)
	defer func() {
		t.ResetSessionState()
		t.Printf("\x1b]0;sshterm\x07")
	}()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("client.NewSession: %w", err)
	}
	defer func() {
		session.Close()
	}()

	if forwardAgent {
		_, hostname, _ := parseUserHost(target)
		fwd := &forwardedAgent{
			ctx:   ctx,
			agent: globalAgent.(*keyRing),
			host:  hostname,
			notify: func(f string, args ...any) {
				t.Printf(f, args...)
				t.ShowMessage(f, args...)
			},
		}
		if err := agent.ForwardToAgent(client, fwd); err != nil {
			return fmt.Errorf("agent.ForwardToAgent: %w", err)
		}
		if err := agent.RequestAgentForwarding(session); err != nil {
			return fmt.Errorf("agent.RequestAgentForwarding: %w", err)
		}
	}

	var sessionStdin io.Reader = t
	var sessionStdout io.Writer = t
	if enableZmodem {
		filter := a.newZModemFilter()
		sessionStdin = filter
		sessionStdout = filter
	}

	session.Stdin = sessionStdin
	session.Stdout = sessionStdout
	session.Stderr = t

	if command != "" {
		return session.Run(command)
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.ICRNL:         1,
		ssh.IXON:          1,
		ssh.IXANY:         1,
		ssh.IMAXBEL:       1,
		ssh.OPOST:         1,
		ssh.ONLCR:         1,
		ssh.ISIG:          1,
		ssh.ICANON:        1,
		ssh.IEXTEN:        1,
		ssh.ECHOE:         1,
		ssh.ECHOK:         1,
		ssh.ECHOCTL:       1,
		ssh.ECHOKE:        1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm", t.Rows(), t.Cols(), modes); err != nil {
		t.Errorf("%v", err)
	} else {
		t.OnResize(ctx, session.WindowChange)
	}
	a.inShell.Store(true)
	defer a.inShell.Store(false)
	if err := session.Shell(); err != nil {
		return fmt.Errorf("session.Shell: %w", err)
	}
	return session.Wait()
}

// parseUserHost splits a string in the form "user@host" at the last '@'.
// This allows the user part to contain '@' characters.
// If no '@' is present, it returns the original string as the first return
// value, an empty string as the second, and false.
func parseUserHost(target string) (string, string, bool) {
	p := strings.LastIndex(target, "@")
	if p == -1 {
		return target, "", false
	}
	return target[:p], target[p+1:], true
}

func ensureHostPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(stripPortAndBrackets(addr), "22")
}

func (a *App) sshClient(ctx context.Context, target, keyName, jumpHosts string) (*ssh.Client, error) {
	username, hostname, ok := parseUserHost(target)
	if !ok {
		return nil, fmt.Errorf("invalid target %q", target)
	}
	hostname = stripBrackets(hostname)
	if hostname == "" {
		return nil, fmt.Errorf("invalid target %q", target)
	}
	jumpHosts = strings.TrimSpace(jumpHosts)
	if jumpHosts == "" {
		if _, exists := a.data.Endpoints[hostname]; !exists {
			jumpHosts = a.defaultJumpHosts()
		}
	} else if strings.EqualFold(jumpHosts, "none") {
		jumpHosts = ""
	}
	type userhost struct {
		u, h string
	}
	var hops []userhost
	if jumpHosts != "" {
		for _, jh := range strings.Split(jumpHosts, ",") {
			jh = strings.TrimSpace(jh)
			if jh == "" {
				return nil, fmt.Errorf("invalid jump host in %q", jumpHosts)
			}
			u, h, ok := parseUserHost(jh)
			if !ok {
				u = username
				h = jh
			}
			h = stripBrackets(h)
			if h == "" {
				return nil, fmt.Errorf("invalid jump host in %q", jumpHosts)
			}
			hops = append(hops, userhost{u, h})
		}
	}
	hops = append(hops, userhost{username, hostname})

	ep, exists := a.data.Endpoints[hops[0].h]
	if !exists {
		return nil, fmt.Errorf("unknown endpoint %q", hops[0].h)
	}

	signers, err := a.sshSigners(ctx, keyName)
	if err != nil {
		return nil, err
	}

	if len(hops) > 1 {
		a.term.Printf("[1] Connecting %s@%s...", hops[0].u, hops[0].h)
	}
	ws, err := a.dialWebSocket(ctx, ep.URL)
	if err != nil {
		return nil, err
	}
	if len(hops) > 1 {
		a.term.Printf("✅\n")
	}
	context.AfterFunc(ctx, func() { ws.Close() })

	client, err := a.sshClientFromConn(ctx, ws, hops[0].u, hops[0].h, ep, signers)
	if err != nil {
		return nil, err
	}

	for i := 1; i < len(hops); i++ {
		addr := ensureHostPort(hops[i].h)
		a.term.Printf("[%d] Connecting %s@%s...", i+1, hops[i].u, hops[i].h)
		conn, err := client.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		a.term.Printf("✅\n")
		context.AfterFunc(ctx, func() { conn.Close() })
		if client, err = a.sshClientFromConn(ctx, conn, hops[i].u, hops[i].h, nil, signers); err != nil {
			return nil, err
		}
	}

	return client, nil
}

// dialWebSocket connects to url. If the connection fails because the SSO
// session expired, the user is offered to log in again, and the connection
// is retried.
func (a *App) dialWebSocket(ctx context.Context, url string) (*websocket.WebSocket, error) {
	ws, err := websocket.New(ctx, url, a.term)
	if err == nil || ctx.Err() != nil {
		return ws, err
	}
	if err := a.ssoLogin(ctx, url, err); err != nil {
		return nil, err
	}
	return websocket.New(ctx, url, a.term)
}

func (a *App) sshSigners(ctx context.Context, keyName string) ([]ssh.Signer, error) {
	signers, err := globalAgent.Signers()
	if err != nil {
		a.term.Errorf("%v", err)
	}
	if len(signers) == 0 || keyName != "" {
		origKeyName := keyName
		if keyName == "" {
			keyName = "default"
		}
		if key, exists := a.data.Keys[keyName]; exists {
			inAgent := slices.ContainsFunc(signers, func(s ssh.Signer) bool {
				ds, ok := s.(*dynSigner)
				return ok && bytes.Equal(ds.key.Public, key.Public)
			})
			if !inAgent {
				signer, err := key.Signer(a.term.ReadPassword)
				if err != nil {
					return nil, fmt.Errorf("key.signer: %w", err)
				}
				signers = append(signers, signer)
			}
		} else if origKeyName != "" {
			return nil, fmt.Errorf("unknown key %q", keyName)
		}
	}
	for _, s := range signers {
		if ds, ok := s.(*dynSigner); ok {
			if err := a.refreshCert(ctx, ds.key); err != nil {
				return nil, err
			}
		}
	}
	return signers, nil
}

// sshClientFromConn creates an SSH client using an existing connection. ep is
// the endpoint used for the connection, if any.
func (a *App) sshClientFromConn(ctx context.Context, c net.Conn, username, hostname string, ep *endpoint, signers []ssh.Signer) (*ssh.Client, error) {
	t := a.term
	// trustedKey is the server's host key, if it is one of the known keys of
	// the host, i.e. not when the user accepts it this time only, or when it
	// is a certificate.
	var trustedKey atomic.Pointer[ssh.PublicKey]
	conn, chans, reqs, err := ssh.NewClientConn(c, hostname, &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signers...),
			ssh.RetryableAuthMethod(ssh.KeyboardInteractive(
				func(name, instruction string, questions []string, echos []bool) ([]string, error) {
					// The name and the instruction are shown with
					// the first question, if any.
					var header string
					if name != "" {
						header += termsafe.Banner(name) + "\n"
					}
					if instruction != "" {
						header += termsafe.Banner(instruction) + "\n"
					}
					if len(questions) == 0 {
						t.Print(header)
					}
					ans := make([]string, len(questions))
					for i, q := range questions {
						q := fmt.Sprintf("%s%s[%s]%s %s", header, t.Escape.Green, hostname, t.Escape.Reset, termsafe.Banner(q))
						header = ""
						var err error
						if echos[i] {
							ans[i], err = t.Prompt(q)
						} else {
							ans[i], err = t.ReadPassword(q)
						}
						if err != nil {
							return nil, err
						}
					}
					return ans, nil
				},
			), 5),
			ssh.RetryableAuthMethod(ssh.PasswordCallback(
				func() (secret string, err error) {
					return t.ReadPassword(fmt.Sprintf("%s%s@%s%s's password: ", t.Escape.Green, username, hostname, t.Escape.Reset))
				},
			), 5),
		},
		HostKeyAlgorithms: a.hostKeyAlgorithms(hostname, ep),
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			trustedKey.Store(nil)
			cert, ok := key.(*ssh.Certificate)
			if ok {
				return a.hostCertificateCallback(hostname, ep, cert)
			}
			if err := a.hostKeyCallback(hostname, key); err != nil {
				return err
			}
			if a.isKnownHostKey(hostname, key) {
				trustedKey.Store(&key)
			}
			return nil
		},
		BannerCallback: func(message string) error {
			t.Printf("%s\n", termsafe.Banner(message))
			return nil
		},
	})
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}

	return ssh.NewClient(conn, chans, a.interceptHostKeys(ctx, conn, hostname, &trustedKey, reqs)), nil
}

// interceptHostKeys returns the requests of in, except the announcements of the
// server's host keys, which are used to update the known host keys.
func (a *App) interceptHostKeys(ctx context.Context, conn ssh.Conn, hostname string, trustedKey *atomic.Pointer[ssh.PublicKey], in <-chan *ssh.Request) <-chan *ssh.Request {
	out := make(chan *ssh.Request)
	go func() {
		defer close(out)
		done := false
		for req := range in {
			if req.Type != hostkeys.AnnounceRequest {
				out <- req
				continue
			}
			if req.WantReply {
				req.Reply(false, nil)
			}
			key := trustedKey.Load()
			if done || key == nil {
				continue
			}
			done = true
			// The requests must be read while this waits for a reply.
			go a.updateHostKeys(ctx, conn, hostname, *key, req.Payload)
		}
	}()
	return out
}

// updateHostKeys updates the known keys of hostname with the ones that the
// server announced. current is the key that it used for the connection.
func (a *App) updateHostKeys(ctx context.Context, conn ssh.Conn, hostname string, current ssh.PublicKey, payload []byte) {
	// The config has the keys of its hosts, see addPresetConfig.
	for _, h := range a.cfg.Hosts {
		if h.Name == hostname {
			return
		}
	}
	a.hostKeysMu.Lock()
	known := a.data.Hosts[hostname].publicKeys()
	a.hostKeysMu.Unlock()
	keys, err := hostkeys.Update(conn, payload, current, known)
	if err != nil {
		// The connection is good without the other keys.
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "host keys of %q: %v\n", hostname, err)
		}
		return
	}
	added, removed, err := a.learnHostKeys(ctx, hostname, current, keys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "host keys of %q: %v\n", hostname, err)
		return
	}
	if added+removed > 0 {
		a.term.ShowMessage("Host keys of %s updated: %d added, %d removed", hostname, added, removed)
	}
}

// learnHostKeys saves keys as the known keys of hostname, and returns how many
// were added and removed. The data belongs to the command that made the
// connection, whose context is ctx: nothing changes after it is done, see
// waitHostKeys.
func (a *App) learnHostKeys(ctx context.Context, hostname string, current ssh.PublicKey, keys []ssh.PublicKey) (added, removed int, err error) {
	a.hostKeysMu.Lock()
	defer a.hostKeysMu.Unlock()
	if ctx.Err() != nil {
		return 0, 0, nil
	}
	// Another tab changed the data. The server will announce its keys again
	// the next time.
	if a.db != nil && a.checkRefresh() != nil {
		return 0, 0, nil
	}
	h := a.data.Hosts[hostname]
	if !h.hasKey(current.Marshal()) {
		return 0, 0, nil
	}
	if added, removed = h.updateKeys(keys); added+removed == 0 {
		return 0, 0, nil
	}
	return added, removed, a.saveHosts(true)
}

// waitHostKeys waits until the connections of a command don't change the known
// host keys anymore. The command's context must be canceled.
func (a *App) waitHostKeys() {
	a.hostKeysMu.Lock()
	defer a.hostKeysMu.Unlock()
}

// isKnownHostKey returns whether key is one of the known keys of hostname.
func (a *App) isKnownHostKey(hostname string, key ssh.PublicKey) bool {
	a.hostKeysMu.Lock()
	defer a.hostKeysMu.Unlock()
	return a.data.Hosts[hostname].hasKey(key.Marshal())
}

// hostKeyAlgorithms returns the host key algorithms to connect to hostname, in
// order of preference, so that the server uses a key that is already trusted,
// if it can. ep is the endpoint used for the connection, if any.
func (a *App) hostKeyAlgorithms(hostname string, ep *endpoint) []string {
	a.hostKeysMu.Lock()
	known := a.data.Hosts[hostname].publicKeys()
	a.hostKeysMu.Unlock()
	certHostname := hostname
	if ep != nil {
		certHostname = ep.certHostname()
	}
	hasAuthority := false
	for _, ca := range a.data.Authorities {
		if matchHostnames(ca.Hostnames, certHostname) {
			hasAuthority = true
			break
		}
	}
	return hostkeys.Algorithms(known, hasAuthority)
}

func (a *App) hostCertificateCallback(hostname string, ep *endpoint, cert *ssh.Certificate) error {
	// The certificate must be valid for the endpoint's hostname, which may
	// be different from the name used to connect.
	certHostname := hostname
	if ep != nil {
		certHostname = ep.certHostname()
	}
	displayName := hostname
	if certHostname != hostname {
		displayName = fmt.Sprintf("%s (%s)", hostname, certHostname)
	}

	var errs []error
	certErr := checkCertificate(cert, ssh.HostCert)
	if certErr != nil {
		errs = append(errs, certErr)
	}
	principalErr := checkHostCertPrincipal(cert, certHostname)
	if principalErr != nil {
		errs = append(errs, principalErr)
	}
	caFP := ssh.FingerprintSHA256(cert.SignatureKey)
	ca, caExists := a.data.Authorities[caFP]
	// caTrustedFor returns true if the authority is trusted for any of the
	// names.
	caTrustedFor := func(names ...string) bool {
		if !caExists {
			return false
		}
		return matchHostnames(ca.Hostnames, names...)
	}
	caIsTrusted := caTrustedFor(certHostname)
	if !caExists {
		errs = append(errs, fmt.Errorf("host certificate is signed by an unknown authority"))
	} else if !caIsTrusted {
		errs = append(errs, &shownError{msg: "host certificate is signed by an authority that is not trusted for hostname " + termsafe.DisplayName(certHostname)})
	}

	err := joinErrors(errs...)
	if err == nil {
		a.term.Printf("Host certificate for %s is trusted.\n", displayName)
		return nil
	}

	t := a.term
	var msg strings.Builder
	fmt.Fprintf(&msg, "Host certificate for %s:\n", displayName)
	printCertificate(&msg, cert)
	msg.WriteString("\n")
	fmt.Fprintf(&msg, "%sHost certificate for %s is NOT trusted:\n  %v\n%s\n", t.Escape.Red, displayName, strings.ReplaceAll(errorText(err), "\n", "\n  "), t.Escape.Reset)

	options := []string{
		"Abort the connection",
		"Continue, this time only.",
	}
	// Trusting the authority only helps if the certificate itself is valid.
	canTrustCA := certErr == nil && principalErr == nil && !caIsTrusted
	trustCAOption := -1
	if canTrustCA {
		trustCAOption = len(options)
		options = append(options, "Continue, and trust this authority in the future.")
	}
	// If the only problem is that the certificate is for a different
	// hostname, offer to use one of its principals as the endpoint's
	// hostname.
	var hostnames []string
	if ep != nil && certErr == nil && principalErr != nil {
		for _, p := range cert.ValidPrincipals {
			if strings.ContainsAny(p, "*?[") || !termsafe.IsName(p) {
				continue
			}
			if caTrustedFor(p) {
				hostnames = append(hostnames, p)
			}
		}
	}
	firstHostnameOption := len(options)
	for _, h := range hostnames {
		options = append(options, fmt.Sprintf("Continue, and set the hostname of endpoint %s to %s.", ep.Name, termsafe.DisplayName(h)))
	}

	choice := t.Choose(msg.String(), options, 0)
	if choice == 1 {
		return nil
	}
	if choice == trustCAOption {
		trustHost := stripPortAndBrackets(certHostname)
		if caExists {
			ca.Hostnames = append(ca.Hostnames, trustHost)
			return a.saveAuthorities(true)
		}
		a.data.Authorities[caFP] = &authority{
			Fingerprint: caFP,
			Name:        caFP[len(caFP)-8:],
			Public:      cert.SignatureKey.Marshal(),
			Hostnames: []string{
				trustHost,
			},
		}
		return a.saveAuthorities(true)
	}
	if n := choice - firstHostnameOption; n >= 0 && n < len(hostnames) {
		ep.Hostname = hostnames[n]
		a.data.Endpoints[ep.Name] = ep
		return a.saveEndpoints(true)
	}
	return err
}

func (a *App) hostKeyCallback(hostname string, key ssh.PublicKey) error {
	if a.isKnownHostKey(hostname, key) {
		a.term.Printf("Host key for %s is trusted.\n", hostname)
		return nil
	}
	a.hostKeysMu.Lock()
	hasKeys := len(a.data.Hosts[hostname].keys()) > 0
	old := a.data.Hosts[hostname].fingerprints()
	a.hostKeysMu.Unlock()
	var err error
	if hasKeys {
		if len(old) == 0 {
			return fmt.Errorf("the saved host key for %s is invalid", hostname)
		}
		err = fmt.Errorf("host key for %s changed, was %s, now is %s", hostname, strings.Join(old, " or "), ssh.FingerprintSHA256(key))
	}
	t := a.term
	var msg strings.Builder
	fmt.Fprintf(&msg, "Host key for %s is not trusted\n%s %s\n\n", hostname, key.Type(), ssh.FingerprintSHA256(key))
	if err != nil {
		fmt.Fprintf(&msg, "%s%v\n%s\n", t.Escape.Red, err, t.Escape.Reset)
	}

	switch t.Choose(msg.String(), []string{
		"Abort the connection",
		"Continue, this time only.",
		"Continue, and trust this host key in the future.",
	}, 0) {
	case 1:
		return nil
	case 2:
		a.hostKeysMu.Lock()
		defer a.hostKeysMu.Unlock()
		// Another tab may have changed the data while the user was choosing,
		// e.g. when it learned the keys of a server.
		if err := a.refreshDB(); err != nil {
			return err
		}
		if a.data.Hosts[hostname].hasKey(key.Marshal()) {
			return nil
		}
		// The new key replaces the other ones. If the server still has one of
		// them, it is learned again, see updateHostKeys.
		h := &host{Name: hostname}
		h.addKey(key.Marshal())
		a.data.Hosts[hostname] = h
		return a.saveHosts(true)
	default:
		return errors.New("host key rejected by user")
	}
}

func sshKeepAlive(ctx context.Context, client *ssh.Client, cancel context.CancelCauseFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		ch := make(chan struct{})
		go func() {
			select {
			case <-ch:
			case <-time.After(30 * time.Second):
				cancel(errors.New("remote server not responding"))
			}
		}()
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		close(ch)
		if err != nil {
			cancel(errors.New("remote server not responding"))
			return
		}
	}
}
