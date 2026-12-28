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

package internal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/pires/go-proxyproto"
	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/hostkeys"
)

// DefaultJumpEndpointName is the WebSocket route name and fallback endpoint
// name used in config.json when the built-in jump host is enabled.
const DefaultJumpEndpointName = "sshterm-server"

const (
	maxJumpChannelsPerConn = 32
	maxWSMessageSize       = 64 * 1024
)

var jumpPubKeyAuthAlgorithms = []string{
	ssh.KeyAlgoMLDSA44Ed25519,
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoSKECDSA256,
	// Browser-generated WebAuthn signatures for sk-ecdsa keys.
	//ssh.SigAlgoWebAuthnSKECDSA256,
	"webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoMLDSA44,
	ssh.KeyAlgoMLDSA65,
	ssh.KeyAlgoMLDSA87,
}

type ipMatcher struct {
	ip   net.IP
	cidr *net.IPNet
}

func (m ipMatcher) matches(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if m.cidr != nil {
		return cidrContainsIP(m.cidr, ip)
	}
	return m.ip != nil && m.ip.Equal(ip)
}

func parseTrustedProxies(specs []string) ([]ipMatcher, error) {
	var matchers []ipMatcher
	for _, spec := range specs {
		for _, entry := range strings.Split(spec, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				return nil, fmt.Errorf("invalid trusted proxy %q", spec)
			}
			if strings.Contains(entry, "/") {
				_, cidr, err := net.ParseCIDR(entry)
				if err != nil {
					return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", entry, err)
				}
				matchers = append(matchers, ipMatcher{cidr: cidr})
				continue
			}
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid trusted proxy IP %q", entry)
			}
			matchers = append(matchers, ipMatcher{ip: ip})
		}
	}
	return matchers, nil
}

type jumpHost struct {
	// signers are the host keys, in order of preference. A connection uses
	// the first one of each type. All of them are announced to the clients,
	// see announceHostKeys.
	signers            []ssh.Signer
	authorizedKeysFile string
	dialContext        func(ctx context.Context, network, address string) (net.Conn, error)
	lookupIP           func(ctx context.Context, host string) ([]net.IPAddr, error)
	logger             *log.Logger

	mu        sync.Mutex
	lastBytes []byte
	rules     []authRule
}

type authRule struct {
	isCA       bool
	pubKey     ssh.PublicKey
	keyBytes   []byte
	principals []string
	permitOpen []permitOpenRule
}

type permitOpenRule struct {
	hostPattern string
	ip          net.IP
	cidr        *net.IPNet
	port        int // 0 means wildcard '*'
}

func (r permitOpenRule) String() string {
	portStr := "*"
	if r.port != 0 {
		portStr = strconv.Itoa(r.port)
	}
	switch {
	case r.ip != nil:
		return net.JoinHostPort(r.ip.String(), portStr)
	case r.cidr != nil:
		return net.JoinHostPort(r.cidr.String(), portStr)
	default:
		return net.JoinHostPort(r.hostPattern, portStr)
	}
}

func (j *jumpHost) logf(format string, args ...any) {
	if j.logger != nil {
		j.logger.Printf(format, args...)
	}
}

func newJumpHost(authorizedKeysFile string, hostKeyFiles []string, dialContext func(ctx context.Context, network, address string) (net.Conn, error), logger *log.Logger) (*jumpHost, error) {
	akBytes, err := os.ReadFile(authorizedKeysFile)
	if err != nil {
		return nil, fmt.Errorf("reading authorized_keys file: %w", err)
	}
	rules, err := parseAuthorizedKeys(akBytes)
	if err != nil {
		return nil, err
	}

	var signers []ssh.Signer
	for _, file := range hostKeyFiles {
		signer, err := loadHostKey(file)
		if err != nil {
			return nil, err
		}
		for _, s := range signers {
			if bytes.Equal(s.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
				return nil, fmt.Errorf("host key file %q: duplicate key", file)
			}
		}
		if logger != nil && slices.ContainsFunc(signers, func(s ssh.Signer) bool { return s.PublicKey().Type() == signer.PublicKey().Type() }) {
			logger.Printf("host key file %q: there is another %s key before it; this one is only announced to the clients", file, signer.PublicKey().Type())
		}
		signers = append(signers, signer)
	}
	if len(signers) == 0 {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating jump host key: %w", err)
		}
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, fmt.Errorf("creating jump host signer: %w", err)
		}
		signers = append(signers, signer)
		if logger != nil {
			logger.Printf("warning: --host-key not specified; generated ephemeral jump host key (%s)", ssh.FingerprintSHA256(signer.PublicKey()))
		}
	}

	return &jumpHost{
		signers:            signers,
		authorizedKeysFile: authorizedKeysFile,
		dialContext:        dialContext,
		lookupIP:           net.DefaultResolver.LookupIPAddr,
		logger:             logger,
		lastBytes:          akBytes,
		rules:              rules,
	}, nil
}

func (j *jumpHost) getRules() []authRule {
	j.mu.Lock()
	defer j.mu.Unlock()

	akBytes, err := os.ReadFile(j.authorizedKeysFile)
	if err != nil {
		// Fail closed: an unreadable or missing authorized_keys file
		// authorizes nobody until it becomes readable again.
		if j.logger != nil {
			j.logger.Printf("error reading authorized_keys file %q: %v; denying all jump host access", j.authorizedKeysFile, err)
		}
		j.lastBytes = nil
		j.rules = nil
		return nil
	}
	if bytes.Equal(akBytes, j.lastBytes) {
		return j.rules
	}
	j.lastBytes = akBytes
	// Fail closed: lines that no longer parse are dropped, so that a
	// revoked key never keeps working because of an error elsewhere in
	// the file.
	rules, errs := parseAuthorizedKeysLines(akBytes)
	if j.logger != nil {
		for _, err := range errs {
			j.logger.Printf("error reloading authorized_keys file %q: %v (line ignored)", j.authorizedKeysFile, err)
		}
	}
	j.rules = rules
	if j.logger != nil {
		j.logger.Printf("reloaded authorized_keys file %q (%d rules, %d errors)", j.authorizedKeysFile, len(rules), len(errs))
	}
	return j.rules
}

func loadHostKey(file string) (ssh.Signer, error) {
	hkBytes, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading host key file: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(hkBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing host key file %q: %w", file, err)
	}
	if signer.PublicKey().Type() == ssh.KeyAlgoDSA {
		return nil, fmt.Errorf("host key file %q: DSA host keys are not supported", file)
	}
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		if mas, ok := signer.(ssh.MultiAlgorithmSigner); ok {
			signer, err = ssh.NewSignerWithAlgorithms(mas, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
			if err != nil {
				return nil, fmt.Errorf("restricting RSA host key algorithms: %w", err)
			}
		}
	}
	return signer, nil
}

// addHostKeys adds the first host key of each type to cfg. AddHostKey would
// replace it with the next one of the same type.
func (j *jumpHost) addHostKeys(cfg *ssh.ServerConfig) {
	seen := make(map[string]bool)
	for _, s := range j.signers {
		if t := s.PublicKey().Type(); !seen[t] {
			seen[t] = true
			cfg.AddHostKey(s)
		}
	}
}

// announceHostKeys sends all the host keys to the client, which can then trust
// the ones that it doesn't know, e.g. before they replace the current ones.
func (j *jumpHost) announceHostKeys(sconn ssh.Conn) {
	withWriteTimeout(sconn, func() {
		_, _, _ = sconn.SendRequest(hostkeys.AnnounceRequest, false, hostkeys.Announcement(j.signers))
	})
}

// proveHostKeys returns the reply to a client that wants the proof that the
// server owns the host keys that it announced.
func (j *jumpHost) proveHostKeys(sconn ssh.Conn, payload []byte) (bool, []byte) {
	var algo string
	if c, ok := sconn.(ssh.AlgorithmsConnMetadata); ok {
		algo = c.Algorithms().HostKey
	}
	proof, err := hostkeys.Prove(rand.Reader, sconn.SessionID(), algo, j.signers, payload)
	if err != nil {
		j.logf("jump host rejected %s from %s: %v", hostkeys.ProveRequest, sconn.RemoteAddr(), err)
		return false, nil
	}
	return true, proof
}

// publicKeysAuthorizedFormat returns the public keys of all the host keys, in
// the authorized_keys format.
func (j *jumpHost) publicKeysAuthorizedFormat() []string {
	keys := make([]string, 0, len(j.signers))
	for _, s := range j.signers {
		keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))))
	}
	return keys
}

// parseAuthorizedKeys parses an authorized_keys file and fails on the first
// invalid line. It is used for the initial load at startup.
func parseAuthorizedKeys(content []byte) ([]authRule, error) {
	rules, errs := parseAuthorizedKeysLines(content)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	return rules, nil
}

// parseAuthorizedKeysLines parses every line of an authorized_keys file. Lines
// that fail to parse are skipped and reported in the returned error list, and
// the rules from all valid lines are returned.
func parseAuthorizedKeysLines(content []byte) ([]authRule, []error) {
	var (
		rules []authRule
		errs  []error
	)
	lines := bytes.Split(content, []byte("\n"))
	for i, rawLine := range lines {
		lineNum := i + 1
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pubKey, _, opts, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("authorized_keys line %d: %w", lineNum, err))
			continue
		}
		rule, err := parseAuthRule(lineNum, pubKey, opts)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rules = append(rules, rule)
	}
	return rules, errs
}

func parseAuthRule(lineNum int, pubKey ssh.PublicKey, opts []string) (authRule, error) {
	if _, isCert := pubKey.(*ssh.Certificate); isCert {
		return authRule{}, fmt.Errorf("authorized_keys line %d: certificate cannot be used as an authorized key; use cert-authority with a CA public key", lineNum)
	}
	if pubKey.Type() == ssh.KeyAlgoDSA {
		return authRule{}, fmt.Errorf("authorized_keys line %d: DSA keys are not supported", lineNum)
	}

	var (
		isCA             bool
		noPortForwarding bool
		principals       []string
		permitOpen       []permitOpenRule
	)

	for _, opt := range opts {
		k, v, hasVal := strings.Cut(opt, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if hasVal {
			var err error
			v, err = unquoteOptValue(v)
			if err != nil {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q: %w", lineNum, k, err)
			}
		}

		switch k {
		case "cert-authority":
			if hasVal {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q does not take a value", lineNum, k)
			}
			isCA = true

		case "principals":
			if !hasVal {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q requires a value", lineNum, k)
			}
			var count int
			for _, p := range strings.Split(v, ",") {
				p = strings.TrimSpace(p)
				if p == "" {
					return authRule{}, fmt.Errorf("authorized_keys line %d: empty principal in principals option", lineNum)
				}
				if _, err := path.Match(p, "test"); err != nil {
					return authRule{}, fmt.Errorf("authorized_keys line %d: invalid principal pattern %q: %w", lineNum, p, err)
				}
				principals = append(principals, p)
				count++
			}
			if count == 0 {
				return authRule{}, fmt.Errorf("authorized_keys line %d: empty principals option", lineNum)
			}

		case "permitopen":
			if !hasVal {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q requires a value", lineNum, k)
			}
			parts := strings.Split(v, ",")
			if len(parts) == 1 && strings.EqualFold(strings.TrimSpace(parts[0]), "none") {
				permitOpen = nil
				break
			}
			var count int
			for _, entry := range parts {
				entry = strings.TrimSpace(entry)
				if entry == "" {
					return authRule{}, fmt.Errorf("authorized_keys line %d: empty permitopen specification", lineNum)
				}
				if strings.EqualFold(entry, "none") {
					return authRule{}, fmt.Errorf("authorized_keys line %d: permitopen=\"none\" cannot be combined with other entries in the same option", lineNum)
				}
				po, err := parsePermitOpen(entry)
				if err != nil {
					return authRule{}, fmt.Errorf("authorized_keys line %d: %w", lineNum, err)
				}
				permitOpen = append(permitOpen, po)
				count++
			}
			if count == 0 {
				return authRule{}, fmt.Errorf("authorized_keys line %d: empty permitopen option", lineNum)
			}

		case "no-port-forwarding", "restrict":
			if hasVal {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q does not take a value", lineNum, k)
			}
			noPortForwarding = true
			if k == "restrict" {
				permitOpen = nil
			}

		case "port-forwarding":
			if hasVal {
				return authRule{}, fmt.Errorf("authorized_keys line %d: option %q does not take a value", lineNum, k)
			}
			noPortForwarding = false

		default:
			return authRule{}, fmt.Errorf("authorized_keys line %d: unsupported option %q", lineNum, k)
		}
	}

	if !isCA && len(principals) > 0 {
		return authRule{}, fmt.Errorf("authorized_keys line %d: \"principals\" option requires \"cert-authority\"", lineNum)
	}
	if isCA && len(principals) == 0 {
		return authRule{}, fmt.Errorf("authorized_keys line %d: \"cert-authority\" requires \"principals\" option", lineNum)
	}
	if noPortForwarding {
		permitOpen = nil
	}

	return authRule{
		isCA:       isCA,
		pubKey:     pubKey,
		keyBytes:   pubKey.Marshal(),
		principals: principals,
		permitOpen: permitOpen,
	}, nil
}

func unquoteOptValue(v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", errors.New("option value must be enclosed in double quotes")
	}
	raw := v[1 : len(v)-1]
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			if i+1 >= len(raw) {
				return "", errors.New("unterminated escape sequence in option value")
			}
			i++
			if raw[i] != '\\' && raw[i] != '"' {
				return "", fmt.Errorf("invalid escape sequence \\%c in option value", raw[i])
			}
			b.WriteByte(raw[i])
			continue
		}
		if raw[i] == '"' {
			return "", errors.New("unescaped quote in option value")
		}
		b.WriteByte(raw[i])
	}
	return b.String(), nil
}

func parsePermitOpen(spec string) (permitOpenRule, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return permitOpenRule{}, errors.New("empty permitopen specification")
	}

	var hostPart, portPart string
	bracketed := false
	if strings.HasPrefix(spec, "[") {
		bracketed = true
		idx := strings.IndexByte(spec, ']')
		if idx == -1 {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: missing closing bracket", spec)
		}
		hostPart = spec[1:idx]
		rest := spec[idx+1:]
		if rest == "" {
			portPart = "22"
		} else if strings.HasPrefix(rest, ":") {
			portPart = rest[1:]
		} else {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q", spec)
		}
	} else {
		switch strings.Count(spec, ":") {
		case 0:
			hostPart = spec
			portPart = "22"
		case 1:
			hostPart, portPart, _ = strings.Cut(spec, ":")
		default:
			if net.ParseIP(spec) != nil {
				hostPart = spec
				portPart = "22"
			} else if _, _, err := net.ParseCIDR(spec); err == nil {
				hostPart = spec
				portPart = "22"
			} else {
				return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: use [ipv6]:port for IPv6 with port", spec)
			}
		}
	}

	hostPart = strings.TrimSpace(hostPart)
	portPart = strings.TrimSpace(portPart)
	if hostPart == "" {
		return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: host cannot be empty", spec)
	}
	if portPart == "" {
		return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: port cannot be empty", spec)
	}

	var port int
	if portPart == "*" {
		port = 0
	} else {
		p, err := strconv.Atoi(portPart)
		if err != nil || p < 1 || p > 65535 {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: invalid port %q", spec, portPart)
		}
		port = p
	}

	rule := permitOpenRule{port: port}
	if strings.Contains(hostPart, "/") {
		_, ipNet, err := net.ParseCIDR(hostPart)
		if err != nil {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: %w", spec, err)
		}
		if bracketed && !strings.Contains(hostPart, ":") {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: brackets are only valid for IPv6", spec)
		}
		rule.cidr = ipNet
	} else if ip := net.ParseIP(hostPart); ip != nil {
		if bracketed && !strings.Contains(hostPart, ":") {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: brackets are only valid for IPv6", spec)
		}
		rule.ip = ip
	} else {
		if bracketed {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: bracketed host must be a valid IPv6 address or CIDR", spec)
		}
		pat := strings.ToLower(hostPart)
		if err := validateHostPattern(pat); err != nil {
			return permitOpenRule{}, fmt.Errorf("invalid permitopen %q: %w", spec, err)
		}
		rule.hostPattern = pat
	}

	return rule, nil
}

func validateHostPattern(pat string) error {
	if pat == "*" {
		return nil
	}
	if len(pat) > 253 {
		return errors.New("host pattern too long")
	}
	if _, err := path.Match(pat, "test"); err != nil {
		return err
	}
	labels := strings.Split(pat, ".")
	allNumericOrWildcard := true
	for _, label := range labels {
		if label == "" {
			return errors.New("empty label in host pattern")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z':
				allNumericOrWildcard = false
			case c >= '0' && c <= '9', c == '-', c == '_':
			case c == '*', c == '?':
			default:
				return fmt.Errorf("invalid character %q in host pattern", c)
			}
		}
	}
	if allNumericOrWildcard && len(labels) > 1 {
		return errors.New("IP wildcards are not supported; use CIDR notation")
	}
	lastLabel := labels[len(labels)-1]
	c0 := lastLabel[0]
	if !((c0 >= 'a' && c0 <= 'z') || c0 == '*' || c0 == '?') {
		return errors.New("top-level label must start with a letter or wildcard")
	}
	return nil
}

func isValidDestHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	lastLabel := labels[len(labels)-1]
	return lastLabel[0] >= 'a' && lastLabel[0] <= 'z'
}

func (j *jumpHost) authenticate(conn ssh.ConnMetadata, pubKey ssh.PublicKey, rules []authRule) ([]permitOpenRule, string, error) {
	if cert, ok := pubKey.(*ssh.Certificate); ok {
		if cert.SignatureKey == nil {
			return nil, "", errors.New("certificate missing signature key")
		}
		caBytes := cert.SignatureKey.Marshal()
		var (
			allowedRules []permitOpenRule
			principal    string
		)
		for _, rule := range rules {
			if !rule.isCA || !bytes.Equal(rule.keyBytes, caBytes) {
				continue
			}
			p, ok := matchPrincipals(rule.principals, cert.ValidPrincipals)
			if !ok {
				continue
			}
			if len(rule.permitOpen) == 0 {
				continue
			}
			principal = p
			allowedRules = append(allowedRules, rule.permitOpen...)
		}
		if len(allowedRules) == 0 {
			return nil, "", errors.New("certificate not authorized")
		}
		if err := validateUserCert(cert, principal, conn.RemoteAddr()); err != nil {
			return nil, "", err
		}
		return allowedRules, fmt.Sprintf("cert:%s", cert.KeyId), nil
	}

	if pubKey.Type() == ssh.KeyAlgoDSA {
		return nil, "", errors.New("DSA keys are not supported")
	}
	keyBytes := pubKey.Marshal()
	var allowedRules []permitOpenRule
	for _, rule := range rules {
		if rule.isCA || !bytes.Equal(rule.keyBytes, keyBytes) {
			continue
		}
		if len(rule.permitOpen) == 0 {
			continue
		}
		allowedRules = append(allowedRules, rule.permitOpen...)
	}
	if len(allowedRules) == 0 {
		return nil, "", errors.New("public key not authorized")
	}
	return allowedRules, fmt.Sprintf("key:%s", ssh.FingerprintSHA256(pubKey)), nil
}

// matchPrincipals returns the first certificate principal that matches one of
// the patterns.
func matchPrincipals(patterns, certPrincipals []string) (string, bool) {
	if len(patterns) == 0 || len(certPrincipals) == 0 {
		return "", false
	}
	for _, pat := range patterns {
		for _, p := range certPrincipals {
			if p == "" {
				continue
			}
			if matched, err := path.Match(pat, p); err == nil && matched {
				return p, true
			}
		}
	}
	return "", false
}

// validateUserCert checks that cert is a usable user certificate. principal is
// the certificate principal that matched the authorized_keys rule. The
// validity window, critical option allowlist and CA signature are checked by
// ssh.CertChecker; the checks that are specific to this jump host are done
// here.
func validateUserCert(cert *ssh.Certificate, principal string, remoteAddr net.Addr) error {
	if cert.CertType != ssh.UserCert {
		return fmt.Errorf("certificate has wrong type: %d", cert.CertType)
	}
	if cert.Key == nil || cert.Key.Type() == ssh.KeyAlgoDSA {
		return errors.New("certificate key algorithm is not supported")
	}
	if cert.Signature == nil || cert.SignatureKey == nil || cert.Signature.Format == ssh.KeyAlgoRSA || cert.Signature.Format == ssh.KeyAlgoDSA {
		return errors.New("certificate signature algorithm is not supported")
	}
	checker := &ssh.CertChecker{
		SupportedCriticalOptions: []string{"source-address"},
	}
	if err := checker.CheckCert(principal, cert); err != nil {
		return err
	}
	if v, ok := cert.CriticalOptions["source-address"]; ok {
		if !checkSourceAddress(v, remoteAddr) {
			return errors.New("certificate source-address mismatch")
		}
	}
	if v, ok := cert.Extensions["permit-port-forwarding"]; !ok || v != "" {
		return errors.New("certificate does not permit port forwarding")
	}
	return nil
}

func cidrContainsIP(cidr *net.IPNet, ip net.IP) bool {
	if cidr == nil || ip == nil {
		return false
	}
	return cidr.Contains(ip)
}

func parseIPString(s string) net.IP {
	if h, _, ok := strings.Cut(s, "%"); ok {
		s = h
	}
	return net.ParseIP(s)
}

// unknownClientAddr is the client address of a connection that arrived via a
// trusted proxy which did not identify the client (no X-Forwarded-For or
// PROXY header, or a malformed/unusable one). It never matches certificate
// source-address restrictions.
type unknownClientAddr struct {
	via net.Addr
}

func (a *unknownClientAddr) Network() string { return "tcp" }

func (a *unknownClientAddr) String() string {
	if a.via == nil {
		return "unknown"
	}
	return "unknown(via " + a.via.String() + ")"
}

func extractAddrIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *unknownClientAddr, *net.UnixAddr:
		return nil
	case *net.TCPAddr:
		if a == nil {
			return nil
		}
		return a.IP
	case *net.UDPAddr:
		if a == nil {
			return nil
		}
		return a.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	return parseIPString(host)
}

func isTrustedProxy(trustedProxies []ipMatcher, ip net.IP) bool {
	for _, m := range trustedProxies {
		if m.matches(ip) {
			return true
		}
	}
	return false
}

func resolveClientAddr(trustedProxies []ipMatcher, req *http.Request, peerAddr net.Addr) net.Addr {
	if len(trustedProxies) == 0 || req == nil {
		return peerAddr
	}
	peerIP := extractAddrIP(peerAddr)
	if !isTrustedProxy(trustedProxies, peerIP) {
		return peerAddr
	}
	xffValues := req.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		// A trusted proxy that does not identify the client must not
		// let its own address stand in for the client's.
		return &unknownClientAddr{via: peerAddr}
	}
	var parts []string
	for _, hdr := range xffValues {
		for _, p := range strings.Split(hdr, ",") {
			parts = append(parts, strings.TrimSpace(p))
		}
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "" {
			return &unknownClientAddr{via: peerAddr}
		}
		ip := parseIPString(parts[i])
		if ip == nil {
			return &unknownClientAddr{via: peerAddr}
		}
		if !isTrustedProxy(trustedProxies, ip) || i == 0 {
			return &net.TCPAddr{IP: ip}
		}
	}
	return &unknownClientAddr{via: peerAddr}
}

func checkSourceAddress(sourceAddrs string, remoteAddr net.Addr) bool {
	if remoteAddr == nil || strings.TrimSpace(sourceAddrs) == "" {
		return false
	}
	remoteIP := extractAddrIP(remoteAddr)
	if remoteIP == nil {
		return false
	}
	matched := false
	for _, entry := range strings.Split(sourceAddrs, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return false
		}
		if _, cidr, err := net.ParseCIDR(entry); err == nil {
			if cidrContainsIP(cidr, remoteIP) {
				matched = true
			}
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return false
		}
		if ip.Equal(remoteIP) {
			matched = true
		}
	}
	return matched
}

type routingDecision struct {
	allowed     bool
	targetAddr  string
	matchedRule string
	reason      string
}

func (j *jumpHost) authorizeDestination(ctx context.Context, rules []permitOpenRule, destHost string, destPort uint32) routingDecision {
	if destPort < 1 || destPort > 65535 {
		return routingDecision{reason: "invalid port"}
	}
	rawHost := strings.TrimSpace(destHost)
	if rawHost == "" {
		return routingDecision{reason: "empty host"}
	}
	h := rawHost
	if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		inner := rawHost[1 : len(rawHost)-1]
		if ip := net.ParseIP(inner); ip != nil && strings.Contains(inner, ":") {
			h = inner
		} else {
			return routingDecision{reason: "invalid bracketed host"}
		}
	}

	port := int(destPort)
	portStr := strconv.Itoa(port)

	if destIP := net.ParseIP(h); destIP != nil {
		for _, r := range rules {
			if r.port != 0 && r.port != port {
				continue
			}
			if r.hostPattern == "*" || (r.ip != nil && r.ip.Equal(destIP)) || (r.cidr != nil && cidrContainsIP(r.cidr, destIP)) {
				return routingDecision{
					allowed:     true,
					targetAddr:  net.JoinHostPort(destIP.String(), portStr),
					matchedRule: r.String(),
					reason:      "ip-literal",
				}
			}
		}
		return routingDecision{reason: "no matching permitopen rule for IP"}
	}

	lowerHost := strings.ToLower(h)
	if !isValidDestHostname(lowerHost) {
		return routingDecision{reason: "invalid destination hostname"}
	}
	hasIPRule := false
	for _, r := range rules {
		if r.port != 0 && r.port != port {
			continue
		}
		if r.hostPattern == "*" {
			return routingDecision{
				allowed:     true,
				targetAddr:  net.JoinHostPort(lowerHost, portStr),
				matchedRule: r.String(),
				reason:      "hostname-pattern",
			}
		}
		if r.hostPattern != "" {
			if matched, err := path.Match(r.hostPattern, lowerHost); err == nil && matched {
				return routingDecision{
					allowed:     true,
					targetAddr:  net.JoinHostPort(lowerHost, portStr),
					matchedRule: r.String(),
					reason:      "hostname-pattern",
				}
			}
		}
		if r.ip != nil || r.cidr != nil {
			hasIPRule = true
		}
	}
	if !hasIPRule {
		return routingDecision{reason: "no matching permitopen rule"}
	}
	if j.lookupIP == nil {
		return routingDecision{reason: "DNS lookup unavailable"}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	addrs, err := j.lookupIP(lookupCtx, lowerHost)
	cancel()
	if err != nil {
		return routingDecision{reason: fmt.Sprintf("DNS lookup failed: %v", err)}
	}
	var resolvedIPs []string
	for _, addr := range addrs {
		if addr.IP == nil {
			continue
		}
		resolvedIPs = append(resolvedIPs, addr.IP.String())
		for _, r := range rules {
			if r.port != 0 && r.port != port {
				continue
			}
			if (r.ip != nil && r.ip.Equal(addr.IP)) || (r.cidr != nil && cidrContainsIP(r.cidr, addr.IP)) {
				return routingDecision{
					allowed:     true,
					targetAddr:  net.JoinHostPort(addr.IP.String(), portStr),
					matchedRule: r.String(),
					reason:      "dns-resolved-ip",
				}
			}
		}
	}
	if len(resolvedIPs) == 0 {
		return routingDecision{reason: "DNS lookup returned no IP addresses"}
	}
	return routingDecision{reason: fmt.Sprintf("resolved IPs %v did not match any permitopen rule", resolvedIPs)}
}

func (j *jumpHost) serveWebSocket(reqCtx context.Context, wsConn *websocket.Conn, remoteAddr net.Addr) {
	conn := newJumpWSConn(wsConn, remoteAddr)
	defer func() {
		_ = conn.Close()
		conn.Wait()
	}()
	j.serveConn(reqCtx, conn)
}

func (j *jumpHost) serveTCP(ctx context.Context, tcpConn net.Conn) {
	conn := newJumpTCPConn(tcpConn)
	defer func() {
		_ = conn.Close()
	}()
	j.serveConn(ctx, conn)
}

func (j *jumpHost) serveConn(ctx context.Context, conn net.Conn) {
	// The client may stop in the middle of the handshake to ask the user
	// about an unknown or changed host key, so give it the same grace
	// period as OpenSSH's LoginGraceTime rather than the dial timeout.
	handshakeTimer := time.AfterFunc(handshakeTimeout, func() {
		_ = conn.Close()
	})
	remoteAddr := conn.RemoteAddr()
	rules := j.getRules()
	var (
		allowedRules []permitOpenRule
		authID       string
	)
	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			_, _, err := j.authenticate(conn, pubKey, rules)
			return nil, err
		},
		VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, pubKey ssh.PublicKey, _ *ssh.Permissions, sigFormat string) (*ssh.Permissions, error) {
			if sigFormat == ssh.KeyAlgoRSA || sigFormat == ssh.KeyAlgoDSA {
				return nil, fmt.Errorf("signature algorithm %q is not supported", sigFormat)
			}
			var err error
			allowedRules, authID, err = j.authenticate(conn, pubKey, rules)
			return nil, err
		},
		PublicKeyAuthAlgorithms: jumpPubKeyAuthAlgorithms,
	}
	j.addHostKeys(sshCfg)

	sconn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
	handshakeTimer.Stop()
	if err != nil {
		j.logf("jump host ssh handshake from %s failed: %v", remoteAddr, err)
		return
	}
	defer sconn.Close()
	j.logf("jump host session opened: client=%s user=%q auth=%q", sconn.RemoteAddr(), sconn.User(), authID)

	var wg sync.WaitGroup
	defer wg.Wait()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for req := range reqs {
			if !req.WantReply {
				continue
			}
			ok := req.Type == "keepalive@openssh.com"
			var reply []byte
			if req.Type == hostkeys.ProveRequest {
				ok, reply = j.proveHostKeys(sconn.Conn, req.Payload)
			}
			withWriteTimeout(sconn, func() {
				_ = req.Reply(ok, reply)
			})
		}
	}()
	j.announceHostKeys(sconn)

	sem := make(chan struct{}, maxJumpChannelsPerConn)
	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			j.logf("jump host rejected channel %q from %s (%q)", newChan.ChannelType(), sconn.RemoteAddr(), authID)
			rejectChannel(sconn, newChan, ssh.Prohibited, "only direct-tcpip is permitted")
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			j.logf("jump host rejected direct-tcpip from %s (%q): too many concurrent channels (%d)", sconn.RemoteAddr(), authID, maxJumpChannelsPerConn)
			rejectChannel(sconn, newChan, ssh.ResourceShortage, "too many concurrent channels")
			continue
		}
		wg.Add(1)
		go func(nc ssh.NewChannel) {
			defer wg.Done()
			defer func() { <-sem }()
			j.handleDirectTCPIP(ctx, sconn, nc, allowedRules, authID)
		}(newChan)
	}
}

func withWriteTimeout(sconn io.Closer, fn func()) {
	timer := time.AfterFunc(writeWait, func() {
		_ = sconn.Close()
	})
	defer timer.Stop()
	fn()
}

func rejectChannel(sconn io.Closer, newChan ssh.NewChannel, reason ssh.RejectionReason, message string) {
	withWriteTimeout(sconn, func() {
		_ = newChan.Reject(reason, message)
	})
}

func (j *jumpHost) handleDirectTCPIP(ctx context.Context, sconn ssh.Conn, newChan ssh.NewChannel, allowedRules []permitOpenRule, authID string) {
	var payload struct {
		DestHost   string
		DestPort   uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		j.logf("jump host rejected direct-tcpip from %s (%q): invalid payload: %v", sconn.RemoteAddr(), authID, err)
		rejectChannel(sconn, newChan, ssh.ConnectionFailed, "invalid direct-tcpip payload")
		return
	}

	decision := j.authorizeDestination(ctx, allowedRules, payload.DestHost, payload.DestPort)
	if !decision.allowed {
		j.logf("jump host denied %q from %s -> %q:%d (%s)", authID, sconn.RemoteAddr(), payload.DestHost, payload.DestPort, decision.reason)
		rejectChannel(sconn, newChan, ssh.Prohibited, "destination not permitted")
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	tcpConn, err := j.dialContext(dialCtx, "tcp", decision.targetAddr)
	cancel()
	if err != nil {
		j.logf("jump host dial %q from %s -> %q:%d -> %s (rule=%s via=%s) failed: %v", authID, sconn.RemoteAddr(), payload.DestHost, payload.DestPort, decision.targetAddr, decision.matchedRule, decision.reason, err)
		rejectChannel(sconn, newChan, ssh.ConnectionFailed, "upstream connection failed")
		return
	}
	j.logf("jump host allowed %q from %s -> %q:%d -> %s (rule=%s via=%s)", authID, sconn.RemoteAddr(), payload.DestHost, payload.DestPort, decision.targetAddr, decision.matchedRule, decision.reason)
	defer tcpConn.Close()

	var (
		ch     ssh.Channel
		chReqs <-chan *ssh.Request
	)
	withWriteTimeout(sconn, func() {
		ch, chReqs, err = newChan.Accept()
	})
	if err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(3)
	var closeOnce sync.Once
	var teardownTimer *time.Timer
	closeBoth := func() {
		closeOnce.Do(func() {
			teardownTimer = time.AfterFunc(writeWait, func() {
				_ = sconn.Close()
			})
			_ = tcpConn.Close()
			_ = ch.Close()
		})
	}

	go func() {
		defer wg.Done()
		for req := range chReqs {
			if req.WantReply {
				withWriteTimeout(sconn, func() {
					_ = req.Reply(false, nil)
				})
			}
		}
	}()

	go func() {
		defer wg.Done()
		defer closeBoth()
		_, _ = io.Copy(&tcpDeadlineWriter{conn: tcpConn}, ch)
	}()

	go func() {
		defer wg.Done()
		defer closeBoth()
		// ch.Write blocks on SSH window flow control while the client
		// catches up, which is normal back-pressure and not a stalled
		// peer. Writes to the underlying connection are bounded by the
		// write deadline in jumpWSConn.Write / jumpTCPConn.Write.
		_, _ = io.Copy(ch, tcpConn)
	}()

	wg.Wait()
	if teardownTimer != nil {
		teardownTimer.Stop()
	}
}

type jumpWSConn struct {
	ws         *websocket.Conn
	remoteAddr net.Addr
	reader     io.Reader
	writeMu    sync.Mutex
	done       chan struct{}
	pingWG     sync.WaitGroup
	closeOnce  sync.Once
}

func newJumpWSConn(ws *websocket.Conn, remoteAddr net.Addr) *jumpWSConn {
	if remoteAddr == nil {
		remoteAddr = ws.RemoteAddr()
	}
	c := &jumpWSConn{
		ws:         ws,
		remoteAddr: remoteAddr,
		done:       make(chan struct{}),
	}
	ws.SetReadLimit(maxWSMessageSize)
	_ = ws.SetReadDeadline(time.Now().Add(pongWait))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(pongWait))
	})
	c.pingWG.Add(1)
	go func() {
		defer c.pingWG.Done()
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-ticker.C:
				if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
					_ = c.Close()
					return
				}
			}
		}
	}()
	return c
}

func (c *jumpWSConn) Wait() {
	c.pingWG.Wait()
}

func (c *jumpWSConn) Read(b []byte) (int, error) {
	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			_ = c.ws.SetReadDeadline(time.Now().Add(pongWait))
			if msgType != websocket.BinaryMessage {
				_ = c.ws.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseUnsupportedData, "binary messages only"),
					time.Now().Add(writeWait),
				)
				_ = c.Close()
				return 0, errors.New("unexpected non-binary websocket message")
			}
			c.reader = r
		}
		n, err := c.reader.Read(b)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *jumpWSConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(writeWait))
	if err := c.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *jumpWSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.ws.Close()
	})
	return err
}

func (c *jumpWSConn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *jumpWSConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *jumpWSConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *jumpWSConn) SetReadDeadline(t time.Time) error { return c.ws.SetReadDeadline(t) }
func (c *jumpWSConn) SetWriteDeadline(t time.Time) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ws.SetWriteDeadline(t)
}

func validateJumpProxyHeader(hdr *proxyproto.Header) error {
	if hdr == nil || hdr.Command.IsLocal() {
		return nil
	}
	// Accept IPv4/IPv6 TCP and UDP headers; a QUIC/HTTP3 proxy (e.g. tlsproxy)
	// uses UDPv4/UDPv6 when forwarding a client's QUIC connection over TCP.
	switch hdr.TransportProtocol {
	case proxyproto.TCPv4, proxyproto.TCPv6, proxyproto.UDPv4, proxyproto.UDPv6:
		return nil
	default:
		return fmt.Errorf("unsupported PROXY protocol transport: %#x", byte(hdr.TransportProtocol))
	}
}

// jumpTCPConn wraps a --jump-addr connection to report the PROXY protocol
// client address (see RemoteAddr) and to put a deadline on every write, so a
// client that stops reading cannot block the SSH connection forever.
type jumpTCPConn struct {
	net.Conn
}

func newJumpTCPConn(c net.Conn) *jumpTCPConn {
	return &jumpTCPConn{Conn: c}
}

// RemoteAddr returns the client address used for logging and certificate
// source-address checks. For connections accepted through
// --jump-proxy-protocol, only an IP source address (*net.TCPAddr or
// *net.UDPAddr) from the PROXY header is used. When the header is missing or
// invalid (the connection then fails), or is a LOCAL/UNKNOWN header or one
// without an IP source address, the client address is unknown and never matches
// source-address, rather than falling back to the proxy's own address.
func (c *jumpTCPConn) RemoteAddr() net.Addr {
	if pConn, ok := c.Conn.(*proxyproto.Conn); ok {
		hdr := pConn.ProxyHeader()
		if hdr == nil || hdr.Command.IsLocal() {
			return &unknownClientAddr{via: pConn.Raw().RemoteAddr()}
		}
		switch src := hdr.SourceAddr.(type) {
		case *net.TCPAddr:
			if src != nil {
				return src
			}
		case *net.UDPAddr:
			if src != nil {
				return src
			}
		}
		return &unknownClientAddr{via: pConn.Raw().RemoteAddr()}
	}
	return c.Conn.RemoteAddr()
}

func (c *jumpTCPConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(writeWait))
	return c.Conn.Write(b)
}

func (s *Server) handleJumpWebSocket(w http.ResponseWriter, req *http.Request) {
	if err := s.upgrader.Serve(w, req, nil, func(wsConn *websocket.Conn) {
		remoteAddr := resolveClientAddr(s.trustedProxies, req, wsConn.RemoteAddr())
		s.jumpHost.serveWebSocket(req.Context(), wsConn, remoteAddr)
	}); err != nil {
		s.logger.Printf("websocket upgrade failed for jump host from %s: %v", req.RemoteAddr, err)
	}
}
