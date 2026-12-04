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

package app

import (
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/termsafe"
)

// stripBrackets removes the square brackets around a bracketed IPv6 literal
// without a port, e.g. "[::1]" -> "::1". Other strings are returned unchanged.
func stripBrackets(h string) string {
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && strings.Contains(h, ":") {
		return h[1 : len(h)-1]
	}
	return h
}

func stripPortAndBrackets(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return stripBrackets(addr)
}

func checkCertificate(cert *ssh.Certificate, certType uint32) error {
	var errs []error
	if cert.CertType != certType {
		errs = append(errs, fmt.Errorf("certificate has wrong type: %d", cert.CertType))
	}
	now := uint64(time.Now().Unix())
	if cert.ValidAfter > now {
		errs = append(errs, fmt.Errorf("certificate is not yet valid"))
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && (now >= cert.ValidBefore || cert.ValidBefore < cert.ValidAfter) {
		errs = append(errs, fmt.Errorf("certificate is expired"))
	}
	if certType == ssh.HostCert && len(cert.CriticalOptions) > 0 {
		var opts []string
		for k := range cert.CriticalOptions {
			opts = append(opts, termsafe.DisplayName(k))
		}
		slices.Sort(opts)
		errs = append(errs, &shownError{msg: "certificate has critical options: " + strings.Join(opts, " ")})
	}
	if cert.Signature == nil || cert.SignatureKey == nil || cert.Signature.Format == ssh.KeyAlgoRSA || cert.Signature.Format == ssh.KeyAlgoDSA {
		errs = append(errs, fmt.Errorf("certificate signature is invalid"))
	} else {
		c2 := *cert
		c2.Signature = nil
		signBytes := c2.Marshal()
		if err := cert.SignatureKey.Verify(signBytes[:len(signBytes)-4], cert.Signature); err != nil {
			errs = append(errs, fmt.Errorf("certificate signature is invalid"))
		}
	}
	return joinErrors(errs...)
}

// checkHostCertPrincipal verifies that hostname is one of the certificate's
// principals. Like OpenSSH, a certificate with no principals is valid for any
// host.
func checkHostCertPrincipal(cert *ssh.Certificate, hostname string) error {
	if len(cert.ValidPrincipals) == 0 {
		return nil
	}
	hostname = stripPortAndBrackets(hostname)
	if slices.Contains(cert.ValidPrincipals, hostname) {
		return nil
	}
	return fmt.Errorf("host certificate is not valid for hostname %q", hostname)
}

// matchHostnames returns true if any of names (or its host part when formatted
// as host:port or [ipv6]) matches any of patterns.
func matchHostnames(patterns []string, names ...string) bool {
	for _, pat := range patterns {
		for _, n := range names {
			if matched, err := path.Match(pat, n); err == nil && matched {
				return true
			}
			if h := stripPortAndBrackets(n); h != n {
				if matched, err := path.Match(pat, h); err == nil && matched {
					return true
				}
			}
		}
	}
	return false
}

// authorizedKey returns pub in authorized_keys format, on one line, with
// comment at the end. The comment is left out if it could change the meaning
// of the line where it is pasted, e.g. with a newline.
func authorizedKey(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	comment = strings.TrimSpace(comment)
	if comment == "" || !utf8.ValidString(comment) || strings.ContainsFunc(comment, unicode.IsControl) {
		return line
	}
	return line + " " + comment
}

// certAuthorityLine returns an authorized_keys line that trusts the
// certificates of authorityKey, the authority of cert, for the first
// principal of cert. The principal is left out if it can't be quoted, e.g.
// with a comma, which would add another principal.
func certAuthorityLine(cert *ssh.Certificate, authorityKey string) string {
	if len(cert.ValidPrincipals) > 0 {
		p := cert.ValidPrincipals[0]
		if p != "" && utf8.ValidString(p) && !strings.ContainsFunc(p, func(r rune) bool {
			return unicode.IsControl(r) || r == '"' || r == '\\' || r == ','
		}) {
			return `cert-authority,principals="` + p + `" ` + authorityKey
		}
	}
	return "cert-authority " + authorityKey
}
