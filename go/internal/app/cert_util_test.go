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
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestCheckCertificate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}

	now := time.Now()
	earlier := uint64(now.Add(-time.Hour).Unix())
	later := uint64(now.Add(time.Hour).Unix())

	for i, tc := range []struct {
		cert      *ssh.Certificate
		certType  uint32
		badSig    bool
		expectErr bool
	}{
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidAfter: earlier, ValidBefore: later}},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidAfter: earlier, ValidBefore: ssh.CertTimeInfinity}},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: later}},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: 0}, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidAfter: later, ValidBefore: ssh.CertTimeInfinity}, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: earlier}, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}, badSig: true, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity, Permissions: ssh.Permissions{CriticalOptions: map[string]string{"foo\x1b[31m": "bar\x1b[32m"}}}, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}, certType: ssh.UserCert, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.UserCert, ValidPrincipals: []string{"user"}, ValidBefore: ssh.CertTimeInfinity}, certType: ssh.HostCert, expectErr: true},
		{cert: &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidAfter: later, ValidBefore: earlier}, badSig: true, expectErr: true},
	} {
		if err := tc.cert.SignCert(rand.Reader, signer); err != nil {
			t.Fatalf("[#%d] SignCert: %v", i, err)
		}
		if tc.badSig {
			tc.cert.KeyId = "foo"
		}
		if tc.certType == 0 {
			tc.certType = tc.cert.CertType
		}
		err := checkCertificate(tc.cert, tc.certType)
		if (err != nil) != tc.expectErr {
			t.Errorf("[#%d] checkCertificate(): %v", i, err)
			continue
		}
		if err != nil && strings.Contains(err.Error(), "\x1b") {
			t.Errorf("[#%d] checkCertificate() error contains unsanitized escape sequence: %q", i, err.Error())
		}
		t.Logf("[#%d] OK checkCertificate(): %v", i, err)
	}

	// Verify that SHA-1 (ssh-rsa) CA signatures are rejected while RSA-SHA2-512 is accepted.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	algSigner := rsaSigner.(ssh.AlgorithmSigner)

	sha1Cert := &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}
	if err := sha1Cert.SignCert(rand.Reader, &fixedAlgoSigner{AlgorithmSigner: algSigner, algo: ssh.KeyAlgoRSA}); err != nil {
		t.Fatalf("SignCert(ssh-rsa): %v", err)
	}
	if err := checkCertificate(sha1Cert, ssh.HostCert); err == nil {
		t.Errorf("expected checkCertificate to reject ssh-rsa (SHA-1) CA signature")
	}

	sha512Cert := &ssh.Certificate{Key: sshPub, CertType: ssh.HostCert, ValidPrincipals: []string{"host.example.com"}, ValidBefore: ssh.CertTimeInfinity}
	if err := sha512Cert.SignCert(rand.Reader, &fixedAlgoSigner{AlgorithmSigner: algSigner, algo: ssh.KeyAlgoRSASHA512}); err != nil {
		t.Fatalf("SignCert(rsa-sha2-512): %v", err)
	}
	if err := checkCertificate(sha512Cert, ssh.HostCert); err != nil {
		t.Errorf("expected checkCertificate to accept rsa-sha2-512 CA signature, got: %v", err)
	}

	// Verify ML-DSA and composite ML-DSA/Ed25519 certificates and CA signatures.
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	mldsaSigner, err := ssh.NewSignerFromKey(mldsaPriv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(mldsa): %v", err)
	}
	compPriv, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("ssh.GenerateCompositeKey: %v", err)
	}
	compSigner, err := ssh.NewSignerFromKey(compPriv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(composite): %v", err)
	}
	for _, tc := range []struct {
		name    string
		key     ssh.PublicKey
		ca      ssh.Signer
		certTyp uint32
	}{
		{"mldsa65 host cert by mldsa65 CA", mldsaSigner.PublicKey(), mldsaSigner, ssh.HostCert},
		{"composite user cert by composite CA", compSigner.PublicKey(), compSigner, ssh.UserCert},
		{"composite host cert by mldsa65 CA", compSigner.PublicKey(), mldsaSigner, ssh.HostCert},
		{"mldsa65 user cert by composite CA", mldsaSigner.PublicKey(), compSigner, ssh.UserCert},
	} {
		c := &ssh.Certificate{
			Key:             tc.key,
			CertType:        tc.certTyp,
			ValidPrincipals: []string{"host.example.com"},
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if err := c.SignCert(rand.Reader, tc.ca); err != nil {
			t.Fatalf("%s: SignCert: %v", tc.name, err)
		}
		if err := checkCertificate(c, tc.certTyp); err != nil {
			t.Errorf("%s: checkCertificate() = %v, want nil", tc.name, err)
		}
	}
}

type fixedAlgoSigner struct {
	ssh.AlgorithmSigner
	algo string
}

func (s *fixedAlgoSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, s.algo)
}

func (s *fixedAlgoSigner) SignWithAlgorithm(rand io.Reader, data []byte, _ string) (*ssh.Signature, error) {
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, s.algo)
}

func TestCheckHostCertPrincipal(t *testing.T) {
	for i, tc := range []struct {
		principals []string
		hostname   string
		expectErr  bool
	}{
		{principals: nil, hostname: "foo.example.com"},
		{principals: []string{"foo.example.com"}, hostname: "foo.example.com"},
		{principals: []string{"foo.example.com"}, hostname: "foo.example.com:2222"},
		{principals: []string{"bar.example.com", "foo.example.com"}, hostname: "foo.example.com"},
		{principals: []string{"bar.example.com"}, hostname: "foo.example.com", expectErr: true},
		{principals: []string{"bar.example.com"}, hostname: "foo.example.com:22", expectErr: true},
		{principals: []string{"*.example.com"}, hostname: "foo.example.com", expectErr: true},
		{principals: []string{"foo.example.com"}, hostname: "FOO.example.com", expectErr: true},
		{principals: []string{"2001:db8::1"}, hostname: "[2001:db8::1]"},
		{principals: []string{"2001:db8::1"}, hostname: "[2001:db8::1]:2222"},
	} {
		cert := &ssh.Certificate{CertType: ssh.HostCert, ValidPrincipals: tc.principals}
		if err := checkHostCertPrincipal(cert, tc.hostname); (err != nil) != tc.expectErr {
			t.Errorf("[#%d] checkHostCertPrincipal(%q, %q): %v", i, tc.principals, tc.hostname, err)
		}
	}
}

func TestMatchHostnames(t *testing.T) {
	for i, tc := range []struct {
		patterns []string
		names    []string
		want     bool
	}{
		{patterns: []string{"foo.example.com"}, names: []string{"foo.example.com"}, want: true},
		{patterns: []string{"foo.example.com"}, names: []string{"foo.example.com:2222"}, want: true},
		{patterns: []string{"*.example.com"}, names: []string{"bar.example.com:22"}, want: true},
		{patterns: []string{"*.dev.example.com"}, names: []string{"prod.example.com"}, want: false},
		{patterns: []string{"*.dev.example.com"}, names: []string{"prod.example.com:2222"}, want: false},
		{patterns: []string{"*"}, names: []string{"[2001:db8::1]"}, want: true},
		{patterns: []string{"2001:db8::*"}, names: []string{"[2001:db8::1]"}, want: true},
		{patterns: []string{"2001:db8::*"}, names: []string{"[2001:db8::1]:2222"}, want: true},
		{patterns: nil, names: []string{"foo.example.com"}, want: false},
	} {
		if got := matchHostnames(tc.patterns, tc.names...); got != tc.want {
			t.Errorf("[#%d] matchHostnames(%q, %q) = %v, want %v", i, tc.patterns, tc.names, got, tc.want)
		}
	}
}

func TestCertAuthorityLine(t *testing.T) {
	for i, tc := range []struct {
		principals []string
		want       string
	}{
		{nil, "cert-authority KEY"},
		{[]string{"alice"}, `cert-authority,principals="alice" KEY`},
		{[]string{"alice", "bob"}, `cert-authority,principals="alice" KEY`},
		{[]string{"Alice Smith"}, `cert-authority,principals="Alice Smith" KEY`},
		{[]string{""}, "cert-authority KEY"},
		{[]string{"alice,bob"}, "cert-authority KEY"},
		{[]string{`alice"`}, "cert-authority KEY"},
		{[]string{`alice\\`}, "cert-authority KEY"},
		{[]string{"alice\nssh-ed25519 AAAA"}, "cert-authority KEY"},
		{[]string{"\xff"}, "cert-authority KEY"},
	} {
		cert := &ssh.Certificate{ValidPrincipals: tc.principals}
		if got := certAuthorityLine(cert, "KEY"); got != tc.want {
			t.Errorf("[#%d] certAuthorityLine(%q) = %q, want %q", i, tc.principals, got, tc.want)
		}
	}
}

func TestAuthorizedKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	pub := signer.PublicKey()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	for i, tc := range []struct {
		comment, want string
	}{
		{"", line},
		{"k1", line + " k1"},
		{" my key ", line + " my key"},
		{"https://idp.example.com/cert", line + " https://idp.example.com/cert"},
		{"k1\nssh-ed25519 AAAA", line},
		{"k1\x1b[31m", line},
		{"\xff", line},
	} {
		if got := authorizedKey(pub, tc.comment); got != tc.want {
			t.Errorf("[#%d] authorizedKey(%q) = %q, want %q", i, tc.comment, got, tc.want)
		}
	}
}
