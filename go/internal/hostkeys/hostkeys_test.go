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

package hostkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T, typ string) ssh.Signer {
	t.Helper()
	var (
		priv crypto.PrivateKey
		err  error
	)
	switch typ {
	case ssh.KeyAlgoED25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case ssh.KeyAlgoECDSA256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ssh.KeyAlgoECDSA384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ssh.KeyAlgoRSA:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case ssh.KeyAlgoMLDSA44Ed25519:
		priv, err = ssh.GenerateCompositeKey(typ)
	default:
		t.Fatalf("unexpected type %q", typ)
	}
	if err != nil {
		t.Fatalf("%s: %v", typ, err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("%s: %v", typ, err)
	}
	return signer
}

func newHostCert(t *testing.T, key ssh.Signer) ssh.Signer {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.HostCert,
		ValidPrincipals: []string{"host"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, newSigner(t, ssh.KeyAlgoED25519)); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	signer, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	return signer
}

// presentedKey returns the key that a server with hostKeys uses when the client
// has these algorithms.
func presentedKey(t *testing.T, algorithms []string, hostKeys ...ssh.Signer) ssh.PublicKey {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		config := &ssh.ServerConfig{NoClientAuth: true}
		for _, k := range hostKeys {
			config.AddHostKey(k)
		}
		_, _, _, _ = ssh.NewServerConn(c, config)
	}()
	var got ssh.PublicKey
	errDone := errors.New("done")
	_, err = ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errDone
		},
	})
	if got == nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	return got
}

func TestAlgorithms(t *testing.T) {
	ed := newSigner(t, ssh.KeyAlgoED25519)
	ec := newSigner(t, ssh.KeyAlgoECDSA256)
	rs := newSigner(t, ssh.KeyAlgoRSA)
	pq := newSigner(t, ssh.KeyAlgoMLDSA44Ed25519)
	other := newSigner(t, ssh.KeyAlgoECDSA384)
	edCert := newHostCert(t, ed)
	all := []ssh.Signer{ec, rs, ed, pq}

	for _, tc := range []struct {
		name        string
		known       []ssh.Signer
		preferCerts bool
		hostKeys    []ssh.Signer
		want        ssh.Signer
	}{
		// This is why the types of the known keys must be first.
		{name: "nothing known", hostKeys: all, want: ec},
		{name: "ed25519", known: []ssh.Signer{ed}, hostKeys: all, want: ed},
		{name: "ecdsa", known: []ssh.Signer{ec}, hostKeys: all, want: ec},
		{name: "rsa", known: []ssh.Signer{rs}, hostKeys: all, want: rs},
		{name: "mldsa44-ed25519", known: []ssh.Signer{pq}, hostKeys: all, want: pq},
		{name: "post-quantum first", known: []ssh.Signer{rs, ed, ec, pq}, hostKeys: all, want: pq},
		{name: "one was removed", known: []ssh.Signer{pq, ed}, hostKeys: []ssh.Signer{ec, ed}, want: ed},
		{name: "all changed", known: []ssh.Signer{ed}, hostKeys: []ssh.Signer{other}, want: other},
		{name: "certificate, nothing known", hostKeys: []ssh.Signer{ed, edCert}, want: edCert},
		{name: "certificate, not preferred", known: []ssh.Signer{ed}, hostKeys: []ssh.Signer{ed, edCert}, want: ed},
		{name: "certificate, preferred", known: []ssh.Signer{ed}, preferCerts: true, hostKeys: []ssh.Signer{ed, edCert}, want: edCert},
		{name: "certificate only", known: []ssh.Signer{ed}, hostKeys: []ssh.Signer{edCert}, want: edCert},
		{name: "certificate removed", known: []ssh.Signer{ed}, preferCerts: true, hostKeys: all, want: ed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var known []ssh.PublicKey
			for _, k := range tc.known {
				known = append(known, k.PublicKey())
			}
			got := presentedKey(t, Algorithms(known, tc.preferCerts), tc.hostKeys...)
			if want := tc.want.PublicKey(); !bytes.Equal(got.Marshal(), want.Marshal()) {
				t.Errorf("the server used its %s key, want %s", got.Type(), want.Type())
			}
		})
	}
}

// The known keys change the order of the algorithms, not which ones are used.
func TestAlgorithmsHasAll(t *testing.T) {
	want := slices.Concat(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys)
	slices.Sort(want)
	known := []ssh.PublicKey{newSigner(t, ssh.KeyAlgoED25519).PublicKey()}
	for _, preferCerts := range []bool{false, true} {
		got := slices.Sorted(slices.Values(Algorithms(known, preferCerts)))
		if !slices.Equal(got, want) {
			t.Errorf("Algorithms(%v) = %q, want %q", preferCerts, got, want)
		}
	}
	// The preference is only for algorithms that exist.
	for _, algo := range preferredAlgorithms {
		if !slices.Contains(want, algo) {
			t.Errorf("unknown algorithm %q in preferredAlgorithms", algo)
		}
	}
}
