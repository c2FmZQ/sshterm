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

package app

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func passphraseFunc(pp string) func(string) (string, error) {
	return func(string) (string, error) { return pp, nil }
}

func TestMarshalPrivateKeyMLDSA(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		priv, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatalf("mldsa.GenerateKey: %v", err)
		}
		if canMarshalOpenSSH(priv) {
			t.Fatalf("canMarshalOpenSSH(%v) = true, want false", params)
		}

		// Without passphrase: a plain PKCS#8 key.
		block, err := marshalPrivateKey(priv, "")
		if err != nil {
			t.Fatalf("marshalPrivateKey(%v, \"\"): %v", params, err)
		}
		if block.Type != "PRIVATE KEY" {
			t.Errorf("block.Type = %q, want PRIVATE KEY", block.Type)
		}
		plain := pem.EncodeToMemory(block)
		if isEncryptedPrivateKey(plain) {
			t.Error("isEncryptedPrivateKey(plain) = true, want false")
		}
		got, err := parsePrivateKey(plain, "k", nil)
		if err != nil {
			t.Fatalf("parsePrivateKey(plain): %v", err)
		}
		if !priv.Equal(got) {
			t.Error("plain round-trip key differs from original")
		}

		// With passphrase.
		block, err = marshalPrivateKey(priv, "secret")
		if err != nil {
			t.Fatalf("marshalPrivateKey(%v, secret): %v", params, err)
		}
		if block.Type != encryptedPKCS8Type {
			t.Errorf("block.Type = %q, want %q", block.Type, encryptedPKCS8Type)
		}
		enc := pem.EncodeToMemory(block)
		if !isEncryptedPrivateKey(enc) {
			t.Error("isEncryptedPrivateKey(enc) = false, want true")
		}
		var prompt string
		got, err = parsePrivateKey(enc, "k", func(p string) (string, error) {
			prompt = p
			return "secret", nil
		})
		if err != nil {
			t.Fatalf("parsePrivateKey(enc): %v", err)
		}
		if !priv.Equal(got) {
			t.Error("encrypted round-trip key differs from original")
		}
		if want := "Enter the passphrase for k: "; prompt != want {
			t.Errorf("prompt = %q, want %q", prompt, want)
		}
		if _, err := parsePrivateKey(enc, "k", passphraseFunc("wrong")); !errors.Is(err, x509.IncorrectPasswordError) {
			t.Errorf("parsePrivateKey(enc, wrong) = %v, want IncorrectPasswordError", err)
		}
		var missing *ssh.PassphraseMissingError
		if _, err := parsePrivateKey(enc, "k", nil); !errors.As(err, &missing) {
			t.Errorf("parsePrivateKey(enc, nil) = %v, want PassphraseMissingError", err)
		}

		// The decrypted key signs with the same public key.
		signer, err := ssh.NewSignerFromKey(got)
		if err != nil {
			t.Fatalf("ssh.NewSignerFromKey: %v", err)
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		if string(signer.PublicKey().Marshal()) != string(pub.Marshal()) {
			t.Error("signer public key differs from original")
		}
	}
}

func TestMarshalPrivateKeyOpenSSH(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	comp, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("ssh.GenerateCompositeKey: %v", err)
	}
	for _, priv := range []crypto.PrivateKey{edPriv, comp} {
		for _, pp := range []string{"", "secret"} {
			block, err := marshalPrivateKey(priv, pp)
			if err != nil {
				t.Fatalf("marshalPrivateKey(%T, %q): %v", priv, pp, err)
			}
			if block.Type != "OPENSSH PRIVATE KEY" {
				t.Errorf("marshalPrivateKey(%T, %q) type = %q, want OPENSSH PRIVATE KEY", priv, pp, block.Type)
			}
			b := pem.EncodeToMemory(block)
			if got := isEncryptedPrivateKey(b); got != (pp != "") {
				t.Errorf("isEncryptedPrivateKey(%T, %q) = %v", priv, pp, got)
			}
			got, err := parsePrivateKey(b, "k", passphraseFunc(pp))
			if err != nil {
				t.Fatalf("parsePrivateKey(%T, %q): %v", priv, pp, err)
			}
			// The OpenSSH format returns *ed25519.PrivateKey.
			want, err := publicKeyBytes(priv)
			if err != nil {
				t.Fatalf("publicKeyBytes(%T): %v", priv, err)
			}
			gotPub, err := publicKeyBytes(got)
			if err != nil {
				t.Fatalf("publicKeyBytes(%T): %v", got, err)
			}
			if string(gotPub) != string(want) {
				t.Errorf("%T %q round-trip key differs from original", priv, pp)
			}
		}
	}
}

func TestDecryptPKCS8Tampered(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	block, err := encryptPKCS8(priv, der, "secret", encryptedPKCS8MinIter)
	if err != nil {
		t.Fatalf("encryptPKCS8: %v", err)
	}
	if _, err := decryptPKCS8(block, "secret"); err != nil {
		t.Fatalf("decryptPKCS8: %v", err)
	}

	pubLen := int(binary.BigEndian.Uint16(block.Bytes[1:3]))
	modified := func(f func(b []byte) []byte) *pem.Block {
		return &pem.Block{Type: block.Type, Bytes: f(append([]byte(nil), block.Bytes...))}
	}

	// The public key is authenticated: change the last byte of the ML-DSA
	// public key, which is still a valid public key.
	tampered := modified(func(b []byte) []byte {
		b[3+pubLen-1] ^= 1
		return b
	})
	if _, err := decryptPKCS8(tampered, "secret"); !errors.Is(err, x509.IncorrectPasswordError) {
		t.Errorf("decryptPKCS8 with modified public key = %v, want IncorrectPasswordError", err)
	}

	// A key that doesn't match its public key.
	otherDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	mismatch, err := encryptPKCS8(priv, otherDER, "secret", encryptedPKCS8MinIter)
	if err != nil {
		t.Fatalf("encryptPKCS8: %v", err)
	}
	if _, err := decryptPKCS8(mismatch, "secret"); err == nil || !strings.Contains(err.Error(), "doesn't match its public key") {
		t.Errorf("decryptPKCS8 with mismatched key = %v, want mismatch error", err)
	}

	// Invalid keys are refused before the passphrase is asked.
	iterOff := 1 + 2 + pubLen + 2 + 16
	for _, tc := range []struct {
		name  string
		block *pem.Block
		want  string
	}{
		{"low iter", modified(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[iterOff:], encryptedPKCS8MinIter-1)
			return b
		}), "invalid iteration count 99999"},
		{"high iter", modified(func(b []byte) []byte {
			binary.BigEndian.PutUint32(b[iterOff:], encryptedPKCS8MaxIter+1)
			return b
		}), "invalid iteration count 1000001"},
		{"truncated", modified(func(b []byte) []byte { return b[:len(b)-1] }), "invalid encrypted private key"},
		{"no nonce", modified(func(b []byte) []byte { return b[:iterOff+4+4] }), "invalid encrypted private key"},
		{"trailing data", modified(func(b []byte) []byte { return append(b, 0) }), "invalid encrypted private key"},
		{"version 2", modified(func(b []byte) []byte {
			b[0] = 2
			return b
		}), "unexpected encrypted private key version 2"},
		{"bad public key", modified(func(b []byte) []byte {
			b[10] ^= 1
			return b
		}), "invalid encrypted private key"},
	} {
		asked := false
		_, err := parsePrivateKey(pem.EncodeToMemory(tc.block), "k", func(string) (string, error) {
			asked = true
			return "secret", nil
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: parsePrivateKey = %v, want %q", tc.name, err, tc.want)
		}
		if asked {
			t.Errorf("%s: the passphrase was asked", tc.name)
		}
	}
}
