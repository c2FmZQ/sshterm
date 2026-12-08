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
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"
)

// encryptedPKCS8Type is the PEM type of the private keys that the OpenSSH
// format can't hold, e.g. ML-DSA keys, when they are encrypted with a
// passphrase. It is the same scheme as the encrypted WebAuthn keys:
//
//	uint8  version (1)
//	uint16 length, SSH wire encoding of the public key
//	uint16 length, followed by:
//	    [16]byte salt
//	    uint32   PBKDF2 iteration count
//	    [12]byte nonce
//	    []byte   AES-256-GCM encryption of the PKCS#8 private key, with the
//	             public key as additional data
//
// The AES key is PBKDF2-HMAC-SHA256(passphrase, salt, iterations).
const encryptedPKCS8Type = "SSHTERM ENCRYPTED PRIVATE KEY"

const (
	encryptedPKCS8Version     = 1
	encryptedPKCS8MinIter     = 100000
	encryptedPKCS8DefaultIter = 600000
	// Like the WebAuthn keys and the backups, against crafted keys that
	// would hang the app.
	encryptedPKCS8MaxIter = 1000000
)

// canMarshalOpenSSH returns true if priv can be written in the OpenSSH
// private key format.
func canMarshalOpenSSH(priv crypto.PrivateKey) bool {
	_, err := ssh.MarshalPrivateKey(priv, "")
	return err == nil
}

// marshalPrivateKey serializes priv in the OpenSSH format, encrypted with
// passphrase if it isn't empty. A key that the OpenSSH format can't hold,
// e.g. a *mldsa.PrivateKey, is serialized in PKCS#8: as a PRIVATE KEY block
// without passphrase, or as an encryptedPKCS8Type block with one.
func marshalPrivateKey(priv crypto.PrivateKey, passphrase string) (*pem.Block, error) {
	if canMarshalOpenSSH(priv) {
		if passphrase == "" {
			block, err := ssh.MarshalPrivateKey(priv, "")
			if err != nil {
				return nil, fmt.Errorf("ssh.MarshalPrivateKey: %w", err)
			}
			return block, nil
		}
		block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
		if err != nil {
			return nil, fmt.Errorf("ssh.MarshalPrivateKeyWithPassphrase: %w", err)
		}
		return block, nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("x509.MarshalPKCS8PrivateKey: %w", err)
	}
	if passphrase == "" {
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
	}
	return encryptPKCS8(priv, der, passphrase, encryptedPKCS8DefaultIter)
}

// parsePrivateKey parses a PEM-encoded private key. If the key is encrypted,
// rp is called with a prompt that contains name to get the passphrase. When
// rp is nil, an encrypted key returns a *ssh.PassphraseMissingError.
func parsePrivateKey(pemBytes []byte, name string, rp func(string) (string, error)) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block != nil && block.Type == encryptedPKCS8Type {
		// Check the key before asking for the passphrase.
		ek, err := parseEncryptedPKCS8(block)
		if err != nil {
			return nil, err
		}
		if rp == nil {
			return nil, &ssh.PassphraseMissingError{}
		}
		passphrase, err := rp("Enter the passphrase for " + name + ": ")
		if err != nil {
			return nil, err
		}
		return ek.decrypt(passphrase)
	}
	priv, err := ssh.ParseRawPrivateKey(pemBytes)
	if err == nil {
		return priv, nil
	}
	if _, ok := err.(*ssh.PassphraseMissingError); !ok || rp == nil {
		return nil, err
	}
	passphrase, err := rp("Enter the passphrase for " + name + ": ")
	if err != nil {
		return nil, err
	}
	return ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
}

// isEncryptedPrivateKey returns true if pemBytes is a private key that needs
// a passphrase.
func isEncryptedPrivateKey(pemBytes []byte) bool {
	_, err := parsePrivateKey(pemBytes, "", nil)
	_, ok := err.(*ssh.PassphraseMissingError)
	return ok
}

func publicKeyBytes(priv crypto.PrivateKey) ([]byte, error) {
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("key type %T is not supported", priv)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("ssh.NewPublicKey: %w", err)
	}
	return pub.Marshal(), nil
}

func newPKCS8Cipher(passphrase string, salt []byte, iter int) (cipher.AEAD, error) {
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encryptPKCS8(priv crypto.PrivateKey, der []byte, passphrase string, iter int) (*pem.Block, error) {
	pubBytes, err := publicKeyBytes(priv)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := newPKCS8Cipher(passphrase, salt, iter)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	enc := gcm.Seal(nonce, nonce, der, pubBytes)

	b := cryptobyte.NewBuilder([]byte{encryptedPKCS8Version})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(pubBytes)
	})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(salt)
		b.AddUint32(uint32(iter))
		b.AddBytes(enc)
	})
	data, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return &pem.Block{Type: encryptedPKCS8Type, Bytes: data}, nil
}

// encryptedPKCS8 is a parsed encryptedPKCS8Type block.
type encryptedPKCS8 struct {
	pub   []byte
	salt  []byte
	iter  uint32
	nonce []byte
	enc   []byte
}

func parseEncryptedPKCS8(block *pem.Block) (*encryptedPKCS8, error) {
	errInvalid := errors.New("invalid encrypted private key")
	str := cryptobyte.String(block.Bytes)
	var ver uint8
	if !str.ReadUint8(&ver) {
		return nil, errInvalid
	}
	if ver != encryptedPKCS8Version {
		return nil, fmt.Errorf("unexpected encrypted private key version %d", ver)
	}
	var pubBytes, privBytes cryptobyte.String
	if !str.ReadUint16LengthPrefixed(&pubBytes) || !str.ReadUint16LengthPrefixed(&privBytes) || !str.Empty() {
		return nil, errInvalid
	}
	if _, err := ssh.ParsePublicKey(pubBytes); err != nil {
		return nil, fmt.Errorf("invalid encrypted private key: %w", err)
	}
	ek := &encryptedPKCS8{pub: pubBytes}
	if !privBytes.ReadBytes(&ek.salt, 16) || !privBytes.ReadUint32(&ek.iter) || !privBytes.ReadBytes(&ek.nonce, 12) {
		return nil, errInvalid
	}
	if ek.iter < encryptedPKCS8MinIter || ek.iter > encryptedPKCS8MaxIter {
		return nil, fmt.Errorf("invalid iteration count %d", ek.iter)
	}
	ek.enc = privBytes
	return ek, nil
}

func (ek *encryptedPKCS8) decrypt(passphrase string) (crypto.PrivateKey, error) {
	gcm, err := newPKCS8Cipher(passphrase, ek.salt, int(ek.iter))
	if err != nil {
		return nil, err
	}
	der, err := gcm.Open(nil, ek.nonce, ek.enc, ek.pub)
	if err != nil {
		return nil, x509.IncorrectPasswordError
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("x509.ParsePKCS8PrivateKey: %w", err)
	}
	got, err := publicKeyBytes(priv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, ek.pub) {
		return nil, errors.New("encrypted private key doesn't match its public key")
	}
	return priv, nil
}

// decryptPKCS8 decrypts an encryptedPKCS8Type block.
func decryptPKCS8(block *pem.Block, passphrase string) (crypto.PrivateKey, error) {
	ek, err := parseEncryptedPKCS8(block)
	if err != nil {
		return nil, err
	}
	return ek.decrypt(passphrase)
}
