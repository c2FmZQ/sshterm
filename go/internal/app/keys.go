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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/urfave/cli/v2"
	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/jsutil"
	"github.com/c2FmZQ/sshterm/internal/termsafe"
	webauthnsk "github.com/c2FmZQ/webauthn/ssh"
)

func (a *App) generateKey(name, passphrase, idp, typ string, bits int, resident bool) (*key, error) {
	var sshPub ssh.PublicKey
	var privPEM *pem.Block

	if resident && typ != "ecdsa-sk" {
		return nil, errors.New("resident keys require key type ecdsa-sk")
	}
	if typ == "ecdsa-sk" {
		var keyType string
		switch bits {
		case 0, 256:
			keyType = webauthnsk.KeyTypeP256
		case 384:
			keyType = webauthnsk.KeyTypeP384
		default:
			return nil, fmt.Errorf("invalid key length %d", bits)
		}
		sk, err := webauthnsk.Create(name, resident, keyType)
		if err != nil {
			return nil, fmt.Errorf("webauthnsk.Create: %w", err)
		}
		pp, err := sk.MarshalPrivate(passphrase)
		if err != nil {
			return nil, fmt.Errorf("sk.MarshalPrivate: %w", err)
		}
		privPEM = pp
		sshPub = sk.PublicKey()
	} else {
		pub, priv, err := createKey(typ, bits)
		if err != nil {
			return nil, err
		}
		if sshPub, err = ssh.NewPublicKey(pub); err != nil {
			return nil, fmt.Errorf("ssh.NewPublicKey: %w", err)
		}
		if privPEM, err = marshalPrivateKey(priv, passphrase); err != nil {
			return nil, err
		}
	}
	k := &key{
		Name:     name,
		Public:   sshPub.Marshal(),
		Private:  pem.EncodeToMemory(privPEM),
		Provider: idp,
	}
	globalAgent.(*keyRing).ForceRemoveByName(name)
	a.data.Keys[name] = k
	return k, nil
}

func (a *App) keysCommand() *cli.App {
	return &cli.App{
		Name:            "keys",
		Usage:           "Manage user keys and certificates",
		UsageText:       "keys <list|generate|discover|delete|show|change-pass|import|import-cert|export>",
		Description:     "The keys command is used to manage user keys and certificates.",
		HideHelpCommand: true,
		DefaultCommand:  "list",
		Commands: []*cli.Command{
			{
				Name:      "list",
				Usage:     "List all keys",
				UsageText: "keys list",
				Action: func(ctx *cli.Context) error {
					if len(a.data.Keys) == 0 {
						a.term.Printf("<none>\n")
						return nil
					}
					names := make([]string, 0, len(a.data.Keys))
					for _, key := range a.data.Keys {
						names = append(names, key.Name)
					}
					sort.Strings(names)
					for _, n := range names {
						key := a.data.Keys[n]
						pub, err := key.sshPublicKey()
						if err != nil {
							a.term.Errorf("sshPublicKey: %v", err)
							continue
						}
						m := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
						a.term.Printf("%s %s\n", m, n)
					}
					return nil
				},
			},
			{
				Name:        "generate",
				Usage:       "Generate a new key",
				UsageText:   "keys generate <name>",
				Description: "The <name> of the key is used to refer the key. The ssh command\nwill use the key named 'default' if it exists.",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "type",
						Aliases: []string{"t"},
						Value:   "ed25519",
						Usage:   "The type of key to generate: ecdsa, ecdsa-sk, ed25519, mldsa44-ed25519, or rsa.",
					},
					&cli.IntFlag{
						Name:    "bits",
						Aliases: []string{"b"},
						Usage:   "The key size in bits. ecdsa: 256, 384 (default), or 521. ecdsa-sk: 256 (default) or 384. rsa: 2048, 3072 (default), or 4096.",
					},
					&cli.StringFlag{
						Name:  "idp",
						Usage: "The URL of the identity provider to use, or none. The default is set with \"set idp\".",
					},
					&cli.BoolFlag{
						Name:    "resident",
						Aliases: []string{"r"},
						Usage:   "Generate a discoverable (resident) key on the security key. Requires --type ecdsa-sk.",
					},
				},
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					if strings.TrimSpace(name) == "" {
						return errors.New("empty key name")
					}
					idp := a.keyIDP(ctx.String("idp"))
					if idp != "" {
						if err := checkIDP(idp); err != nil {
							return err
						}
					}
					if _, exists := a.data.Keys[name]; exists {
						if !a.term.Confirm(fmt.Sprintf("Key %q already exists. Overwrite?", name), false) {
							return errors.New("aborted")
						}
					}
					passphrase, err := a.term.ReadPassword("Enter a passphrase for the private key: ")
					if err != nil {
						return fmt.Errorf("ReadPassword: %w", err)
					}
					passphrase2, err := a.term.ReadPassword("Re-enter the same passphrase: ")
					if err != nil {
						return fmt.Errorf("ReadPassword: %w", err)
					}
					if passphrase != passphrase2 {
						return fmt.Errorf("passphrase doesn't match")
					}

					if _, err := a.generateKey(name, passphrase, idp, ctx.String("type"), ctx.Int("bits"), ctx.Bool("resident")); err != nil {
						return err
					}
					if err := a.saveKeys(true); err != nil {
						return err
					}
					a.term.Printf("New key %q added\n", name)
					if idp != "" {
						a.term.Printf("Identity provider: %s\n", idp)
					}
					return nil
				},
			},
			{
				Name:        "discover",
				Usage:       "Discover a resident key from a security key",
				UsageText:   "keys discover [--idp <url>|none] [<name>]",
				Description: "The discover command imports a resident (discoverable) credential from a\nsecurity key. The key is touched twice: once to select the credential, once\nto recover its public key.",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "idp",
						Usage: "The URL of the identity provider to use, or none. The default is set with \"set idp\".",
					},
				},
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() > 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					// Checked before the security key is touched.
					if ctx.Args().Len() == 1 && strings.TrimSpace(name) == "" {
						return errors.New("empty key name")
					}
					idp := a.keyIDP(ctx.String("idp"))
					if idp != "" {
						if err := checkIDP(idp); err != nil {
							return err
						}
					}

					sk, discoveredName, err := webauthnsk.Discover(func(msg string) {
						a.term.Print(msg)
					})
					if err != nil {
						return err
					}

					if name == "" {
						// discoveredName comes from the authenticator, so it is
						// offered as a default rather than used outright.
						dflt := strings.TrimSpace(discoveredName)
						if dflt == "" {
							dflt = "default"
						}
						n, err := a.term.Prompt(fmt.Sprintf("Enter a name for the discovered key [%s]: ", dflt))
						if err != nil {
							return err
						}
						if name = strings.TrimSpace(n); name == "" {
							name = dflt
						}
					}

					if _, exists := a.data.Keys[name]; exists {
						if !a.term.Confirm(fmt.Sprintf("Key %q already exists. Overwrite?", name), false) {
							return errors.New("aborted")
						}
					}

					passphrase, err := a.term.ReadPassword("Enter a passphrase for the private key (optional, press Enter for none): ")
					if err != nil {
						return fmt.Errorf("ReadPassword: %w", err)
					}
					if passphrase != "" {
						passphrase2, err := a.term.ReadPassword("Re-enter the same passphrase: ")
						if err != nil {
							return fmt.Errorf("ReadPassword: %w", err)
						}
						if passphrase != passphrase2 {
							return fmt.Errorf("passphrase doesn't match")
						}
					}

					privPEM, err := sk.MarshalPrivate(passphrase)
					if err != nil {
						return fmt.Errorf("sk.MarshalPrivate: %w", err)
					}
					sshPub := sk.PublicKey()

					k := &key{
						Name:     name,
						Public:   sshPub.Marshal(),
						Private:  pem.EncodeToMemory(privPEM),
						Provider: idp,
					}
					globalAgent.(*keyRing).ForceRemoveByName(name)
					a.data.Keys[name] = k
					if err := a.saveKeys(true); err != nil {
						return err
					}
					a.term.Printf("Discovered key %q added\n", name)
					if idp != "" {
						a.term.Printf("Identity provider: %s\n", idp)
					}
					pub, err := k.sshPublicKey()
					if err == nil {
						m := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
						a.term.Printf("Public key:  %s %s\n", m, name)
						a.term.Printf("Fingerprint: %s\n", ssh.FingerprintSHA256(pub))
					}
					return nil
				},
			},
			{
				Name:      "delete",
				Usage:     "Delete a key",
				UsageText: "keys delete <name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					if !a.term.Confirm(fmt.Sprintf("You are about to delete key %q\nContinue?", name), false) {
						return errors.New("aborted")
					}
					if key, exists := a.data.Keys[name]; exists {
						if pub, err := key.sshPublicKey(); err == nil {
							globalAgent.(*keyRing).ForceRemove(pub)
						}
					}
					globalAgent.(*keyRing).ForceRemoveByName(name)
					delete(a.data.Keys, name)
					return a.saveKeys(true)
				},
			},
			{
				Name:      "show",
				Usage:     "Show a key",
				UsageText: "keys show <name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					key, exists := a.data.Keys[name]
					if !exists {
						return fmt.Errorf("unknown key %q", name)
					}
					pub, err := key.sshPublicKey()
					if err != nil {
						return err
					}
					a.term.Printf("Public key:  %s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), name)
					a.term.Printf("Fingerprint: %s\n", ssh.FingerprintSHA256(pub))
					if err := a.refreshCert(ctx.Context, key); err != nil {
						if ctx.Context.Err() != nil {
							return err
						}
						// Still show the existing certificate.
						a.term.Errorf("certificate update: %v", err)
					}
					if cert := key.parseCert(); cert != nil {
						a.term.Printf("Certificate: %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))))
						a.term.Printf("Details:\n")
						printCertificate(a.term, cert)
						if err := checkCertificate(cert, ssh.UserCert); err != nil {
							a.term.Errorf("%v", err)
						}
					}
					if key.Provider != "" {
						a.term.Printf("Identity Provider: %s\n", key.Provider)
					}
					return nil
				},
			},
			{
				Name:      "change-pass",
				Usage:     "Change a key's passphrase",
				UsageText: "keys change-pass <name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					key, exists := a.data.Keys[name]
					if !exists {
						return fmt.Errorf("unknown key %q", name)
					}
					var privPEM *pem.Block
					if bytes.HasPrefix(key.Private, []byte("-----BEGIN WEBAUTHN ")) {
						sk, err := webauthnsk.Unmarshal(key.Private, name, a.term.ReadPassword)
						if err != nil {
							return fmt.Errorf("webauthnsk.Unmarshal: %w", err)
						}
						pp, err := a.readNewPassphrase()
						if err != nil {
							return err
						}
						if privPEM, err = sk.MarshalPrivate(pp); err != nil {
							return err
						}
						key.Public = sk.Marshal()
					} else {
						priv, err := key.PrivateKey(a.term.ReadPassword)
						if err != nil {
							return fmt.Errorf("%q: %w", name, err)
						}
						pp, err := a.readNewPassphrase()
						if err != nil {
							return err
						}
						if privPEM, err = marshalPrivateKey(priv, pp); err != nil {
							return err
						}
					}
					key.Private = pem.EncodeToMemory(privPEM)
					a.data.Keys[name] = key
					if err := a.saveKeys(true); err != nil {
						return err
					}
					a.term.Printf("Passphrase changed for key %q\n", name)
					return nil
				},
			},
			{
				Name:      "import",
				Usage:     "Import a key",
				UsageText: "keys import <name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					if strings.TrimSpace(name) == "" {
						return errors.New("empty key name")
					}
					if _, exists := a.data.Keys[name]; exists {
						if !a.term.Confirm(fmt.Sprintf("Key %q already exists. Overwrite?", name), false) {
							return errors.New("aborted")
						}
					}
					files := a.importFiles(".pub", false)
					if len(files) == 0 {
						return nil
					}
					f := files[0]
					if f.Size > 65536 {
						return fmt.Errorf("file %q is too large: %d", f.Name, f.Size)
					}
					content, err := f.ReadAll()
					if err != nil {
						return fmt.Errorf("%q: %w", f.Name, err)
					}
					key := &key{
						Name:    name,
						Private: content,
					}
					if key.isWebAuthn() {
						sk, err := webauthnsk.Unmarshal(content, name, a.term.ReadPassword)
						if err != nil {
							return fmt.Errorf("webauthnsk.Unmarshal: %w", err)
						}
						key.Public = sk.Marshal()
					} else {
						priv, err := key.PrivateKey(a.term.ReadPassword)
						if err != nil {
							return fmt.Errorf("%q: %w", f.Name, err)
						}
						var pub crypto.PublicKey
						if k, ok := priv.(crypto.Signer); ok {
							pub = k.Public()
						} else {
							return fmt.Errorf("key type %T is not supported", priv)
						}
						sshPub, err := ssh.NewPublicKey(pub)
						if err != nil {
							return fmt.Errorf("ssh.NewPublicKey: %w", err)
						}
						key.Public = sshPub.Marshal()
						// The OpenSSH format can't hold some keys, e.g.
						// ML-DSA keys, which are imported from PKCS#8
						// files that sshterm can't decrypt. Offer to
						// encrypt them, since `keys change-pass` is the
						// only other way.
						if !canMarshalOpenSSH(priv) && !isEncryptedPrivateKey(content) &&
							a.term.Confirm(fmt.Sprintf("Key %q isn't protected by a passphrase. Encrypt it?", name), true) {
							pp, err := a.readNewPassphrase()
							if err != nil {
								return err
							}
							privPEM, err := marshalPrivateKey(priv, pp)
							if err != nil {
								return err
							}
							key.Private = pem.EncodeToMemory(privPEM)
							if pp == "" {
								a.term.Printf("The passphrase is empty: key %q is NOT encrypted.\n", name)
							}
						}
					}
					globalAgent.(*keyRing).ForceRemoveByName(name)
					a.data.Keys[name] = key
					if err := a.saveKeys(true); err != nil {
						return err
					}
					a.term.Printf("New key %q imported from %q\n", name, f.Name)
					return nil
				},
			},
			{
				Name:      "export",
				Usage:     "Export a key",
				UsageText: "keys export <name>",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  "private",
						Value: false,
						Usage: "Export the private key.",
					},
				},
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)
					key, exists := a.data.Keys[name]
					if !exists {
						return fmt.Errorf("unknown key %q", name)
					}
					if ctx.Bool("private") {
						if !a.term.Confirm(fmt.Sprintf("You are about to export the PRIVATE key %q\nContinue?", name), false) {
							return errors.New("aborted")
						}
						return a.exportFile(key.Private, name+".key", "application/octet-stream")
					}
					pub, err := key.sshPublicKey()
					if err != nil {
						return err
					}
					m := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
					out := fmt.Sprintf("%s %s\n", m, name)
					return a.exportFile([]byte(out), name+".pub", "application/octet-stream")
				},
			},
			{
				Name:      "import-cert",
				Usage:     "Import a certificate",
				UsageText: "keys import-cert <key-name>",
				Action: func(ctx *cli.Context) error {
					if ctx.Args().Len() != 1 {
						cli.ShowSubcommandHelp(ctx)
						return nil
					}
					name := ctx.Args().Get(0)

					key, exists := a.data.Keys[name]
					if !exists {
						return fmt.Errorf("unknown key %q", name)
					}
					if key.Provider != "" {
						return errors.New("key is using an identity provider")
					}

					files := a.importFiles(".pub", false)
					if len(files) == 0 {
						return nil
					}
					f := files[0]
					if f.Size > 65536 {
						return fmt.Errorf("file %q is too large: %d", f.Name, f.Size)
					}
					content, err := f.ReadAll()
					if err != nil {
						return fmt.Errorf("%q: %w", f.Name, err)
					}
					pcert, _, _, _, err := ssh.ParseAuthorizedKey(content)
					if err != nil {
						return fmt.Errorf("ssh.ParseAuthorizedKey: %v", err)
					}
					cert, ok := pcert.(*ssh.Certificate)
					if !ok {
						return fmt.Errorf("file %q does not contain a valid certificate", f.Name)
					}
					pub, err := key.sshPublicKey()
					if err != nil {
						return err
					}
					if subtle.ConstantTimeCompare(cert.Key.Marshal(), pub.Marshal()) != 1 {
						return fmt.Errorf("the certificate in %q is for a different key", f.Name)
					}
					key.CertBytes = content
					a.data.Keys[name] = key

					if err := a.saveKeys(true); err != nil {
						return err
					}
					a.term.Printf("New certificate for key %q imported from %q\n", name, f.Name)
					printCertificate(a.term, cert)
					return nil
				},
			},
		},
	}
}

func createKey(t string, b int) (crypto.PublicKey, crypto.PrivateKey, error) {
	switch t {
	case "ed25519", "":
		return ed25519.GenerateKey(rand.Reader)

	case "ecdsa":
		if b == 0 {
			b = 384
		}
		var curve elliptic.Curve
		switch b {
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		default:
			return nil, nil, fmt.Errorf("invalid key length %d", b)
		}

		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k.Public(), k, nil

	case "rsa":
		if b == 0 {
			b = 3072
		}
		k, err := rsa.GenerateKey(rand.Reader, b)
		if err != nil {
			return nil, nil, err
		}
		return k.Public(), k, nil

	case "mldsa44-ed25519":
		if b != 0 {
			return nil, nil, fmt.Errorf("invalid key length %d", b)
		}
		k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if err != nil {
			return nil, nil, err
		}
		return k.Public(), k, nil

	default:
		return nil, nil, fmt.Errorf("unknown key type %q", t)
	}
}

// printCertificate writes the details of cert to w.
func printCertificate(w io.Writer, cert *ssh.Certificate) {
	fmt.Fprintf(w, "  Serial:.......... 0x%x (%d)\n", cert.Serial, cert.Serial)
	fmt.Fprintf(w, "  Public key:...... %s", ssh.MarshalAuthorizedKey(cert.Key))
	fmt.Fprintf(w, "  Public key fp:... %s\n", ssh.FingerprintSHA256(cert.Key))
	fmt.Fprintf(w, "  Type:............ %s\n", cert.Type())
	fmt.Fprintf(w, "  Key ID:.......... %s\n", termsafe.DisplayName(cert.KeyId))
	if cert.ValidAfter != 0 || cert.ValidBefore != ssh.CertTimeInfinity {
		formatTime := func(t uint64) string {
			if t == ssh.CertTimeInfinity {
				return "forever"
			}
			if t > math.MaxInt64 {
				return fmt.Sprintf("0x%x", t)
			}
			return time.Unix(int64(t), 0).UTC().Format(time.DateTime)
		}
		fmt.Fprintf(w, "  Validity:........ %s - %s (UTC)\n",
			formatTime(cert.ValidAfter),
			formatTime(cert.ValidBefore))
	}
	fmt.Fprintf(w, "  Authority key:... %s", ssh.MarshalAuthorizedKey(cert.SignatureKey))
	fmt.Fprintf(w, "  Authority key fp: %s\n", ssh.FingerprintSHA256(cert.SignatureKey))
	if len(cert.ValidPrincipals) > 0 {
		fmt.Fprintf(w, "  Principals:\n")
		for _, p := range cert.ValidPrincipals {
			fmt.Fprintf(w, "    %s\n", termsafe.DisplayName(p))
		}
	}
	if len(cert.CriticalOptions) > 0 {
		var keys []string
		for k := range cert.CriticalOptions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(w, "  Critical options:\n")
		for _, k := range keys {
			if v := cert.CriticalOptions[k]; v != "" {
				fmt.Fprintf(w, "    %s: %s\n", termsafe.DisplayName(k), termsafe.DisplayName(v))
			} else {
				fmt.Fprintf(w, "    %s\n", termsafe.DisplayName(k))
			}
		}
	}
	if len(cert.Extensions) > 0 {
		var keys []string
		for k := range cert.Extensions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(w, "  Extensions:\n")
		for _, k := range keys {
			if v := cert.Extensions[k]; v != "" {
				fmt.Fprintf(w, "    %s: %s\n", termsafe.DisplayName(k), termsafe.DisplayName(v))
			} else {
				fmt.Fprintf(w, "    %s\n", termsafe.DisplayName(k))
			}
		}
	}
}

type key struct {
	Name      string `json:"name"`
	Public    []byte `json:"public"`
	Private   []byte `json:"private"`
	Provider  string `json:"provider,omitempty"`
	CertBytes []byte `json:"certificate,omitempty"`
}

func (k *key) isWebAuthn() bool {
	return bytes.HasPrefix(k.Private, []byte("-----BEGIN WEBAUTHN "))
}

func (k *key) sshPublicKey() (ssh.PublicKey, error) {
	if k.isWebAuthn() {
		return webauthnsk.UnmarshalPublic(k.Public)
	}
	return ssh.ParsePublicKey(k.Public)
}

func (k *key) parseCert() *ssh.Certificate {
	if len(k.CertBytes) == 0 {
		return nil
	}
	cert, err := parseCertBytes(k.CertBytes)
	if err != nil {
		return nil
	}
	return cert
}

// parseCertBytes parses a certificate in authorized_keys format.
func parseCertBytes(b []byte) (*ssh.Certificate, error) {
	c, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, err
	}
	cert, ok := c.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not a certificate")
	}
	return cert, nil
}

// certValid returns true if the key has a certificate that remains valid for
// at least 5 minutes.
func (k *key) certValid() bool {
	cert := k.parseCert()
	return cert != nil && (cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore > uint64(time.Now().Add(5*time.Minute).Unix()))
}

// ensureCert requests a new certificate from the identity provider when the
// current one is missing or about to expire. When login is not nil, a failed
// request is passed to it, see App.ssoLogin, and retried if login returns
// nil.
func (k *key) ensureCert(ctx context.Context, login func(context.Context, string, error) error) error {
	if k.Provider == "" || k.certValid() {
		return nil
	}
	pub, err := k.sshPublicKey()
	if err != nil {
		return err
	}
	certBytes, err := k.fetchCert(ctx, pub)
	if err != nil && login != nil && ctx.Err() == nil && !errors.As(err, new(noResponseError)) {
		if err := login(ctx, k.Provider, err); err != nil {
			return err
		}
		certBytes, err = k.fetchCert(ctx, pub)
	}
	if err != nil {
		return err
	}
	cert, err := parseCertBytes(certBytes)
	if err != nil {
		return fmt.Errorf("%q: %w", k.Provider, err)
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		return fmt.Errorf("%q: certificate key doesn't match", k.Provider)
	}
	if err := checkCertificate(cert, ssh.UserCert); err != nil {
		return fmt.Errorf("%q: %w", k.Provider, err)
	}
	k.CertBytes = certBytes
	return nil
}

// refreshCert refreshes the certificate of k, asking the user to log in if
// needed. Cancellation and login failures abort the current command. Other
// errors are reported to the user, and the key remains usable without a
// certificate.
func (a *App) refreshCert(ctx context.Context, k *key) error {
	err := k.ensureCert(ctx, a.ssoLogin)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil || errors.Is(err, jsutil.ErrAuthRequired) {
		return err
	}
	a.term.Errorf("certificate update: %v", err)
	return nil
}

// noResponseError is returned by fetchCert when the request failed before
// any response was received, e.g. when the network is down. Such a failure
// cannot be caused by an expired SSO session, so there is no point in asking
// the user to log in.
type noResponseError struct {
	err error
}

func (e noResponseError) Error() string { return e.err.Error() }
func (e noResponseError) Unwrap() error { return e.err }

func (k *key) fetchCert(parentCtx context.Context, pub ssh.PublicKey) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", k.Provider, bytes.NewReader(ssh.MarshalAuthorizedKey(pub)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/plain")
	// The CSRF token is only for the proxy that serves this app.
	if sid := jsutil.TLSProxySID(); sid != "" && jsutil.IsSameOrigin(k.Provider) {
		req.Header.Set("x-csrf-token", sid)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, noResponseError{fmt.Errorf("%q: %w", k.Provider, err)}
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if resp.StatusCode != http.StatusOK || ct != "text/plain" {
		if resp.StatusCode == http.StatusForbidden {
			msg, _ := io.ReadAll(&io.LimitedReader{R: resp.Body, N: 1024})
			return nil, &shownError{msg: termsafe.DisplayName(k.Provider) + ": " + termsafe.Text(resp.Status) + ": " + termsafe.Text(string(msg))}
		}
		return nil, fmt.Errorf("%q: status code %q content-type %q", k.Provider, resp.Status, ct)
	}
	certBytes, err := io.ReadAll(&io.LimitedReader{R: resp.Body, N: 65536})
	if err != nil {
		return nil, fmt.Errorf("%q: %w", k.Provider, err)
	}
	return certBytes, nil
}

func (k *key) PrivateKey(rp func(string) (string, error)) (any, error) {
	return parsePrivateKey(k.Private, k.Name, rp)
}

// readNewPassphrase asks for a new passphrase twice. An empty passphrase
// means no encryption.
func (a *App) readNewPassphrase() (string, error) {
	passphrase, err := a.term.ReadPassword("Enter a NEW passphrase for the private key: ")
	if err != nil {
		return "", fmt.Errorf("ReadPassword: %w", err)
	}
	passphrase2, err := a.term.ReadPassword("Re-enter the same new passphrase: ")
	if err != nil {
		return "", fmt.Errorf("ReadPassword: %w", err)
	}
	if passphrase != passphrase2 {
		return "", fmt.Errorf("passphrase doesn't match")
	}
	return passphrase, nil
}

func (k *key) Signer(rp func(string) (string, error)) (ssh.Signer, error) {
	if k.isWebAuthn() {
		sk, err := webauthnsk.Unmarshal(k.Private, k.Name, rp)
		if err != nil {
			return nil, err
		}
		return &dynSigner{
			Signer: sk,
			key:    k,
		}, nil
	}
	priv, err := k.PrivateKey(rp)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("NewSignerFromKey: %w", err)
	}
	return &dynSigner{
		Signer: signer,
		key:    k,
	}, nil
}

type dynSigner struct {
	ssh.Signer
	key *key
}

var _ ssh.MultiAlgorithmSigner = (*dynSigner)(nil)

// PublicKey returns the current certificate of the key, or the raw public key
// if there is no certificate. It doesn't refresh an expired certificate. See
// App.refreshCert and forwardedAgent.List.
func (s *dynSigner) PublicKey() ssh.PublicKey {
	if cert := s.key.parseCert(); cert != nil {
		return cert
	}
	return s.Signer.PublicKey()
}

func (s *dynSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if as, ok := s.Signer.(ssh.AlgorithmSigner); ok {
		return as.SignWithAlgorithm(rand, data, algorithm)
	}
	if algorithm == "" || algorithm == s.Signer.PublicKey().Type() {
		return s.Signer.Sign(rand, data)
	}
	return nil, fmt.Errorf("ssh: unsupported signature algorithm %q", algorithm)
}

func (s *dynSigner) Algorithms() []string {
	if mas, ok := s.Signer.(ssh.MultiAlgorithmSigner); ok {
		return mas.Algorithms()
	}
	return []string{s.Signer.PublicKey().Type()}
}
