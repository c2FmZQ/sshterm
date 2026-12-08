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

package tests

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/sshterm/internal/app"
	"github.com/c2FmZQ/sshterm/internal/jsutil"
)

func TestXtermWorkarounds(t *testing.T) {
	sshApp := js.Global().Get("sshApp")
	termCtor := sshApp.Get("Terminal")
	workarounds := sshApp.Get("workarounds")
	applyWorkarounds := sshApp.Get("applyXtermWorkarounds")
	if termCtor.IsUndefined() || workarounds.IsUndefined() || applyWorkarounds.IsUndefined() {
		t.Fatalf("missing sshApp.Terminal / workarounds / applyXtermWorkarounds exports")
	}
	doc := js.Global().Get("document")

	createTestTerm := func(t *testing.T, flags map[string]any) (js.Value, func()) {
		t.Helper()
		container := doc.Call("createElement", "div")
		container.Get("style").Set("width", "400px")
		container.Get("style").Set("height", "200px")
		doc.Get("body").Call("appendChild", container)
		term := termCtor.New(map[string]any{"cols": 40, "rows": 10})
		term.Call("open", container)
		disposables := applyWorkarounds.Invoke(term, flags)
		cleanup := func() {
			for i := 0; i < disposables.Length(); i++ {
				disposables.Index(i).Call("dispose")
			}
			term.Call("dispose")
			doc.Get("body").Call("removeChild", container)
		}
		return term, cleanup
	}

	writeTerm := func(t *testing.T, term js.Value, data string) {
		t.Helper()
		doneCh := make(chan struct{}, 1)
		cb := js.FuncOf(func(this js.Value, args []js.Value) any {
			select {
			case doneCh <- struct{}{}:
			default:
			}
			return nil
		})
		defer cb.Release()
		var writeErr any
		jsutil.TryCatch(func() {
			term.Call("write", data, cb)
		}, func(err any) {
			writeErr = err
		})
		if writeErr != nil {
			t.Fatalf("term.write threw: %v", writeErr)
		}
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("term.write callback timed out (WriteBuffer wedged)")
		}
	}

	// 1. CSI Ps b (REP / repeatPrecedingCharacter)
	t.Run("CSIRepGuard", func(t *testing.T) {
		t.Run("VulnerabilityWithoutRemediation", func(t *testing.T) {
			term, cleanup := createTestTerm(t, map[string]any{
				"csiRepGuard":  false,
				"csiLoopGuard": false,
			})
			defer cleanup()
			// Use a 5-code-unit combined character cell so n.length * 2147483647 * 4
			// (40 GiB) exceeds V8's 32 GiB TypedArray limit in Chrome 157+ and
			// immediately throws RangeError instead of allocating 8 GiB and looping
			// 2.1B times.
			writeTerm(t, term, "a\u0300\u0301\u0302\u0303")

			paramsArr := js.Global().Get("Int32Array").New(1)
			paramsArr.SetIndex(0, 2147483647)
			var caught any
			jsutil.TryCatch(func() {
				term.Get("_core").Get("_inputHandler").Call("repeatPrecedingCharacter", map[string]any{
					"length": 1,
					"params": paramsArr,
				})
			}, func(err any) {
				caught = err
			})
			if caught == nil {
				t.Fatalf("expected @xterm/xterm repeatPrecedingCharacter(2147483647) to throw RangeError without csiRepGuard; if fixed upstream, remove csiRepGuard")
			}
		})

		t.Run("RemediationEnabled", func(t *testing.T) {
			term, cleanup := createTestTerm(t, map[string]any{
				"csiRepGuard":  true,
				"csiLoopGuard": true,
			})
			defer cleanup()
			writeTerm(t, term, "a\x1b[2147483647bOK")
		})
	})

	// 2. CSI Ps I/Z/L/M/S/T unbounded loop parameter clamping
	t.Run("CSILoopGuard", func(t *testing.T) {
		t.Run("VulnerabilityWithoutRemediation", func(t *testing.T) {
			term, cleanup := createTestTerm(t, map[string]any{
				"csiRepGuard":  true,
				"csiLoopGuard": false,
			})
			defer cleanup()

			seenParam := 0
			cb := js.FuncOf(func(this js.Value, args []js.Value) any {
				seenParam = args[0].Get("params").Index(0).Int()
				return true // intercept before built-in 2B loop freezes browser
			})
			defer cb.Release()
			disp := term.Get("_core").Call("registerCsiHandler", map[string]any{"final": "L"}, cb)
			writeTerm(t, term, "\x1b[2147483647L")
			disp.Call("dispose")
			if seenParam != 2147483647 {
				t.Fatalf("expected unclamped CSI L param 2147483647 without csiLoopGuard, got %d", seenParam)
			}
		})

		t.Run("RemediationEnabled", func(t *testing.T) {
			term, cleanup := createTestTerm(t, map[string]any{
				"csiRepGuard":  true,
				"csiLoopGuard": true,
			})
			defer cleanup()
			start := time.Now()
			writeTerm(t, term, "\x1b[2147483647I\x1b[2147483647Z\x1b[2147483647L\x1b[2147483647M\x1b[2147483647S\x1b[2147483647T")
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("CSI loop guard took too long: %v", elapsed)
			}
		})
	})

	// 3. Title sanitization and _showMessage toast DOM reuse
	t.Run("TitleOverlay", func(t *testing.T) {
		screen := doc.Call("querySelector", `[id^="screen-"]`)
		if screen.IsNull() || screen.IsUndefined() {
			t.Fatalf("screen element not found")
		}
		longTitle := strings.Repeat("A", 300) + "\nSPOOF"

		appConfig.Term.Call("showMessage", longTitle)
		appConfig.Term.Call("showMessage", longTitle)
		toasts := screen.Call("querySelectorAll", ".sshterm-toast")
		if got := toasts.Length(); got != 1 {
			t.Fatalf("expected exactly 1 .sshterm-toast element, got %d", got)
		}
		txt := toasts.Index(0).Get("textContent").String()
		if len([]rune(txt)) > 129 || strings.Contains(txt, "\n") {
			t.Fatalf("expected toast text to be truncated and sanitized, got len=%d %q", len(txt), txt)
		}
	})
}

func TestRSASHA2ForwardedAgent(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "keys generate -t rsa rsatest\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-rsa .* rsatest\r\n", Do: func(m []string) {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m[0]))
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
			}
			if _, err := http.Post("/addkey", "text/pem", bytes.NewReader(pub.Marshal())); err != nil {
				t.Fatalf("http.Post: %v", err)
			}
		}},
		{Type: "agent add rsatest\n", Expect: "Enter the passphrase for rsatest:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "ssh -A testuser@test-server agent-test\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: `\[agent\] test-server requested a signature with key "rsatest"`},
		{Expect: `(?s)agent-test: sign: ok \(ssh-rsa\).*agent-test: sign-sha512: ok \(rsa-sha2-512\).*agent-test: removeall: agent: failure`},
		{Wait: time.Second, Type: "\n\n", Expect: prompt},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestCompositeMLDSAKey(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "keys generate -t mldsa44-ed25519 pqtest\n", Expect: "Enter a passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same passphrase"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-mldsa44-ed25519 .* pqtest\r\n", Do: func(m []string) {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m[0]))
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
			}
			if _, err := http.Post("/addkey", "text/pem", bytes.NewReader(pub.Marshal())); err != nil {
				t.Fatalf("http.Post: %v", err)
			}
		}},
		{Type: "keys change-pass pqtest\n", Expect: "Enter the passphrase for pqtest:"},
		{Type: "foobar\n", Expect: "Enter a NEW passphrase"},
		{Type: "newpass\n", Expect: "Re-enter the same new passphrase"},
		{Type: "newpass\n", Expect: "Passphrase changed for key \"pqtest\""},
		{Expect: prompt},
		{Type: "agent add pqtest\n", Expect: "Enter the passphrase for pqtest:"},
		{Type: "newpass\n", Expect: prompt},
		{Type: "ssh -A testuser@test-server agent-test\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: `\[agent\] test-server requested a signature with key "pqtest"`},
		{Expect: `(?s)agent-test: sign: ok \(ssh-mldsa44-ed25519\).*agent-test: removeall: agent: failure`},
		{Wait: time.Second, Type: "\n\n", Expect: prompt},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestImportMLDSAKey(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	downloadCh := fileDownloader.wait()

	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	// The key isn't encrypted, and the OpenSSH format can't hold it:
	// import offers to encrypt it.
	fileUploader.enqueue("mldsa.key", "application/octet-stream", int64(len(keyPEM)), keyPEM)
	script(t, []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
		{Type: "ep add test-server websocket\n", Expect: prompt},
		{Type: "keys import mldsa\n", Expect: `Key "mldsa" isn't protected by a passphrase. Encrypt it\? \[Y/n\]`},
		{Type: "Y\n", Expect: "Enter a NEW passphrase"},
		{Type: "foobar\n", Expect: "Re-enter the same new passphrase"},
		{Type: "foobar\n", Expect: `New key "mldsa" imported`},
		{Expect: prompt},
		{Type: "keys list\n", Expect: "ssh-mldsa-65 .* mldsa\r\n", Do: func(m []string) {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m[0]))
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
			}
			if _, err := http.Post("/addkey", "text/pem", bytes.NewReader(pub.Marshal())); err != nil {
				t.Fatalf("http.Post: %v", err)
			}
		}},
		{Type: "keys export --private mldsa\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	})
	if file := <-downloadCh; !strings.HasPrefix(string(file.Content), "-----BEGIN SSHTERM ENCRYPTED PRIVATE KEY-----") {
		t.Errorf("exported key = %q, want an encrypted key", file.Content)
	}

	// change-pass works, and the key signs.
	script(t, []line{
		{Type: "keys change-pass mldsa\n", Expect: "Enter the passphrase for mldsa:"},
		{Type: "foobar\n", Expect: "Enter a NEW passphrase"},
		{Type: "newpass\n", Expect: "Re-enter the same new passphrase"},
		{Type: "newpass\n", Expect: `Passphrase changed for key "mldsa"`},
		{Expect: prompt},
		{Type: "agent add mldsa\n", Expect: "Enter the passphrase for mldsa:"},
		{Type: "newpass\n", Expect: prompt},
		{Type: "ssh -A testuser@test-server agent-test\n", Expect: `(?s)Host key for test-server.*Choice>`},
		{Type: "3\n", Expect: `\[agent\] test-server requested a signature with key "mldsa"`},
		{Expect: `(?s)agent-test: sign: ok \(ssh-mldsa-65\).*agent-test: removeall: agent: failure`},
		{Wait: time.Second, Type: "\n\n", Expect: prompt},
	})

	// An empty passphrase stores the key unencrypted, in PKCS#8.
	script(t, []line{
		{Type: "keys change-pass mldsa\n", Expect: "Enter the passphrase for mldsa:"},
		{Type: "newpass\n", Expect: "Enter a NEW passphrase"},
		{Type: "\n", Expect: "Re-enter the same new passphrase"},
		{Type: "\n", Expect: `Passphrase changed for key "mldsa"`},
		{Expect: prompt},
		{Type: "keys export --private mldsa\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	})
	if file := <-downloadCh; !strings.HasPrefix(string(file.Content), "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("exported key = %q, want a PKCS#8 key", file.Content)
	}

	// Declining the offer keeps the key as it is.
	fileUploader.enqueue("mldsa.key", "application/octet-stream", int64(len(keyPEM)), keyPEM)
	script(t, []line{
		{Type: "keys import plain\n", Expect: `Encrypt it\? \[Y/n\]`},
		{Type: "n\n", Expect: `New key "plain" imported`},
		{Expect: prompt},
		{Type: "keys export --private plain\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	})
	if file := <-downloadCh; !bytes.Equal(file.Content, keyPEM) {
		t.Errorf("exported key = %q, want %q", file.Content, keyPEM)
	}

	// Accepting the offer with an empty passphrase says that the key isn't
	// encrypted.
	fileUploader.enqueue("mldsa.key", "application/octet-stream", int64(len(keyPEM)), keyPEM)
	script(t, []line{
		{Type: "keys import empty\n", Expect: `Encrypt it\? \[Y/n\]`},
		{Type: "Y\n", Expect: "Enter a NEW passphrase"},
		{Type: "\n", Expect: "Re-enter the same new passphrase"},
		{Type: "\n", Expect: `(?s)The passphrase is empty: key "empty" is NOT encrypted.*New key "empty" imported`},
		{Expect: prompt},
	})

	script(t, []line{
		{Type: "exit\n"},
	})
	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}

func TestLargeBackup(t *testing.T) {
	a, err := app.New(appConfig)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	result := make(chan error)
	go func() {
		result <- a.Run()
	}()
	t.Cleanup(a.Stop)

	downloadCh := fileDownloader.wait()

	// An ML-DSA key is much larger than an ed25519 key. These keys make a
	// backup that is larger than the old 100 KB limit of `db restore`.
	const numKeys = 16
	lines := []line{
		{Expect: prompt},
		{Type: "db wipe\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: prompt},
	}
	for i := range numKeys {
		lines = append(lines,
			line{Type: fmt.Sprintf("keys generate -t mldsa44-ed25519 --idp=none k%02d\n", i), Expect: "Enter a passphrase"},
			line{Type: "\n", Expect: "Re-enter the same passphrase"},
			line{Type: "\n", Expect: prompt},
		)
	}
	lines = append(lines,
		line{Type: "db backup --iter=100000\n", Expect: "Enter a passphrase for the backup:"},
		line{Type: "foobar\n", Expect: "Enter the same passphrase:"},
		line{Type: "foobar\n", Expect: prompt},
		line{Type: "db wipe\n", Expect: `Continue\?`},
		line{Type: "Y\n", Expect: prompt},
		line{Type: "keys list\n", Expect: "<none>"},
		line{Expect: prompt},
	)
	script(t, lines)

	file := <-downloadCh
	if len(file.Content) <= 102400 {
		t.Fatalf("backup size = %d, want > 102400", len(file.Content))
	}
	fileUploader.enqueue(file.Name, file.Type, int64(len(file.Content)), file.Content)
	script(t, []line{
		{Type: "db restore\n", Expect: "Enter the passphrase for the backup:"},
		{Type: "foobar\n", Expect: prompt},
		{Type: "keys list\n", Expect: fmt.Sprintf(`(?s)ssh-mldsa44-ed25519 .* k00\r\n.*ssh-mldsa44-ed25519 .* k%02d\r\n`, numKeys-1)},
		{Expect: prompt},
	})

	// A file larger than the limit is refused before it is read.
	fileUploader.enqueue("huge.backup", "application/octet-stream", 4<<20+1, []byte("x"))
	script(t, []line{
		{Type: "db restore\n", Expect: `Continue\?`},
		{Type: "Y\n", Expect: `(?s)file "huge.backup" is too large: 4194305.*sshterm> `},
		{Type: "exit\n"},
	})

	if err := <-result; err != nil {
		t.Fatalf("Run(): %v", err)
	}
}
