# SSH Term Release Notes

## next

### :star2: New features

* `ecdsa-sk` keys can use ECDSA P-384 (`sk-ecdsa-sha2-nistp384@openssh.com`) with `keys generate -t ecdsa-sk -b 384`, or `"bits": 384` in the `generateKeys` of `config.json`. The default is still P-256, which more authenticators support. `keys discover` recovers both P-256 and P-384 resident keys.
* `sshterm-server`: the jump host accepts `sk-ecdsa-sha2-nistp384@openssh.com` keys and certificates, and the browser's WebAuthn signatures of `ecdsa-sk` keys (`webauthn-sk-ecdsa-sha2-nistp256@openssh.com` and `webauthn-sk-ecdsa-sha2-nistp384@openssh.com`).
* Handle the servers that have several host keys:
  * All the keys of a known host are saved, and shown by `hosts list`, `ep list`, and the command panel. In `config.json`, a host with several keys has several entries in `hosts` with the same name. Only the last one was used.
  * The other keys of a server that is already trusted are learned when it announces them, with OpenSSH's `hostkeys-00@openssh.com` extension, and proves that it owns them. The keys that it doesn't have anymore are forgotten. The hosts of `config.json` don't change.
* `sshterm-server`: `--host-key` can be repeated. The keys are all in `/config.json`, and are announced to the clients, e.g. OpenSSH's `UpdateHostKeys`, so that a key can be replaced without a warning.

### :wrench: Bug fixes

* Ask the server for a host key that is already known. When a server had several keys, e.g. a new ECDSA key in addition to the known Ed25519 one, SSH Term could report that its host key changed, or ask to trust a certificate from an unknown authority, although the server still had the known key.

### :wrench: Misc

* Add interoperability tests with OpenSSH 10.7 (`tests/run-openssh-interop-tests.sh`), which also run in the GitHub workflows.
* Update go dependencies:
  * upgraded github.com/c2FmZQ/websocket v0.1.0 => v0.3.0
  * upgraded golang.org/x/crypto v0.60.0 => v0.62.0
  * upgraded golang.org/x/image v0.48.0 => v0.49.0
  * upgraded golang.org/x/net v0.63.0 => v0.65.0
  * upgraded golang.org/x/sys v0.50.0 => v0.51.0
  * upgraded golang.org/x/term v0.48.0 => v0.49.0
  * upgraded golang.org/x/text v0.44.0 => v0.45.0
  * upgraded github.com/chromedp/cdproto v0.161.3 => v0.162.7
  * upgraded github.com/chromedp/chromedp v0.24.6 => v0.25.0

## v0.15.0

### :star2: New features

* Add an optional graphical command panel, with menus and dialogs to manage keys, the SSH agent, endpoints, known hosts, certificate authorities, the database, and settings, and a form to start `ssh` and `sftp` connections. Its menus also copy public keys to the clipboard: of the keys, the known hosts, and the certificate authorities, and, for a key with a certificate, of its authority, as is or as a `cert-authority` line for `authorized_keys` with the certificate's first principal. It is on by default, and opens with the ☰ button or `ALT-C`. Turn it off with `set gui off` (or `ALT-G`), or by default with `"gui": false` in `config.json`. Every action runs the equivalent CLI command at the prompt, where it is shown and added to the command history. The passphrases, confirmations, and host key choices of these commands are asked in dialogs.
* `sftp`: the command panel is a file manager during an `sftp` session. It is docked next to the terminal, with a divider to resize it (the width is saved when the database is persisted), shows the current directory, and has buttons and keyboard keys to navigate, create folders, upload, download, rename, change permissions, and delete. Each action runs the equivalent `sftp` command at the `sftp>` prompt. `ALT-C` opens it at the `sftp>` prompt.
* `sftp`: add `view <file>`, which shows a text file in a dialog of the page, with its control characters and the invisible characters that change the direction of text (e.g. "Trojan Source") shown visibly, or an image: PNG, JPEG (upright, with its EXIF orientation), GIF, or WebP, of at most 40 megapixels, and 320 MiB of memory to decode. The images are decoded and resized by memory-safe Go decoders, in a separate WASM module (`preview.wasm`) that runs in a Web Worker, never by the browser's own decoders. The files that were viewed are kept in memory during the session (100 MB per tab), and aren't read again. The file manager runs it with its View button, Enter, or a double-click on a file.
* Add keyboard shortcuts for the tabs, which also work during SSH sessions: `CTRL-SHIFT-ENTER` opens a new tab, and `CTRL-SHIFT-]` and `CTRL-SHIFT-[` select the next and previous tabs.
* Add a default identity provider for the new keys: `set idp [<url>|none]`, or `"identityProvider"` in `config.json`. `keys generate` and `keys discover` use it without `--idp`, and `--idp=none` makes a key without one. The `generateKeys` of `config.json` use it without `identityProvider`, and `"identityProvider": "none"` makes a key without one. The panel has it in its settings, and its dialogs start with it.
* `sftp`: `chmod` takes symbolic modes, e.g. `chmod g+w,o-rwx file`, like chmod(1)'s, without umask.
* `sftp`: add `mv -T`, which always renames, never moves into a directory, and `mv -n`, which never replaces an existing file.
* Add `set shortcuts [on|off|toggle]` to turn off all the keyboard shortcuts, e.g. when they interfere with an application, and `"shortcuts": false` in `config.json` to turn them off by default.
* Change the default ECDSA key size from 256 bits (P-256) to 384 bits (P-384).
* Add support for generating and using `mldsa44-ed25519` (`ssh-mldsa44-ed25519`) composite keys in `sshterm` (`keys generate`, `config.json` `generateKeys`, and the graphical command panel), and enable `ssh-mldsa44-ed25519`, `ssh-mldsa-44`, `ssh-mldsa-65`, and `ssh-mldsa-87` user keys and certificates on the `sshterm-server` jump host.
* Plain ML-DSA keys (`ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87`), which the OpenSSH private key format can't hold, can be protected with a passphrase: `keys import` offers to encrypt them. They are encrypted like the WebAuthn keys, with AES-256-GCM and PBKDF2.

### :lock: Security fixes

* `sftp`: a quoted or escaped backslash in an argument is no longer taken as the escape character of a glob pattern. E.g. `rm 'a\b'` removed a file named `ab` if there was one, instead of `a\b`.
* `sftp`: the names of the current and home directories are no longer glob patterns in the patterns of relative names. E.g. in a directory named `x[1]`, `rm junk.log` removed `x1/junk.log`, and in a directory named `*`, `rm -R build` removed the `build` of every sibling directory.
* Names and other strings from a server, e.g. file names, link targets, and certificate key IDs, are shown quoted, like Go's `strconv.Quote`, when they have characters that can't be seen, e.g. zero-width spaces, direction marks, or printable characters that aren't shown, like U+034F or the variation selectors, spaces that can't be seen or counted, e.g. at the end, or quotes or backslashes, so that a name can't look like another one. Error messages show these characters escaped, e.g. `\u200b`, and the bytes that aren't valid UTF-8, e.g. `\xff`, and double the backslashes, so that a server can't fake an escape. The names in the errors of the commands are shown like `ls` shows them, and can be pasted.
* `sftp`: the names that the commands show, e.g. `ls`, can be pasted as arguments: they are quoted when they have a space, a quote, a wildcard, or a character that can't be seen, and start with `./` when they start with `-` or are `~`. In double quotes, the command line decodes the escapes of a Go string, e.g. `"report\u200b.pdf"`; at the main prompt, they can't make control characters other than tabs and newlines. Tab completion quotes them the same way; it inserted wildcards unquoted.
* `sftp`: a file or directory named `~` is no longer taken for the home directory. `./~`, a glob such as `./~*`, and even its absolute path resolved to the home directory, so e.g. `rm -R ./~` removed the home directory instead of the directory named `~`, which anyone who can write to a directory can create. Moving or uploading a file named `~` into a directory also used the home directory as the destination. Only `~` and `~/…`, as typed, are in the home directory now.
* `sftp`: a quoted or escaped `~`, e.g. `rm -R "~"` or `rm -R \~`, or a `~` followed by quotes before the first `/`, e.g. `rm -R ~""`, is a file named `~`, like in a shell. It was the home directory.
* `sftp`: a directory named `-` is `./-` in what the commands show: `cd ./-` went to the previous directory instead.
* `sftp`: an empty argument is an error. E.g. `rm -R ""` removed the current directory.
* `sftp`: the target of `ln -s` is used as typed. It was expanded like a file name, and made relative to the current directory, e.g. `ln -s /home/u/foo /tmp/l`, in `/home/u`, made `/tmp/l` point to `foo`, i.e. `/tmp/foo`.

### :wrench: Bug fixes

* `keys change-pass` works with plain ML-DSA keys imported from PKCS#8 files. It failed, and the keys could only be stored unencrypted.
* `db restore` reads backups of up to 4 MiB. It refused those over 100 KB, which a few ML-DSA keys with certificates reach, about 23 KB each, although `db backup` made them. `db backup` refuses to make a larger backup.
* `sftp`: files dropped on the terminal are uploaded by a `put` command at the `sftp>` prompt, which is shown, and waits for no other command: the upload ran during the other commands, and mixed its output with theirs. A drop during a command is refused.
* `sftp`: `chmod` keeps the setuid and setgid bits that it is given, e.g. `chmod 2775 dir`. They were dropped.
* `sftp`: `chmod` with an octal mode of at most four digits keeps the setuid and setgid bits of a directory, like GNU chmod, e.g. `chmod 755 dir`; `chmod 00755 dir` clears them.
* `sftp`: `ls -l <dir>` shows the targets of the links in `<dir>`. They were read in the current directory.
* `sftp`: Tab completion no longer cuts a multi-byte character in half.
* `sftp`: a name in a directory whose path has a `*`, `?`, `[`, or `\`, e.g. `[2024] Photos`, no longer reads the whole directory, for each name; and a wildcard in a directory under one that can't be read, but can be searched, matches its files.
* `sftp`: a name that ends with `/` is a directory: `rm file/` is an error. It removed `file`.
* A U+FFFD character typed or pasted at the `sshterm>` or `sftp>` prompt, or in a passphrase, no longer stops the prompt for good: the line editor took it for the start of an incomplete character, and waited for the rest of it, even after Ctrl-C.
* `sftp`: `CTRL-C` at the `sftp>` prompt clears the line. It ran the line, and closed the connection. During a command, it still ends the session.
* `sftp`: the prompt no longer shows a directory whose name starts with the name of the home directory, e.g. `/home/user2` for the home directory `/home/user`, as if it were in the home directory (`~2`).
* Show the error in the terminal when the app fails to start or stops with an error. The terminal was removed, and the error with it.
* Allow `UDPv4` and `UDPv6` PROXY protocol v2 headers in `sshterm-server` `--jump-proxy-protocol` so proxies forwarding QUIC connections (such as `tlsproxy`) are accepted and preserve the client IP.

### :wrench: Misc

* Update go: 1.27.5
* Update go dependencies:
  * upgraded golang.org/x/crypto v0.59.0 => v0.60.0
  * upgraded github.com/chromedp/cdproto v0.160.13 => v0.161.3
  * upgraded github.com/chromedp/chromedp v0.24.2 => v0.24.6

## v0.14.0

### :star2: New features

* Add `--jump-addr` to `sshterm-server` to expose the built-in SSH jump host over a TCP port in addition to the WebSocket endpoint.
* Add `--jump-proxy-protocol <ip|cidr[,...]>` to `sshterm-server` to put `--jump-addr` behind a HAProxy PROXY protocol (v1/v2) proxy. When set, `--jump-addr` connections must come from the listed addresses and must send a PROXY header.

### :lock: Security fixes

* When a connection arrives from a `--trusted-proxies` peer without an `X-Forwarded-For` header, certificate `source-address` checks now fail closed instead of matching against the proxy's own address.

### :wrench: Misc

* Log non-jump WebSocket proxy connections (client address, endpoint, target address, connection open/close, and dial/upgrade failures) in `sshterm-server`, including `--trusted-proxies` `X-Forwarded-For` resolution.
* Update go dependencies:
  * added github.com/pires/go-proxyproto v0.16.0
  * upgraded github.com/chromedp/cdproto v0.160.10 => v0.160.13
  * upgraded github.com/chromedp/chromedp v0.24.0 => v0.24.2

## v0.13.1

### :wrench: Misc

* Fix embedded version string

## v0.13.0

### :star2: New features

* Add HTTP/2 WebSocket (RFC 8441) and cleartext HTTP/2 (`h2c`) support to `sshterm-server`.
* Log `sshterm-server` built-in jump host sessions, channel requests, and routing decisions (matched `permitopen` rule, resolved target address, and denial reasons).

### :wrench: Bug fixes

* Add SHA-256 `ETag` headers and `If-None-Match` conditional request support (`304 Not Modified`) for static assets and `/config.json` in `sshterm-server` so `Cache-Control: no-cache` revalidates without re-downloading unchanged files.

### :wrench: Misc

* Update go dependencies:
  * added github.com/c2FmZQ/webauthn v0.1.0
  * added github.com/c2FmZQ/websocket v0.1.0
  * removed github.com/gorilla/websocket
  * upgraded github.com/chromedp/cdproto v0.159.3 => v0.160.10
  * upgraded github.com/chromedp/chromedp v0.23.0 => v0.24.0
  * upgraded github.com/pkg/sftp v1.13.12 => v1.13.13
  * upgraded golang.org/x/net v0.62.0 => v0.63.0

## v0.12.0

### :star2: New features

* Add a built-in SSH jump host to `sshterm-server` (`--authorized-keys` and `--host-key` flags) exposed at `/_ws/sshterm-server`:
  * Parses OpenSSH-style `authorized_keys` files supporting `cert-authority`, `principals`, `permitopen`, `no-port-forwarding`, `restrict`, and `port-forwarding` options. Lines without an effective `permitopen` deny all destinations.
  * Restricts access by public key or user certificate (matching certificate principals against `principals="..."` in `authorized_keys`) and allows only `direct-tcpip` channels to permitted `host:port` destinations.
  * Automatically injects the `<hostname>-wss` endpoint (falling back to `sshterm-server`), its host key, and default `jumpHosts` into `/config.json`.
* Add a top-level `jumpHosts` configuration parameter in `config.json` and interactive `set jump-hosts [<jump-hosts>|none]` command in `sshterm`. Configured endpoints are matched first when connecting, falling back to the default jump hosts when no endpoint matches (or `-J none` to bypass default jump hosts).
* Add support for SSH `password` authentication (`ssh.PasswordCallback`) in addition to `publickey` and `keyboard-interactive`.
* Offer to open a login window and retry when a WebSocket connection or SSH CA certificate request fails due to an expired SSO session.

### :wrench: Bug fixes

* Use `sk-ecdsa-sha2-nistp256@openssh.com` as the public key type for WebAuthn (`ecdsa-sk`) keys while keeping `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` as the signature format, enabling SSH certificate signing, certificate import, and agent forwarding for WebAuthn keys while preserving backward compatibility with existing stored keys.

### :wrench: Misc

* Update go: 1.27.4
* Update go dependencies:
  * upgraded github.com/fxamacker/cbor/v2 v2.9.6 => v2.10.0
  * upgraded golang.org/x/crypto v0.58.0 => v0.59.0
  * upgraded golang.org/x/sys v0.49.0 => v0.50.0
  * upgraded golang.org/x/term v0.47.0 => v0.48.0
  * upgraded github.com/chromedp/cdproto v0.158.5 => v0.159.3
  * upgraded github.com/chromedp/chromedp v0.21.0 => v0.23.0
  * upgraded github.com/go-json-experiment/json v0.0.0-20260820222146-c27c302e5fc3 => v1.27.2

## v0.11.7

### :wrench: Misc

* Disable multipathtcp
* Update go dependencies:
  * upgraded github.com/chromedp/cdproto v0.0.0-20250803210736-d308e07a266d => v0.158.5
  * upgraded github.com/chromedp/chromedp v0.14.2 => v0.21.0
  * upgraded github.com/go-json-experiment/json v0.0.0-20250725192818-e39067aee2d2 => v0.0.0-20260820222146-c27c302e5fc3

## v0.11.6

### :lock: Security fixes

* Upgrade `github.com/pkg/sftp` to `v1.13.12` (fixing truncated packet unmarshaling panics and `Client.RemoveAll` directory symlink traversal).
* Harden SSH client and forwarded agent (`golang.org/x/crypto/ssh`):
  * Implement `ssh.MultiAlgorithmSigner` on `dynSigner` and `agent.ExtendedAgent` (`SignWithFlags`) on `keyRing` and `forwardedAgent` so RSA keys and user certificates use `rsa-sha2-256` / `rsa-sha2-512` instead of falling back to deprecated SHA-1 (`ssh-rsa`).
  * Reject deprecated SHA-1 (`ssh-rsa`) and DSA (`ssh-dss`) CA signatures in `checkCertificate`.
* Fix a trailing-backslash parsing bug in `shellwords.Parse` that could cause a slice-bounds panic during tab auto-completion.
* Set upstream TCP write deadlines and WebSocket `HandshakeTimeout` in `sshterm-server`.
* Harden `@xterm/xterm` terminal handling in `docroot/ssh.mjs`:
  * Clamp `CSI Ps b` (`REP`) and `CSI I`, `Z`, `L`, `M`, `S`, `T` parameters to terminal dimensions to prevent `RangeError` crashes (which wedged `WriteBuffer` and deadlocked WASM writes) and `2^31 - 1` synchronous main-thread loops.
  * Sanitize and truncate `OSC 0`/`OSC 2` window titles while reusing a single toast element in `_showMessage`, and reset terminal modes and pending input buffers when an SSH or SFTP session exits.

## v0.11.5

### :star: Feature improvements

* The lightweight sshterm server is now built automatically.

## v0.11.4

### :star2: New features

* Add a lightweight standalone server option that embeds the docroot.

### :wrench: Misc

* Update go 1.27.3

## v0.11.3

### :lock: Security fixes

* Only trust a host certificate when the Certificate Authority is trusted for the certificate's hostname, not the endpoint alias name, and only offer principals in the host-key prompt for which the CA is trusted.
* Reject certificates with `ValidBefore == 0` as expired, while continuing to accept `ssh.CertTimeInfinity` (`0xffffffffffffffff`).
* Expand SFTP wildcard patterns after CLI flag parsing so remote file names starting with `-` cannot inject command flags, and strip directory components from uploaded local file names.
* Require confirmation when `CTRL-ALT-W` triggers `db wipe`, and only process keyboard shortcuts at the top-level `sshterm>` prompt.
* Clear keys from the in-memory SSH agent on `db wipe`, `db restore`, `keys delete`, `keys generate`, `keys discover`, and `keys import`, even when the agent is locked. `db wipe` and `db restore` also reset the agent lock.
* Reject invalid host keys in `config.json`'s `hosts[].key`. The error is reported and the remaining preset config is still applied.
* Bind the WebAuthn public key blob as AES-GCM additional authenticated data (AAD) in encrypted WebAuthn key files (existing v1 keys can still be loaded), verify the registration challenge in `WebAuthn.Create`, and enforce a minimum of 1,000 PBKDF2 iterations on encrypted WebAuthn keys and database backups.
* Sanitize certificate critical option names, certificate comments in `keys show`, and error messages in the host-key prompt, and strip 8-bit `CSI` (`\x9b`) characters from pasted text.
* Show a popup notification in addition to the terminal message when a forwarded agent signs a request.

### :wrench: Bug fixes

* Fix `agent remove <name>` for WebAuthn (`ecdsa-sk`) keys and deleted keys, and avoid holding the agent lock while fetching user certificates from an identity provider.
* Fix `caTrustedFor` and host-certificate trust updates when the hostname includes a `:port` suffix (such as jump hosts).
* Fix `db restore` when restoring empty maps, keys with identity providers, or backups with `persist: false`, and respect `config.json`'s `persist` setting.
* Keep `sftp get` working across multiple screens when one screen exits.
* Prevent `autoConnect` from overwriting keys and settings saved by other open tabs.
* Fix a race condition when aborting a ZMODEM transfer with `Ctrl-C`, and reject negative file sizes in ZMODEM `ZFILE` headers.
* Fix WebSocket connection cancellation and release `js.Func` callbacks across `websocket`, `terminal`, `jsutil`, `indexeddb`, `sftp`, and `app`.

### :wrench: Misc

* Update go 1.27.2
* Update go dependencies:
  * upgraded github.com/fxamacker/cbor/v2 v2.9.4 => v2.9.6
  * upgraded github.com/xrash/smetrics v0.0.0-20250705151800-55b8f293f342 => v0.0.0-20261013231157-39c47d93efba
  * upgraded golang.org/x/crypto v0.57.0 => v0.58.0
  * upgraded golang.org/x/sys v0.48.0 => v0.49.0
  * upgraded golang.org/x/term v0.46.0 => v0.47.0

## v0.11.2

### :lock: Security fixes

This release fixes a number of issues found in a security review. Some of them change the app's behavior:

* Host certificates are now only trusted when the hostname is one of the certificate's principals. Before, a certificate signed by a trusted authority was accepted for any hostname that the authority was trusted for, so any host with a valid certificate could impersonate the others. Like OpenSSH, a certificate with no principals is valid for any host.
  * Endpoints have a new optional hostname, which is used to validate host certificates when the endpoint's name is different from the server's hostname, e.g. `ep add --hostname myserver.example.com myserver <url>`, or `"hostname"` in `config.json`. Without it, the endpoint's name is used, as before.
  * When a host certificate is otherwise trusted but doesn't list the endpoint's hostname, the prompt offers to use one of the certificate's principals as the endpoint's hostname.
* ZMODEM transfers must now be confirmed before they start. Before, any output containing a ZMODEM header, e.g. `cat` of a file, could save files to the Downloads folder or open the file picker.
  * ZMODEM downloads now require the service worker, like `sftp get`.
* With agent forwarding (`ssh -A`), each signature request from the remote host is shown in the terminal. The remote host can no longer lock, unlock, or remove keys from the agent.
* Text from remote servers is sanitized before it is displayed: SSH banners, host certificate details, SFTP file names, ZMODEM file names, and error messages. Like OpenSSH, banners are now displayed without colors. File names with control characters are shown with `?`.
* Escape characters are removed from pasted text, so that text copied from a malicious web page can't end bracketed paste mode early and run commands.
* SSH Term now refuses to run inside a frame. The README has the HTTP headers that deployments should also set when they can.
* The Content Security Policy uses `'wasm-unsafe-eval'` instead of `'unsafe-eval'`. SSH Term now requires Chrome 97, Firefox 102, Safari 16, or newer.
* Database backups now use 600,000 PBKDF2 iterations by default, and `db backup --iter` must be at least 100,000. Existing backups can still be restored.
* Keys from `generateKeys` in `config.json` are no longer re-generated when they already exist. Before, they were re-generated on every page load, and resident keys were replaced on the security key each time.

### :wrench: Bug fixes

* Fix crashes and hangs caused by unexpected input:
  * SFTP transfers of empty files, or of files whose size is reported as 0 by the server, e.g. in `/proc`.
  * Downloads of files with non-ASCII names.
  * Malformed WebAuthn key files and backup files.
  * Invalid endpoint URLs and unexpected WebSocket messages.
* Only send the tlsproxy CSRF token to identity providers on the same origin.
* Harden the stream helper service worker.
* Fix `sftp get` after a ZMODEM download.

## v0.10.0

### :star: Feature improvements

* Add support for discoverable WebAuthn keys. (Thanks to @tbutter)
  * WebAuthn keys generated with `--resident` (or `-r`) can easily be recovered without backups with `keys discover`.

### :wrench: Misc

* Update go dependencies:
  * upgraded github.com/fxamacker/cbor/v2 v2.9.3 => v2.9.4
  * upgraded golang.org/x/crypto v0.56.0 => v0.57.0
  * upgraded golang.org/x/sys v0.47.0 => v0.48.0
  * upgraded golang.org/x/term v0.45.0 => v0.46.0

## v0.9.0

### :star2: New features

* Add support for ZMODEM in-band file transfers (`rz`/`sz`). File uploads and downloads can now be triggered natively within SSH sessions using the `-z` or `--zmodem` flag.

### :wrench: Misc
* Update go 1.27.1
* Update go dependencies:
  * golang.org/x/crypto v0.55.0 => v0.56.0

## v0.8.5

* Update go 1.27.0
* Update go dependencies:
  * upgraded github.com/fxamacker/cbor/v2 v2.9.2 => v2.9.3

## v0.8.4

* Update go 1.26.6
* Update go dependencies:
  * github.com/fxamacker/cbor/v2 v2.9.1 => v2.9.2
  * github.com/pkg/sftp v1.13.10 => v1.13.11
  * golang.org/x/crypto v0.49.0 => v0.55.0
  * golang.org/x/term v0.42.0 => v0.45.0
  * golang.org/x/sys v0.43.0 => v0.47.0

## v0.8.3

* Update go 1.26.2
* Update go dependencies:
  * github.com/fxamacker/cbor/v2 v2.9.0 => v2.9.1
  * golang.org/x/crypto v0.45.0 => v0.49.0
  * golang.org/x/sys v0.38.0 => v0.43.0
  * golang.org/x/term v0.37.0 => v0.42.0

## v0.8.2

* Update go dependencies:
  * github.com/pkg/sftp v1.13.9 => v1.13.10
  * golang.org/x/crypto v0.43.0 => v0.45.0
  * golang.org/x/sys v0.37.0 => v0.38.0
  * golang.org/x/term v0.36.0 => 0.37.0

## v0.8.1

### :wrench: Misc

* Allow @ in usernames.
* Convert javascript to use ES Modules.
* Update go 1.25.3
* Update go dependencies:
  * upgraded github.com/chromedp/chromedp v0.14.1 => v0.14.2
  * upgraded golang.org/x/crypto v0.42.0 => v0.43.0
  * upgraded golang.org/x/sys v0.36.0 => v0.37.0
  * upgraded golang.org/x/term v0.35.0 => v0.36.0

## v0.8.0

### :star2: New features

* Add WebAuthn keys. The keys can be generated with `keys generate -t ecdsa-sk <name>`. The private key is on a hardware security key, or in a passkey manager.
  Note that the SSH server config needs to have `PubkeyAcceptedAlgorithms +webauthn-sk-ecdsa-sha2-nistp256@openssh.com`.
* Add `keys change-pass` command to change the passphrase of keys.

### :wrench: Misc

* Update go 1.25.2

## v0.7.8

### :wrench: Bug fix

* Update to use the new TLSPROXY csrf token format. This only affected ssh certificates coming from a TLSPROXY SSH CA.

### :wrench: Misc

* Update go 1.25.1, and go deps.

## v0.7.7

### :wrench: Misc

* Update go 1.25.0, and go deps.
* Small fix for a change in term/Terminal (https://cs.opensource.google/go/x/term/+/4f53e0cd3924d70667107169374a480bfd208348)

## v0.7.6

### :wrench: Misc

* Update go 1.24.5, and go deps.
* Fix tests for recents changes to golang.org/x/crypto.

## v0.7.5

### :wrench: Misc

* Update go 1.24.3, and go deps.

## v0.7.4

### :wrench: Misc

* Update go 1.24.2, and go deps.

## v0.7.3

### :wrench: Misc

* Update go 1.24.1, and go deps.

## v0.7.2

### :wrench: Misc

* Update go 1.24.0, and go deps.

## v0.7.1

### :wrench: Misc

* Add SSH keepalive. Keepalive messages are sent every 30 seconds. No user-visible change.

## v0.7.0

### :star2: New features

* Add support for multiple screens.

### :wrench: Misc

* File drops are now accepted when sftp is running. Files are uploaded to the current directory.

## v0.6.3

### :star2: New features

* Add light and dark themes. (`set theme -h`)

### :wrench: Misc

* Let the middle mouse button paste.
* Other usability changes.

## v0.6.2

### :wrench: Misc

* Update go v1.23.5
* Update go dependencies

## v0.6.1

### :wrench: Bug fix

* Fix the sftp mkdir command to accept more than one argument.

## v0.6.0

### :star2: New features

* Add an option to automatically fetch and refresh user certificates from an identity provider. This feature is intended to be used with tlsproxy's built-in SSH Certificate Authority. See `keys generate -h`
* Add an option to connect to remote servers via jump hosts. See `ssh --help`.
* Read a preset configuration from config.json, if present. See `config/config.go` and `docroot/config.json.example`.
* Replace the `file` command with `sftp`, which implements a basic sftp client.

## v0.5.1

### :star: Feature improvements

* Add an option to generate ECDSA and RSA keys (in addition to ED25519 that is already there).

## v0.5.0

### :star2: New features

* Add support for user certificates. After a certificate is imported, it is used automatically when the matching key is used for authentication.
* Add support for server certificates signed by a trusted authority. CAs are managed with the ca command.

### :wrench: Misc

* Build with go1.23.4

## v0.4.0

### :star2: New features

* Add tab completion for most commands.

## v0.3.2

### :star: Feature improvements

* Add the optional [command] argument to the ssh command, which runs a command on the remote server instead of opening a shell.
* Add keyboard shortcuts.

### :wrench: Bug fixes

* Fix db backup.

## v0.3.1

### :wrench: Bug fixes

* Fixed handling of CR, and other terminal issues.

## v0.3.0

### :star2: New features

* Streaming upload and download with the `file` command.

## v0.2.0

### :star2: New features

* Import and export SSH keys (rsa, dsa, ecdsa, ed25519).
* Backup and restore the database. Optionally turn off local storage and keep data in memory only.

## v0.1.0

### :star2: First release

SSH Term is an SSH client written in GO, compiled to WASM, that runs entirely in your web browser.

It uses [xterm.js](https://xtermjs.org/) as terminal, and [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) for the SSH client functionality.

The connection between the client and the server uses [WebSocket](https://developer.mozilla.org/en-US/docs/Web/API/WebSocket) and [tlsproxy](https://github.com/c2FmZQ/tlsproxy).

Supported features:

* [x] Connect to any WebSocket endpoints configured in tlsproxy.
* [x] Generate and use SSH keys.
* [x] Keyboard interactive authentication.
* [x] In-memory SSH agent and agent forwarding.
