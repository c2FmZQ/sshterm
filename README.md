# SSH Term

SSH Term is a full-featured SSH client that runs entirely in your web browser.

The core client is written in Go and compiled to WebAssembly (WASM), allowing it to run client-side. It uses [xterm.js](https://xtermjs.org/) for the terminal interface and connects to standard SSH servers through a [tlsproxy](https://github.com/c2FmZQ/tlsproxy) WebSocket proxy.

![screenshot](https://github.com/c2FmZQ/sshterm/blob/main/images/sshterm.png "SSH Term")

## Features

*   Connect to any SSH server, including via jump hosts.
*   SFTP client with streaming uploads and downloads.
*   ZMODEM support for in-band file transfers (`rz`/`sz`).
*   In-memory SSH agent and agent forwarding.
*   Public key authentication with certificates.
*   WebAuthn support for security keys and passkeys.
*   Generate, import, and export SSH keys (rsa, ecdsa, ecdsa-sk, ed25519, mldsa44-ed25519).
*   Backup and restore configuration and keys.
*   Keyboard-interactive authentication.
*   Persistence of data to browser local storage.
*   Graphical command panel with menus and dialogs for most commands. It can be turned off with `set gui off`.

## Getting Started

You can get started by either downloading a pre-built release or by building the project from source.

### Installation

**Option 1: Download a Release or Use Docker**

You can find pre-packaged releases on the [releases page](https://github.com/c2FmZQ/sshterm/releases) or on [Docker Hub](https://hub.docker.com/r/c2fmzq/sshterm-server):
*   `sshterm-docroot-${VERSION}.tar.gz`: The static web application files, ready to be served by `tlsproxy` or another web server.
*   `sshterm-server-${OS}-${ARCH}-${VERSION}`: The standalone `sshterm-server` binary (for Linux and macOS on `amd64`, `arm64`, and Linux `arm`) with the web application embedded.
*   `c2fmzq/sshterm-server:latest`: Multi-architecture Docker image (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) for `sshterm-server`.

**Option 2: Build from Source**

If you have Go and Node.js installed, you can build the project yourself:

```bash
git clone https://github.com/c2FmZQ/sshterm.git
cd sshterm
./build.sh
```

After the build completes, the `docroot/` directory will contain all the required application files, and the standalone `./sshterm-server` binary will be built with `docroot/` embedded.

### Configuration

SSH Term connects to SSH servers via a WebSocket proxy. For full production deployments (with ACME/Let's Encrypt, SSO authentication, and SSH certificate issuance), we recommend running [tlsproxy](https://github.com/c2FmZQ/tlsproxy) in front of `sshterm-server`. For local testing or deployments behind an existing reverse proxy, you can also run `sshterm-server` standalone.

#### Option A: Using `tlsproxy` and `sshterm-server` (Recommended for Production)

In this setup, `tlsproxy` handles TLS termination, SSO authentication, and the SSH Certificate Authority, and proxies HTTP/2 (including WebSockets over HTTP/2) to `sshterm-server`. `sshterm-server` serves the web application and acts as a built-in SSH jump host controlled by `authorized_keys`.

1.  **Create `docker-compose.yaml`**

    ```yaml
    services:
      tlsproxy:
        container_name: tlsproxy
        image: c2fmzq/tlsproxy:latest ## Or pinned version
        user: 801:801  ## Some UID that can access the config and cache files
        restart: always
        stop_grace_period: 60s
        read_only: true
        environment:
          - TLSPROXY_PASSPHRASE=<a random passphrase>
        volumes:
          - /path/to/tlsproxy:/config:ro
          - /path/to/cache:/.cache
        networks:
          - sshterm-net

      sshterm-server:
        container_name: sshterm-server
        image: c2fmzq/sshterm-server:latest ## Or pinned version
        user: 802:802  ## Some UID that can access the config files
        restart: always
        read_only: true
        command:
          - --addr=:8080
          - --authorized-keys=/config/authorized_keys
          - --host-key=/config/host_key
          - --trusted-proxies=172.30.0.0/24
        volumes:
          - /path/to/sshterm-config:/config:ro
        extra_hosts:
          - "my-server:192.168.0.1"
        networks:
          - sshterm-net

    networks:
      sshterm-net:
        ipam:
          config:
            - subnet: 172.30.0.0/24
    ```

    *Note: `--addr=:8080` allows `tlsproxy` to connect to `sshterm-server:8080` over the Docker Compose network, and `--trusted-proxies=172.30.0.0/24` ensures `sshterm-server` only trusts `X-Forwarded-For` headers from `tlsproxy` on that subnet for certificate `source-address` verification. You can also expose ports `80`/`443` on `tlsproxy` as needed for your environment.*

2.  **Configure `tlsproxy` (`config.yaml`)**

    Create `/path/to/tlsproxy/config.yaml` with an SSH Certificate Authority and an HTTP/2 backend pointing to `sshterm-server:8080`:

    ```yaml
    sshCertificateAuthorities:
    - name: "ACME EXAMPLE SSH CA"
      keyType: ecdsa-p256
      publicKeyEndpoint: https://ssh.example.com/ca
      certificateEndpoint: https://ssh.example.com/cert
      maximumCertificateLifetime: 24h

    backends:
    - serverNames:
      - ssh.example.com
      mode: http
      addresses:
      - sshterm-server:8080
      backendProto: h2
      sso:
        provider: <a configured IDP>
        rules:
        - exceptions:
          - /ssh.webmanifest
          - /ssh.png
    ```
    *Update `serverNames`, `publicKeyEndpoint`, `certificateEndpoint`, and `sso.provider` to match your environment. See the [tlsproxy documentation](https://github.com/c2FmZQ/tlsproxy) for full SSO and ACME configuration details.*

3.  **Configure `sshterm-server`**

    In `/path/to/sshterm-config/`:
    *   Create `host_key` (e.g., `ssh-keygen -t ed25519 -N "" -f host_key`) so the jump host identity persists across restarts.
    *   Create `authorized_keys` to control which keys or `tlsproxy` user certificates can connect and which target hosts/ports they can reach via `permitopen`. You can retrieve the CA public key from `https://ssh.example.com/ca` and add a `cert-authority` line. To grant access by group instead of by email address, set `groupPrincipals` on the `tlsproxy` SSH CA so that certificates also carry `group:<name>` principals, and match them with `principals="group:<name>"`. See [AUTHORIZED_KEYS.md](AUTHORIZED_KEYS.md) for detailed examples.
    *   Optionally, add a `config.json` and pass `--config=/config/config.json` to pre-configure `generateKeys` (e.g. with `"identityProvider": "./cert"`), `certificateAuthorities`, or `hosts`.

    Because `sshterm-server` automatically injects the jump host endpoint into `/config.json`, no manual `ep add` step is needed in the browser.

#### Option B: Testing and Standalone `sshterm-server`

For local testing, you can run `sshterm-server` standalone (either from a pre-built release, Docker, or built from source with `./build.sh`), or run a local `tlsproxy` + `sshterm-server` pair as described in [tlsproxy-chrome-dev.md](tlsproxy-chrome-dev.md).

`sshterm-server` is a self-contained binary that embeds the web application and proxies WebSocket connections to configured SSH servers. It automatically injects the configured endpoints into `/config.json` on the fly, so no `ep add` step is needed in the browser.

```bash
./sshterm-server \
  --addr 127.0.0.1:8080 \
  --ep myserver=192.168.0.100:22
```

Or using Docker:

```bash
docker run \
  --name=sshterm-server \
  --user=1000:1000 \
  --publish=127.0.0.1:8080:8080 \
  c2fmzq/sshterm-server:latest \
  --ep myserver=192.168.0.100:22
```

Available flags:
*   `--addr <ip:port>`: The TCP address to listen on (default `127.0.0.1:8080`).
*   `--ep <name=host[:port]>` (or `--endpoint`, repeatable): Defines a WebSocket endpoint at `/_ws/<name>` forwarding to `host:port` (defaults to port `22` if omitted) and adds it to `/config.json`.
*   `--authorized-keys <file>`: Optional path to an OpenSSH `authorized_keys` file to enable the built-in SSH jump host (`<hostname>-wss`). Each entry must include at least one `permitopen="host[:port]"` option (matched against the requested destination; supports hostname wildcards, IP addresses, and CIDR blocks; port defaults to `22` or `*` for any port) and `cert-authority` lines must specify `principals="pattern,..."`. Note: certificate `source-address` critical options are checked against the direct TCP peer of `sshterm-server` (or the client IP from `X-Forwarded-For` when `--trusted-proxies` is configured, or from the PROXY protocol header when `--jump-proxy-protocol` is configured), and user certificates must include the `permit-port-forwarding` extension. See [AUTHORIZED_KEYS.md](AUTHORIZED_KEYS.md) for detailed examples.
*   `--host-key <file>` (repeatable): Optional path to an SSH private key file for the built-in jump host (recommended for persistent deployments; if omitted, an ephemeral `ed25519` key is generated at startup). With several keys, a connection uses the first one of each type that the client supports. All the keys are in `/config.json`, and they are announced to all the clients: OpenSSH (with `--jump-addr`) adds them to its `known_hosts` file, unless `UpdateHostKeys` is off, when it connects with a key that is already there. To replace a key, add the new one after it, wait until the clients have connected, and then remove the old one.
*   `--jump-addr <ip:port>`: Optional TCP address to also expose the built-in SSH jump host directly over TCP in addition to the WebSocket endpoint (requires `--authorized-keys`), allowing standard SSH clients (e.g., `ssh -J`) to use it. `--trusted-proxies` does not apply to this listener.
*   `--jump-proxy-protocol <ip|cidr[,...]>` (repeatable): Optional comma-separated list of the proxy IP addresses or CIDR ranges in front of `--jump-addr` (requires `--jump-addr`). When set, every `--jump-addr` connection must come from one of these addresses and start with a HAProxy PROXY protocol (v1/v2) header, whose source address is used for logging and certificate `source-address` verification. Connections from other addresses are rejected, and connections without a valid header fail. A `LOCAL` or `UNKNOWN` header is accepted, but the client IP is then unknown and certificates with a `source-address` restriction are rejected. When not set, PROXY protocol headers are never honored.
*   `--trusted-proxies <ip|cidr[,...]>` (repeatable): Optional comma-separated list of trusted reverse proxy IP addresses or CIDR ranges (e.g., `192.168.0.12/32`). When a connection arrives from a trusted proxy, the client IP is extracted from the `X-Forwarded-For` header for logging and certificate `source-address` verification. This only applies to HTTP/WebSocket connections; see `--jump-proxy-protocol` for `--jump-addr`. If a trusted proxy does not send `X-Forwarded-For`, or sends a malformed one, the client IP is treated as unknown and certificates with a `source-address` restriction are rejected; the proxy's own address is never used instead.
*   `--config <file>`: Optional path to a base `config.json` file. Configured endpoints are merged into it on the fly.
*   `--tls-cert <file>` and `--tls-key <file>`: Optional TLS certificate and private key files to serve HTTPS instead of HTTP. When TLS is not enabled, `sshterm-server` serves both HTTP/1.1 and cleartext HTTP/2 (`h2c`). WebSocket connections over HTTP/2 (RFC 8441) are enabled automatically at startup (unless overridden with `GODEBUG=http2xconnect=0`).
*   `-v`: Show the version and exit.

### Using `config.json`

As an alternative to configuring endpoints manually with the `ep` command, you can create a `config.json` file in the `docroot/` directory to pre-configure the application. This is useful for deploying SSH Term with a default set of connections and settings.

Copy `config.json.example` to `config.json` and modify it to fit your needs.

Here is an example with explanations of the fields:

```json
{
	"persist": false,
	"theme": "dark",
	"gui": true,
	"shortcuts": true,
	"identityProvider": "./cert",
	"certificateAuthorities": [{
		"name": "my_ca_example_com",
		"publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOO4jC9AcVsCOfapTGboTKOuMbil0Z8jKnt3pb3M8eqi",
		"hostnames": [ "*.example.com" ]
	}],
	"endpoints": [{
		"name": "myserver.example.com",
		"url": "./websocket"
	}],
	"hosts": [{
		"name": "myserver.example.com",
		"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINqyuT/sFvC37z1qMY0may2TMKqg2nxdjxBxyfXeieot"
	}],
	"generateKeys": [{
		"name": "default",
		"type": "ed25519",
		"identityProvider": "./cert",
		"addToAgent": true
	}],
	"autoConnect": {
		"username": "username",
		"hostname": "myserver.example.com",
		"identity": "default",
		"command": "uname -a",
		"forwardAgent": false,
		"zmodem": false
	}
}
```

*   `dbName`: The name of the IndexedDB database to use (defaults to `"sshterm"`).
*   `persist`: Controls whether settings are saved to the browser's local storage. When `false`, all data is cleared on reload.
*   `theme`: Sets the visual theme (e.g., "dark", "light", "green").
*   `gui`: Whether the graphical command panel is on by default (defaults to `true`). Users can still change it with `set gui`.
*   `shortcuts`: Whether the keyboard shortcuts are on by default (defaults to `true`). Users can still change it with `set shortcuts`.
*   `jumpHosts`: Default comma-separated jump host(s) used when connecting to a target that does not match any configured endpoint.
*   `identityProvider`: The URL of the default identity provider of the new keys, used by `keys generate` and `keys discover` without `--idp`, and by `generateKeys` without `identityProvider`. Users can still change it with `set idp`. Each key keeps the identity provider that it was created with.
*   `certificateAuthorities`: Specifies trusted Certificate Authorities for verifying host certificates.
    *   `name`: A unique name for the CA.
    *   `publicKey`: The public key of the CA in `authorized_keys` format.
    *   `hostnames`: A list of hostnames or wildcard patterns for which this CA is trusted.
*   `endpoints`: Pre-defines WebSocket endpoints, equivalent to using the `ep add` command.
    *   `name`: A friendly name for the endpoint.
    *   `url`: The WebSocket URL (e.g., `wss://ssh.example.com/proxy` or a relative path `./proxy`).
    *   `hostname`: The server's hostname, used to validate host certificates. Defaults to `name`.
*   `hosts`: Pre-defines known host keys to avoid interactive prompts. A host that has several keys has an entry for each one, with the same `name`. The keys in `config.json` replace the saved ones each time the app starts, and aren't updated by the server, see [Known Hosts Management](#known-hosts-management-hosts).
    *   `name`: The hostname of the server.
    *   `key`: The public key of the host.
*   `generateKeys`: Can be used to generate new SSH keys on first use. Keys that already exist with the same names are kept.
    *   `name`: The name to give the new key.
    *   `type`: The key type (e.g., `ecdsa`, `ecdsa-sk`, `ed25519`, `mldsa44-ed25519`, `rsa`).
    *   `bits`: Optional key size in bits. `ecdsa`: 256, 384 (default), or 521. `ecdsa-sk`: 256 (default) or 384. `rsa`: 2048, 3072 (default), or 4096.
    *   `identityProvider`: If specified, the application will send a request to this URL to get the newly generated public key signed, creating a certificate. If unset, the default identity provider is used, see `identityProvider` above. Use `"none"` for a key without an identity provider.
    *   `addToAgent`: If `true`, the new key will be automatically added to the in-memory agent.
    *   `resident`: If `true`, request a discoverable (resident) credential on the security key. Only valid with type `ecdsa-sk`.
*   `autoConnect`: Automatically connect to a specified host on startup.
    *   `username`: The user to connect as.
    *   `hostname`: The host to connect to (must match an endpoint name unless jump hosts are configured).
    *   `identity`: The name of the key to use for authentication.
    *   `command`: An optional command to run on the remote server.
    *   `forwardAgent`: If `true`, enables agent forwarding for the session.
    *   `jumpHosts`: Optional comma-separated jump host(s) for the connection (or `"none"` to bypass the default `jumpHosts`).
    *   `zmodem`: If `true`, enables ZMODEM support for the session.

### Deployment Security

*   Serve SSH Term from its own origin (e.g. `https://ssh.example.com`), with no other content. Anything running on the same origin can access the keys stored in the browser.
*   SSH Term refuses to run inside a frame. If your web server or proxy can set response headers, also add these headers to prevent framing:

    ```
    Content-Security-Policy: frame-ancestors 'none'
    X-Frame-Options: DENY
    ```

## Usage

This section explains how to use the SSH Term application, from initial setup to a complete command reference.

### Quick Start

Follow these steps to get connected for the first time.

1.  **Configure the Server Endpoint**

    Before you can connect, you must tell SSH Term how to reach your SSH server via its WebSocket proxy. Use the `ep add` command to add a new endpoint.

    ```console
    ep add my-server wss://ssh.example.com/my-server
    ```
    Replace `my-server` with a name of your choice and the URL with the one provided by your `tlsproxy` configuration. The URL can be absolute or relative.

2.  **Generate an SSH Key**

    Next, generate a new SSH key to use for authentication. The `keys generate` command creates a new key and adds it to the local keystore.

    ```console
    keys generate -t ed25519 my-key
    ```
    This creates a new `ed25519` key named `my-key`. You can see your new key by running `keys list`. Don't forget to add the public key to your server's `~/.ssh/authorized_keys` file.

3.  **Connect to Your Server**

    Now you can connect to your server using the `ssh` command.

    ```console
    ssh user@my-server
    ```
    SSH Term will use the endpoint you configured to establish the connection.

### Connecting via a Jump Host

SSH Term supports connecting through one or more jump hosts using the `-J` or `--jump-hosts` flag. The connection to the first jump host is made via a configured WebSocket endpoint, while subsequent hops are standard SSH connections made through the established tunnel.

For this to work, you only need a configured endpoint for the *first* jump host.

1.  **Configure Endpoint for the Jump Host:**
    ```console
    ep add jump-server wss://ssh.example.com/jump-proxy
    ```
    Here, `jump-server` is the name of the endpoint that points to your first jump host.

2.  **Connect:**
    ```console
    ssh -J user@jump-server user@internal-host.example.com
    ```
    This command tells SSH Term to:
    a. Connect to `jump-server` using the configured WebSocket endpoint.
    b. From `jump-server`, establish a standard SSH connection to `internal-host.example.com`.

    The hostname `internal-host.example.com` does not need its own endpoint; it is resolved from the jump host.

    > **Note:** Because each hop establishes an independent SSH session with its own session ID, authenticating with a WebAuthn (`ecdsa-sk`) key requires a separate security key touch or passkey verification for each hop that uses the key (e.g., once for the jump host and once for the destination host).

### Graphical Command Panel

The command panel, which is on unless it is turned off with `set gui off` (or `"gui": false` in `config.json`), shows the keys, agent, endpoints, known hosts, and certificate authorities, with menus and dialogs to manage them, and a form to start `ssh` and `sftp` connections. Open it with the ☰ button next to the tab buttons, or with `ALT-C` at the `sshterm>` prompt, which also puts the cursor in the connect form. It appears over the terminal, and closes when you click ×, press Escape, or run a command.

The menus of the keys, known hosts, and certificate authorities can also copy their public keys to the clipboard. For a key with a certificate, they can copy the public key of the authority that signed it, e.g. the identity provider's, or a `cert-authority` line to add to `~/.ssh/authorized_keys` on a server, so that it accepts the certificates of that authority for the certificate's first principal, e.g. `cert-authority,principals="alice" ssh-ed25519 AAAA… https://idp.example.com/cert`.

![command panel](https://github.com/c2FmZQ/sshterm/blob/main/images/sshterm-gui.png "SSH Term with the command panel")

The panel doesn't replace the command line. Each action runs the equivalent CLI command, which is typed at the prompt as if you had typed it: it is shown in the terminal and added to the command history. When a command that the panel started needs more input, e.g. a passphrase, a confirmation, or whether to trust a host key, it asks in a dialog. The questions and answers are also shown in the terminal, except secrets. Commands that you type always ask in the terminal. The panel is disabled while a command or a session is running in the current tab.

#### File Manager

During an `sftp` session, the panel is a file manager. It opens when the panel started the session, and with the ☰ button or `ALT-C` at the `sftp>` prompt. It is next to the terminal, or below it on a narrow screen, so the terminal stays visible; drag the divider between them, or focus it and use the arrow keys, to resize it. Its width is saved in the database when the database is persisted (`db persist on`). It shows the current directory, with buttons to go up, home, or to any parent directory, and to create folders, upload, view, download, rename, change permissions, and delete. Double-click a folder, or press Enter, to open it; on a file, it runs `view`. The arrow keys move between the entries, Space selects them, Backspace goes up, F2 renames, and Delete deletes. Files dropped on it are uploaded to the current directory.

Like the rest of the panel, each action is an `sftp` command typed at the `sftp>` prompt, with absolute paths: e.g. Rename runs `mv -T -n`, which never replaces a file and never moves into a folder, and deleting a folder with its contents (`rm -R`) asks twice. Names from the server are untrusted: the characters that could change what the terminal or the page shows, e.g. control characters and bidi overrides, are shown escaped, and the name in quotes, like a Go string, e.g. `"a\u200bb"`. Entries whose names can't be shown or typed as is are marked, and can only be handled in the terminal. A directory shows at most 5000 entries.

### Keyboard Shortcuts

At the `sshterm>` prompt:

| Keys | Action |
| --- | --- |
| `CTRL-L` | `clear` |
| `CTRL-R` | `reload` |
| `ALT-H` | `help shortcuts` |
| `ALT-G` | `set gui toggle` |
| `ALT-C` | Open the command panel, in the connect form (also at the `sftp>` prompt, where it opens the file manager) |
| `ALT-P` | `db persist toggle` |
| `ALT-B` | `db restore` |
| `CTRL-ALT-B` | `db backup` |
| `CTRL-ALT-W` | `db wipe` |

In the tabs, also during SSH sessions:

| Keys | Action |
| --- | --- |
| `CTRL-SHIFT-ENTER` | Open a new tab |
| `CTRL-SHIFT-]` | Select the next tab |
| `CTRL-SHIFT-[` | Select the previous tab |

The terminal doesn't send these keys to the applications that run in the SSH sessions (`CTRL-SHIFT-ENTER` is sent as `ENTER`), so the tab shortcuts don't take any key away from them. The brackets are the keys to the right of `P`, wherever the keyboard layout puts `[` and `]`. If the shortcuts interfere with something else, turn them all off with `set shortcuts off`. To turn them off by default, set `"shortcuts": false` in `config.json`.

### Command Reference

Here is a list of all available commands. Most commands follow a `command <sub-command> [arguments]` pattern.

#### Connection Commands

*   `ssh [options] [user@]hostname [command]` - Starts an SSH connection.
    *   `-i, --identity <keyname>`: The key to use for authentication.
    *   `-J, --jump-hosts <jump-hosts>`: Connect by going through jump hosts.
    *   `-A, --forward-agent`: Forwards access to the local SSH agent.
    *   `-z, --zmodem`: Enable ZMODEM support for file transfers (`rz`/`sz`). Each transfer must be confirmed before it starts.
*   `sftp [options] [user@]hostname` - Starts an interactive SFTP session.
    *   `-i, --identity <keyname>`: The key to use for authentication.
    *   `-J, --jump-hosts <jump-hosts>`: Connect by going through jump hosts.

#### Key Management (`keys`)

*   `keys list` - Lists all keys.
*   `keys generate [options] <name>` - Generates a new key.
    *   `-t, --type <type>`: The type of key to generate (`ecdsa`, `ecdsa-sk`, `ed25519`, `mldsa44-ed25519`, `rsa`).
    *   `-b, --bits <bits>`: The key size in bits. `ecdsa`: 256, 384 (default), or 521. `ecdsa-sk`: 256 (default) or 384; not all authenticators support 384. `rsa`: 2048, 3072 (default), or 4096.
    *   `--idp <url>|none`: The URL of the identity provider to use, or `none`. The default is set with `set idp`.
    *   `-r, --resident`: Request a discoverable (resident) key on the security key. Only valid with `--type ecdsa-sk`.
*   `keys discover [options] [<name>]` - Imports a discoverable (resident) key from a security key. The key is touched twice: once to select the credential, once to recover its public key. If `<name>` is omitted, the name stored on the security key is offered as the default.
    *   `--idp <url>|none`: The URL of the identity provider to use, or `none`. The default is set with `set idp`.
*   `keys delete <name>` - Deletes a key.
*   `keys show <name>` - Shows a key's public part and certificate details.
*   `keys change-pass <name>` - Changes a key's passphrase.
*   `keys import <name>` - Imports a private key from a file. A key that the OpenSSH format can't hold, e.g. an ML-DSA key in a PKCS#8 file, is offered to be encrypted with a passphrase when it isn't already.
*   `keys export [--private] <name>` - Exports a key. With `--private`, exports the private key.
*   `keys import-cert <key-name>` - Imports a certificate for an existing key.

#### Endpoint Management (`ep`)

*   `ep list` - Lists all configured server endpoints.
*   `ep add [--hostname <hostname>] <name> <url>` - Adds a new server endpoint.
    *   `--hostname <hostname>`: The server's hostname. Host certificates must list it as a principal. Defaults to `<name>`.
*   `ep delete <name>` - Deletes a server endpoint.

#### SSH Agent Management (`agent`)

*   `agent list` - Lists keys in the SSH agent.
*   `agent add <key-name>` - Adds a key to the agent.
*   `agent remove [--all] [<name>]` - Removes a key (or all keys with `--all`) from the agent.
*   `agent lock` - Locks the agent with a passphrase.
*   `agent unlock` - Unlocks the agent.

#### Known Hosts Management (`hosts`)

*   `hosts list` - Lists all known hosts, and their keys.
*   `hosts delete <name>` - Deletes a known host, and all its keys.

A server can have several host keys, of different types. After you choose to trust one, SSH Term learns the others when it connects, if the server announces them like OpenSSH does (`hostkeys-00@openssh.com`) and proves that it owns them, and forgets the ones that the server doesn't have anymore. A message at the bottom of the terminal says when the keys change. This lets a server replace its keys, e.g. with post-quantum ones, without a warning. SSH Term doesn't learn keys when you trust the host key only once, when the server uses a certificate, or when the host is in `config.json`.

SSH Term asks for the types of the known keys first, starting with the strongest one, and warns that the host key changed when the server uses a key that isn't known. This can also happen when the server replaced only one of its keys, unless SSH Term had already learned the new one. If you choose to trust the new key, it replaces all the others.

#### Certificate Authority Management (`ca`)

*   `ca list` - Lists all certificate authorities.
*   `ca import <name> [hostname...]` - Imports a CA public key.
*   `ca delete <name>` - Deletes a certificate authority.
*   `ca add-hostname <name> <hostname>...` - Adds trusted hostnames to a CA.
*   `ca remove-hostname <name> <hostname>...` - Removes hostnames from a CA.

#### Database Management (`db`)

*   `db persist [on|off|toggle]` - Manages whether the database is persisted to local storage.
*   `db wipe` - Deletes everything from the database.
*   `db backup [--iter <n>]` - Creates an encrypted backup of the database (`--iter` sets the PBKDF2 iteration count, default `600000`).
*   `db restore` - Restores the database from a backup. Backups are at most 4 MiB.

#### SFTP Commands (for use within an `sftp` session)

*   `cd [dir]` - Changes the remote directory.
*   `pwd` - Shows the current remote directory.
*   `ls [-l] [path...]` - Lists remote files.
*   `get <remote-file>...` - Downloads one or more files.
*   `view <remote-file>` - Shows a file in a dialog: text, with its control characters and the invisible characters that change the direction of text shown visibly, or an image (PNG, JPEG, GIF, WebP) of at most 40 megapixels (fewer for some progressive JPEGs, which take more memory to decode), fitted to the dialog, or at its actual size when you click it. The images are decoded by Go code in a Web Worker, not by the browser. The file must be a regular file, or a link to one, of at most 32 MiB; only the first million characters of text are shown. The files that were viewed are kept in memory during the session, up to 100 MB per tab, and are shown again without being read again, unless their size or modification time changed.
*   `put` - Uploads one or more files.
*   `mkdir [-p] <directory>...` - Creates a remote directory.
*   `rm [-R] <path>...` - Removes a remote file or directory.
*   `rmdir <directory>...` - Removes a remote directory.
*   `mv [-T] [-n] <old> <new>` or `mv [-n] <path>... <directory>` - Renames a remote file or directory, or moves files into a directory. With `-T`, `<new>` is always the new name, never a directory to move into. With `-n`, an existing destination is never replaced.
*   `chmod <mode> <path>...` - Changes file permissions. The mode is octal, e.g. `chmod 2775 dir`, or symbolic, like chmod(1)'s but without umask, e.g. `chmod g+w,o-rwx file`. Like the server's `chmod`, it changes the target of a link.
*   `ln [-s] <target> <link>` - Creates a hard or symbolic link.
*   `help` or `?` - Shows available SFTP commands.
*   `exit` or `quit` - Exits the SFTP session.

#### Terminal and Application

*   `set gui [on|off|toggle]` - Shows or hides the graphical command panel (also `ALT-G`).
*   `set idp [<url>|none]` - Sets or shows the default identity provider of the new keys. Changing it doesn't change the existing keys.
*   `set jump-hosts [<jump-hosts>|none]` - Sets or shows the default jump hosts.
*   `set shortcuts [on|off|toggle]` - Turns the keyboard shortcuts on or off.
*   `set theme <light|dark|green>` - Sets the color theme.
*   `clear` - Clears the terminal screen.
*   `reload` - Reloads the application page.
*   `version [--build]` - Shows the application version (and Go build info with `--build`).
*   `help` - Shows a list of available commands.
*   `exit` - Exits the application.

## Contributing

Contributions are welcome! We appreciate help with bug fixes, feature development, and documentation.

### Development Setup

1.  **Clone the repository:**
    ```console
    git clone https://github.com/c2FmZQ/sshterm.git
    cd sshterm
    ```

### Code Structure

For a detailed explanation of the project's architecture and design, please see [DESIGN.md](DESIGN.md).

The codebase is organized into the following main directories:

*   `go/`: Contains all the Go source code for the SSH client and server. The client code is compiled into a WebAssembly (`.wasm`) module.
    *   `go/config/`: Defines the `config.json` schema shared between the client and `sshterm-server`.
    *   `go/internal/app/`: Defines all the application's commands (`ssh`, `keys`, `ep`, etc.).
    *   `go/internal/indexeddb/`: A Go wrapper for the browser's IndexedDB API for local storage.
    *   `go/internal/jsutil/`: Utilities for Go-to-JavaScript interoperability.
    *   `go/internal/terminal/`: A Go wrapper for the `xterm.js` terminal to handle I/O.
    *   `go/internal/termsafe/`: Sanitizes untrusted text from remote servers before printing to the terminal.
    *   `go/internal/shellwords/`: Handles shell-style command-line parsing.
    *   `go/internal/websocket/`: Implements a `net.Conn` interface over a browser WebSocket.
    *   `go/internal/zmodem/`: Implements ZMODEM file transfer protocol support.
    *   `go/internal/tests/`: Contains internal end-to-end tests for the Go application, which are also compiled to WASM and run in a browser.
    *   `go/internal/testserver/`: A backend server used for running the internal Go tests, providing a mock SSH server and other endpoints.
    *   `go/sshterm-server/`: A lightweight standalone HTTP/HTTPS and WebSocket proxy server (with a built-in SSH jump host) with the `docroot/` assets embedded.
*   `docroot/`: The web root for the application. It contains the main `index.html`, the compiled `ssh.wasm` binary, and the necessary JavaScript and CSS assets. This is the directory you would serve to users.
*   `xterm/`: Contains the `xterm.js` frontend component and its dependencies, which provides the terminal UI.
*   `tests/`: Contains scripts and Docker configurations for running the end-to-end browser tests, and the OpenSSH interoperability tests.
*   `build.sh`: The main build script that compiles the Go client into WASM, places assets into `docroot/`, and builds the `sshterm-server` binary.

2.  **Run the tests:**
    You can run the test suite to verify your changes.

    *   **Headless Mode (Requires Docker):** To run the tests in a headless browser, Docker is required. The test environment is containerized to ensure consistency.
        ```console
        ./tests/run-headless-tests.sh
        ```

    *   **Interactive Mode (Requires Docker):** To run the tests in your own browser for debugging, start the test server. The test server runs in a Docker container.
        ```console
        ./tests/run-test-server.sh
        ```
        Then, open `http://<hostname>:8443/tests.html` in your browser.

    [Watch the video](https://www.youtube.com/watch?v=wwoTMb_pqw8)

    *   **OpenSSH interoperability tests:** To test with the programs of a real OpenSSH release (`sshd`, `ssh`, `ssh-keygen`, `ssh-add`, and `sftp-server`), use this script. It needs a C compiler, `make`, and the OpenSSL headers. It downloads and builds OpenSSH in `cache/` the first time. Nothing is installed.
        ```console
        ./tests/run-openssh-interop-tests.sh
        ```

3.  **Update the screenshots:**
    The screenshots in this README, in `images/`, are taken in a headless browser with the current code. Docker is required.
    ```console
    ./scripts/update-screenshots.sh
    ```

### Submitting Changes

We follow a standard GitHub pull request workflow.

1.  **Fork** the repository on GitHub.
2.  **Create a new branch** for your changes.
3.  **Make your changes** and commit them with a clear message.
4.  **Push** your branch to your fork.
5.  **Open a pull request** against the `main` branch of the original repository.

#### Tests and Documentation

*   **Tests**: Please ensure that your changes are covered by new or existing tests. You can run the test suite locally using the instructions in the "Development Setup" section. All pull requests must pass the automated CI checks.
*   **Documentation**: If you introduce a new command, option, or user-facing feature, please update the relevant sections of this `README.md` file.
