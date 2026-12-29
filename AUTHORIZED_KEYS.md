# `sshterm-server` Jump Host `authorized_keys` Guide

When `sshterm-server` is started with `--authorized-keys <file>`, it enables a built-in SSH jump host exposed over WebSocket at `/_ws/sshterm-server` (and optionally directly over TCP when `--jump-addr <ip:port>` is set), adds the `<hostname>-wss` endpoint (or `sshterm-server` as fallback) and its host public key to `/config.json`, and sets `"jumpHosts"` in `/config.json` accordingly (unless `jumpHosts` is already set in a base `--config` file). The endpoint name `sshterm-server` is reserved when `--authorized-keys` is set.

This document explains how `sshterm-server` evaluates `authorized_keys` and provides practical examples for configuring access control by key, certificate, and destination.

---

## Context & Design Model

1. **Forwarding-Only (`direct-tcpip` Only)**
   The built-in jump host does not allocate PTYs, run shells or commands, or serve SFTP. It only accepts SSH `direct-tcpip` channel requests (`ssh -J <jump-host> ...` or default `jumpHosts`, up to 32 concurrent channels per SSH connection) to tunnel SSH connections to downstream target hosts.

2. **Default-Deny Destination Policy (`permitopen` Required)**
   Every active line in `authorized_keys` must explicitly declare which `host[:port]` destinations it may reach via `permitopen="..."`. Any line without an effective `permitopen` grants access to **no destinations** and is skipped during authentication (if a key or certificate matches only such lines, SSH authentication to the jump host fails).

3. **SSH Username Is Ignored on the Jump Host**
   When a user runs `ssh root@db.prod.internal` in `sshterm` using the default jump host, the SSH connection to the jump host uses `root` as the SSH transport username (`c.User()`). Meanwhile, SSH Certificate Authorities (such as [`tlsproxy`](https://github.com/c2FmZQ/tlsproxy)) issue user certificates whose principals are user identities—typically email addresses like `alice@example.com`, optionally with group principals like `group:ssh-users` (see [example 4](#4-group-principals-with-tlsproxy-groupprincipals)).
   Because `authorized_keys` on `sshterm-server` is a single global access-control file rather than a per-OS-user `~/.ssh/authorized_keys` file:
   - The SSH login username on the jump host is ignored.
   - Public keys are matched directly against non-CA lines in `authorized_keys`.
   - User certificates are matched against `cert-authority` lines by CA key **and** by matching the certificate's `ValidPrincipals` against the mandatory `principals="..."` option on the line.

4. **Additive Multi-Rule Matching**
   If a user's public key or certificate matches multiple lines in `authorized_keys`, the user is granted the **union** of all `permitopen` rules from every matching line. This lets you layer role-based or group-based access rules cleanly across multiple lines.

5. **Destination Matching and DNS Resolution for IP/CIDR Rules**
   `permitopen` rules are evaluated against the destination requested by the client as follows:
   - Hostname and hostname-wildcard rules (e.g., `db.internal:22`, `*.dev.example.com:22`) match requested hostnames (case-insensitively), and `sshterm-server` dials the matched hostname.
   - IP address and CIDR rules (e.g., `10.0.0.0/8:22`, `[2001:db8::/32]:22`) match requested IP literals directly. If the client requests a hostname that does not match any hostname rule, `sshterm-server` resolves the hostname to IP address(es) and checks them against any IP/CIDR rules for that port; if a resolved IP matches, `sshterm-server` connects directly to that matched IP address (not the hostname).
   - The universal wildcard `*` (e.g., `*:22`, `*:*`) matches both hostnames and IP addresses.

6. **Strict Validation and Automatic Reloading**
   `sshterm-server` loads and validates the entire `authorized_keys` file at startup. Any syntax error, unknown option, unsupported key type (`ssh-dss` or an SSH certificate used directly in place of a public/CA key), `cert-authority` without `principals`, or invalid `permitopen` pattern during the initial load causes `sshterm-server` to fail startup immediately with an error message identifying the line number. When the `authorized_keys` file changes on disk, `sshterm-server` opportunistically reloads it on the next jump-host connection. Reloads fail closed: a line that no longer parses is logged and ignored while the remaining valid lines take effect, so removing a key always revokes it even if another line has an error. If the file cannot be read (for example, it was deleted), all jump-host access is denied until it becomes readable again.

---

## Supported Options Reference

All option values (`principals="..."`, `permitopen="..."`) must be enclosed in double quotes (`"`). Inside double quotes, only `\"` and `\\` are valid escape sequences. Unknown options cause `sshterm-server` to fail startup with an error.

| Option | Syntax | Description |
| :--- | :--- | :--- |
| `permitopen` | `permitopen="<spec>[,<spec>...]"` | Grants forwarding access to one or more `host[:port]` destinations. May be specified multiple times on a line or comma-separated inside quotes. |
| `cert-authority` | `cert-authority` | Marks the key on the line as an SSH Certificate Authority (CA) public key used to verify SSH user certificates. Requires `principals="..."`. |
| `principals` | `principals="<pat>[,<pat>...]"` | Required with `cert-authority`. Comma-separated list of principal patterns (supports `*`, `?`, and `[...]` globs via Go's `path.Match`) matched against the certificate's `ValidPrincipals`. |

> **OpenSSH Compatibility / No-Op Options:**
> For compatibility with existing OpenSSH `authorized_keys` entries, `sshterm-server` also parses `port-forwarding`, `no-port-forwarding`, `restrict`, and `permitopen="none"` left-to-right on a line:
> - `port-forwarding` is a no-op (unless re-enabling forwarding after an earlier `restrict` or `no-port-forwarding` on the same line).
> - `restrict` clears any earlier `permitopen` entries on the same line and marks port forwarding as disabled (until a subsequent `port-forwarding` option appears on the same line).
> - `no-port-forwarding` (without a subsequent `port-forwarding` on the same line), or a standalone `permitopen="none"` (without a subsequent `permitopen="..."` on the same line), clears the line's `permitopen` list so the line grants no destinations.

### `permitopen` Target Formats

| Format | Example | Port Behavior | Matches |
| :--- | :--- | :--- | :--- |
| Exact hostname | `permitopen="bastion.example.com:22"` | Explicit port `22` | `bastion.example.com` port `22` |
| Hostname (default port) | `permitopen="bastion.example.com"` | Defaults to `22` | `bastion.example.com` port `22` |
| Hostname wildcard | `permitopen="*.dev.example.com:2222"` | Explicit port `2222` | Any hostname matching `*.dev.example.com` on port `2222` (`*` also matches across `.`) |
| Hostname with any port | `permitopen="app-?.staging.internal:*"` | Any port (`1`–`65535`) | `app-1.staging.internal`, `app-a.staging.internal`, etc. on any port |
| Any host on port 22 | `permitopen="*:22"` or `permitopen="*"` | Port `22` | Any hostname, IPv4, or IPv6 address on port `22` |
| Any host, any port | `permitopen="*:*"` | Any port (`1`–`65535`) | Any hostname, IPv4, or IPv6 address on any port |
| IPv4 address | `permitopen="192.168.1.10:22"` or `permitopen="192.168.1.10"` | Port `22` | `192.168.1.10` (or a hostname resolving to it) on port `22` |
| IPv4 CIDR | `permitopen="10.0.0.0/8:22"` or `permitopen="10.0.0.0/8"` | Port `22` | Any IPv4 in `10.0.0.0/8` (or a hostname resolving into it) on port `22` |
| IPv6 address | `permitopen="[2001:db8::1]:2222"`, `permitopen="[2001:db8::1]"`, or `permitopen="2001:db8::1"` | `2222` / default `22` | `2001:db8::1` (or a hostname resolving to it) |
| IPv6 CIDR | `permitopen="[2001:db8::/32]:*"`, `permitopen="[2001:db8::/32]"`, or `permitopen="2001:db8::/32"` | Any port / default `22` | Any IPv6 in `2001:db8::/32` (or a hostname resolving into it) |

> **Notes on Hostnames, Wildcards, and Certificates:**
> - **No IP Wildcards:** IP wildcard patterns such as `10.0.0.*:22` are rejected at startup. Always use CIDR notation (e.g., `10.0.0.0/24:22`) for IP address ranges.
> - **Hostname Rules:** Hostname labels may contain `a-z`, `0-9`, `-`, and `_` (plus `*` and `?` wildcards in patterns), and the top-level label must begin with an ASCII letter (or `*`/`?` wildcard in patterns). Brackets `[...]` are only valid around IPv6 addresses and IPv6 CIDRs.
> - **User Certificate Validation:** Certificates must be SSH user certificates (`ssh.UserCert`) within their `ValidAfter`/`ValidBefore` window, signed with a supported algorithm (`ssh-ed25519`, `ecdsa-sha2-*`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-mldsa44-ed25519`, or `ssh-mldsa-{44,65,87}`; `ssh-dss` and SHA-1 `ssh-rsa` are rejected).
>   - **Critical Options:** `source-address` is verified against the client's IP address—either the direct TCP peer of `sshterm-server`, the client IP extracted from the `X-Forwarded-For` header when a WebSocket connection arrives from a proxy configured via `--trusted-proxies`, or the client IP from the HAProxy PROXY protocol header for `--jump-addr` TCP connections when `--jump-proxy-protocol` is configured. If a trusted proxy omits `X-Forwarded-For` (or sends a malformed one), or a PROXY protocol header is `LOCAL` or `UNKNOWN`, the client IP is unknown and `source-address` never matches; the proxy's own address is never used instead. Any other critical option (such as `force-command`) is rejected.
>   - **Extensions:** User certificates must include the `permit-port-forwarding` extension (included by default in both OpenSSH `ssh-keygen` and `tlsproxy` user certificates).
> - **Security Keys (`sk-ecdsa-sha2-nistp256@openssh.com` / `sk-ecdsa-sha2-nistp384@openssh.com` / `sk-ssh-ed25519@openssh.com`):** Native FIDO2/CTAP2 signatures (`sk-ecdsa-sha2-nistp256@openssh.com`, `sk-ecdsa-sha2-nistp384@openssh.com`, and `sk-ssh-ed25519@openssh.com`) are supported, as well as browser-generated WebAuthn (`ecdsa-sk`) signatures, which use `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` or `webauthn-sk-ecdsa-sha2-nistp384@openssh.com` (see [WEBAUTHN-GO.md](WEBAUTHN-GO.md)). Note that because the jump host and the downstream target each establish their own SSH session, using a WebAuthn key for both hops requires authenticating with the security key or passkey twice per connection (once for the jump host and once for the target host).

---

## Examples

### 1. Individual User Public Keys with Specific Hosts and Ports

You can authorize individual SSH public keys (`ssh-ed25519`, `ecdsa-sha2-*`, `sk-ecdsa-sha2-nistp{256,384}@openssh.com`, `sk-ssh-ed25519@openssh.com`, `ssh-mldsa44-ed25519`, `ssh-mldsa-{44,65,87}`, `ssh-rsa` with SHA-2 signatures) and restrict each key to specific hosts and ports.

Multiple destinations can be specified either by repeating `permitopen="..."` or by separating targets with commas inside a single `permitopen="..."` option:

```text
# Alice's key: can connect to host1.example.com (default port 22) and host2.example.com on port 2222
permitopen="host1.example.com",permitopen="host2.example.com:2222" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB alice@laptop

# Bob's key: equivalent comma-separated syntax inside a single permitopen option
permitopen="web.internal.example.com:22,db.internal.example.com:2222" ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU= bob@workstation
```

---

### 2. IPv4 and IPv6 Addresses and CIDR Subnets

You can restrict access by IP address or CIDR subnet—matching both literal IP targets (e.g., `ssh admin@10.10.1.50` or `ssh admin@[2001:db8::dead:beef]`) and hostnames that resolve into those subnets. Both unbracketed (`2001:db8::1`, `2001:db8::/32`) and bracketed (`[2001:db8::1]`, `[2001:db8::/32]`) IPv6 forms without a port default to port `22`; use brackets (`[ipv6]:port` or `[ipv6/prefix]:port`) when specifying an explicit port or port wildcard `*`:

```text
# Allow port 22 across the 10.0.0.0/8 private network and any port on 192.168.50.10
permitopen="10.0.0.0/8:22,192.168.50.10:*" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC netadmin@ops

# IPv6 examples:
# - [2001:db8:1::/48]:2222 allows port 2222 across the 2001:db8:1::/48 subnet
# - 2001:db8:2::/48 (unbracketed) defaults to port 22
# - [::1]:* allows any port on IPv6 loopback
# - 2001:db8::10 (unbracketed) allows port 22 on a single IPv6 host
permitopen="[2001:db8:1::/48]:2222,2001:db8:2::/48,[::1]:*,2001:db8::10" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD ipv6-admin@ops
```

---

### 3. SSH Certificate Authority (`cert-authority`) with `tlsproxy` Email Principals

When using an SSH CA (such as `tlsproxy`) that issues user certificates with the user's email address as principal, use `cert-authority` together with `principals="..."`.

Because `sshterm-server` evaluates all matching rules additively, you can reuse the **same CA key across multiple lines** to define tiered access by user or domain:

```text
# Tier 1: All @example.com users can reach *.dev.internal on port 22
cert-authority,principals="*@example.com",permitopen="*.dev.internal:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca

# Tier 2: Members of the QA team can also reach *.staging.internal on port 22 or 2222
cert-authority,principals="*@qa.example.com,qa-*@example.com",permitopen="*.staging.internal:22,*.staging.internal:2222" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca

# Tier 3: Named SREs can reach *.prod.internal on port 22 and the 10.20.0.0/16 prod subnet
cert-authority,principals="alice@example.com,sre-oncall@example.com",permitopen="*.prod.internal:22,10.20.0.0/16:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca

# Tier 4: Break-glass administrator can reach any host and port
cert-authority,principals="breakglass-admin@example.com",permitopen="*:*" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca
```

In this configuration:
- `bob@example.com` matches **Tier 1** only (`*.dev.internal:22`).
- `qa-lead@example.com` matches **Tier 1** and **Tier 2** (`*.dev.internal:22`, `*.staging.internal:22`, `*.staging.internal:2222`).
- `alice@example.com` matches **Tier 1** and **Tier 3** (`*.dev.internal:22`, `*.prod.internal:22`, `10.20.0.0/16:22`).
- `contractor@external.org` matches no rules and is rejected during SSH authentication.

---

### 4. Group Principals with `tlsproxy` `groupPrincipals`

Instead of listing individual email addresses or relying on naming conventions like `qa-*@example.com`, you can grant access by group. When a `tlsproxy` SSH CA is configured with [`groupPrincipals`](https://github.com/c2FmZQ/tlsproxy/tree/main/examples/ssh#group-principals), users who are members of the listed groups get the group names, with the `group:` prefix, as extra principals in their certificates. For example, with this `tlsproxy` configuration:

```yaml
groups:
- name: sre
  members:
  - email: alice@example.com
  - email: carol@example.com
- name: qa
  members:
  - email: dave@example.com

sshCertificateAuthorities:
- name: "ACME EXAMPLE SSH CA"
  keyType: ed25519
  publicKeyEndpoint: https://ssh.example.com/ca
  certificateEndpoint: https://ssh.example.com/cert
  maximumCertificateLifetime: 24h
  groupPrincipals:
  - sre
  - qa
```

Alice's certificate has the principals `alice@example.com` and `group:sre`, and Dave's certificate has the principals `dave@example.com` and `group:qa`. Use the group principals in `principals="..."`:

```text
# Members of the qa group can reach *.staging.internal on port 22
cert-authority,principals="group:qa",permitopen="*.staging.internal:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca

# Members of the sre group can reach *.prod.internal on port 22 and the 10.20.0.0/16 prod subnet
cert-authority,principals="group:sre",permitopen="*.prod.internal:22,10.20.0.0/16:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE tlsproxy-user-ca
```

Things to keep in mind:
- Email patterns like `*@example.com` never match group principals, since group principals don't contain `@`. A bare `*`, or a pattern like `group:*`, matches them.
- Group membership is checked by `tlsproxy` when the certificate is issued. `sshterm-server` only sees the principals in the certificate, so a user who is removed from a group keeps access until their certificate expires. Use `maximumCertificateLifetime` to limit how long that can be. Removing or changing the `authorized_keys` line takes effect for the whole group on the next jump-host connection.
- `sshterm-server` logs certificate connections with the certificate's key ID (`cert:<email>` for `tlsproxy` certificates), so connections are still attributed to individual users.

---

### 5. Complete Production Example

Below is a complete `authorized_keys` file combining a corporate `tlsproxy` CA, a partner CA, and static emergency/automation keys:

```text
# =============================================================================
# Corporate User CA (issued by tlsproxy with user email addresses and
# groupPrincipals group:<name> principals)
# =============================================================================

# All corporate engineers: access to development hosts on port 22
cert-authority,principals="*@corp.example.com",permitopen="*.dev.corp.example.com:22,dev-bastion.corp.example.com:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE corp-ca

# Database administrators (dba group) and Alice: access to production and staging database clusters
cert-authority,principals="group:dba,alice@corp.example.com",permitopen="db-*.prod.corp.example.com:22,db-*.staging.corp.example.com:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE corp-ca

# Network & Infrastructure SREs: access to all prod hosts and private IPv4/IPv6 subnets
cert-authority,principals="sre-*@corp.example.com,alice@corp.example.com",permitopen="*.prod.corp.example.com:22,10.0.0.0/8:22,172.16.0.0/12:22,[2001:db8:cafe::/48]:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE corp-ca

# =============================================================================
# Vendor / Partner CA (restricted to a dedicated sandbox environment)
# =============================================================================

cert-authority,principals="*@partner.example.org",permitopen="sandbox-?.partner.corp.example.com:2222" ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU= partner-ca

# =============================================================================
# Static Public Keys (Emergency & Automation)
# =============================================================================

# Emergency on-call hardware key (FIDO2/CTAP2): unrestricted destination access
permitopen="*:*" sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUAAAAEc3NoOg== oncall-yubikey

# CI/CD deployment key: restricted to staging web servers on port 22
permitopen="web-*.staging.corp.example.com:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUF cicd-deploy
```

### Starting `sshterm-server` with This File

```bash
./sshterm-server \
  --addr 127.0.0.1:8080 \
  --authorized-keys /etc/sshterm/authorized_keys \
  --host-key /etc/sshterm/jump_host_ed25519_key
```

`--host-key` can be repeated, e.g. to add a post-quantum host key.
