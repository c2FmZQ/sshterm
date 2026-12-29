# WebAuthn Signatures and ECDSA P-384 Security Keys in `golang.org/x/crypto/ssh`

## Background: OpenSSH Specification

OpenSSH defines FIDO2/U2F security key support in [`PROTOCOL.u2f`](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f?annotate=HEAD) and certificate formats in [`PROTOCOL.certkeys`](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.certkeys?annotate=HEAD).

For ECDSA P-256 and P-384 security keys, OpenSSH uses the following wire identifiers:

| Role | Wire Identifier | Curve | Public Key / Cert Format? | Signature / Auth Algorithm? |
| :--- | :--- | :---: | :---: | :---: |
| **Plain Public Key** | `sk-ecdsa-sha2-nistp256@openssh.com` | P-256 | Yes | Yes (CTAP2/U2F) |
| **Plain Public Key** | `sk-ecdsa-sha2-nistp384@openssh.com` | P-384 | Yes | Yes (CTAP2/U2F) |
| **Certificate** | `sk-ecdsa-sha2-nistp256-cert-v01@openssh.com` | P-256 | Yes | Yes (CTAP2/U2F) |
| **Certificate** | `sk-ecdsa-sha2-nistp384-cert-v01@openssh.com` | P-384 | Yes | Yes (CTAP2/U2F) |
| **WebAuthn Signature** | `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` | P-256 | No | Yes (WebAuthn) |
| **WebAuthn Signature** | `webauthn-sk-ecdsa-sha2-nistp384@openssh.com` | P-384 | No | Yes (WebAuthn) |
| **WebAuthn Cert Auth Algorithm** | `webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com` | P-256 | No | Auth algorithm only (not a signature format) |
| **WebAuthn Cert Auth Algorithm** | `webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com` | P-384 | No | Auth algorithm only (not a signature format) |

Key protocol properties:

1. **`webauthn-sk-ecdsa-sha2-nistp{256,384}@openssh.com` are public key / signature algorithms, not public key formats**, analogous to how `rsa-sha2-256` and `rsa-sha2-512` are signature algorithms for `ssh-rsa` keys.
2. **Public keys and certificates always use `sk-ecdsa-sha2-nistp{256,384}@openssh.com` and `sk-ecdsa-sha2-nistp{256,384}-cert-v01@openssh.com`**. The `webauthn-sk-ecdsa-sha2-nistp{256,384}-cert-v01@openssh.com` names are only public key authentication algorithms (like `rsa-sha2-256-cert-v01@openssh.com`), not certificate formats or signature formats: they select the corresponding WebAuthn signature algorithm for an SK ECDSA certificate.
3. **Both signature formats are valid for `sk-ecdsa-sha2-nistp{256,384}@openssh.com` keys and certificates** (matching the key's curve):
   - Standard CTAP2/U2F signature (`sk-ecdsa-sha2-nistp{256,384}@openssh.com`):
     ```text
     string    "sk-ecdsa-sha2-nistp256@openssh.com" (or nistp384)
     string    ecdsa_signature (mpint r, mpint s)
     byte      flags
     uint32    counter
     ```
     where the ECDSA signature is computed over:
     $$H\big(\text{SHA-256}(\text{application}) \parallel \text{flags} \parallel \text{counter} \parallel \text{SHA-256}(\text{message})\big)$$
   - Browser WebAuthn signature (`webauthn-sk-ecdsa-sha2-nistp{256,384}@openssh.com`):
     ```text
     string    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com" (or nistp384)
     string    ecdsa_signature (mpint r, mpint s)
     byte      flags
     uint32    counter
     string    origin
     string    clientData
     string    extensions
     ```
     where `clientData` is the WebAuthn `clientDataJSON` string beginning with `{"type":"webauthn.get","challenge":"<base64url(message)>","origin":"<origin>"`, and the ECDSA signature is computed over:
     $$H\big(\text{SHA-256}(\text{application}) \parallel \text{flags} \parallel \text{counter} \parallel \text{extensions} \parallel \text{SHA-256}(\text{clientData})\big)$$
   - Per FIDO2/CTAP2, the application and message/`clientData` digests are **always SHA-256** regardless of curve. Only the outer hash $H$ signed with ECDSA depends on the curve: **SHA-256** for P-256 and **SHA-384** for P-384.

---

## Upstream Limitations in `golang.org/x/crypto/ssh`

Upstream `golang.org/x/crypto/ssh` (prior to golang/go#69999) defines `KeyAlgoSKECDSA256 = "sk-ecdsa-sha2-nistp256@openssh.com"` and `CertAlgoSKECDSA256v01 = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"`, but has no support for `sk-ecdsa-sha2-nistp384@openssh.com` or `webauthn-sk-ecdsa-sha2-nistp{256,384}@openssh.com`:

1. **`ssh/certs.go` (`parseSignatureBody`)**: Only preserves `sig.Rest` for `KeyAlgoSKECDSA256`, `CertAlgoSKECDSA256v01`, `KeyAlgoSKED25519`, and `CertAlgoSKED25519v01`. WebAuthn and P-384 SK signatures fail parsing with trailing-bytes errors.
2. **`ssh/keys.go` (`parseSKECDSA` & `(*skECDSAPublicKey).Verify`)**: Only parses `nistp256`, rejects any signature whose `Format` is not `k.Type()`, and only implements the non-WebAuthn CTAP2 digest.
3. **`ssh/common.go` & `ssh/server.go`**: `supportedPubKeyAuthAlgos`, `defaultPubKeyAuthAlgos`, `hashFunc`, `keyFormatForAlgorithm`, `certKeyAlgoNames`, `isAlgoCompatible`, and `serverAuthenticate` reject P-384 SK keys/certs and WebAuthn signature/cert algorithms.

---

## Pending `golang.org/x/crypto/ssh` Change (golang/go#69999)

`go/go.mod` currently replaces `golang.org/x/crypto` with a fork containing the pending change for golang/go#69999 until it lands in a tagged `golang.org/x/crypto` release. The change makes the following additions:

### 1. Exported Constants (`ssh/keys.go` & `ssh/certs.go`)

```go
// ssh/keys.go
const (
	KeyAlgoSKECDSA384          = "sk-ecdsa-sha2-nistp384@openssh.com"
	KeyAlgoWebAuthnSKECDSA256  = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
	KeyAlgoWebAuthnSKECDSA384  = "webauthn-sk-ecdsa-sha2-nistp384@openssh.com"
)

// ssh/certs.go
const (
	CertAlgoSKECDSA384v01         = "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"
	CertAlgoWebAuthnSKECDSA256v01 = "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
	CertAlgoWebAuthnSKECDSA384v01 = "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"
)
```

`KeyAlgoWebAuthnSKECDSA*` matches the naming convention of `KeyAlgoRSASHA256` and `KeyAlgoRSASHA512` (public key algorithms that are not public key formats; the `SigAlgo*` names are deprecated). `CertAlgoWebAuthnSKECDSA*v01` similarly matches `CertAlgoRSASHA256v01` / `CertAlgoRSASHA512v01`.

### 2. Algorithm Registration (`ssh/common.go`, `ssh/certs.go`, `ssh/agent/client.go`, `ssh/client.go`)

- Add `KeyAlgoWebAuthnSKECDSA256`, `KeyAlgoSKECDSA384`, and `KeyAlgoWebAuthnSKECDSA384` to `supportedPubKeyAuthAlgos`, `defaultPubKeyAuthAlgos`, and `hashFunc` (`SHA256` for P-256, `SHA384` for P-384).
- Map all new key/cert algorithms to their underlying key/cert formats in `keyFormatForAlgorithm` and to their underlying signature algorithms in `certKeyAlgoNames` (both `ssh/certs.go` and `ssh/agent/client.go`).
- Deliberately **do not** add the WebAuthn algorithms to `algorithmsForKeyFormat`, since `golang.org/x/crypto/ssh` only verifies WebAuthn signatures and never produces them (so generic `AlgorithmSigner`s and host keys must not be assumed to support them). `NewClientConn` also filters out WebAuthn algorithms from `ClientConfig.HostKeyAlgorithms`.

### 3. Signature Unmarshaling (`ssh/certs.go`)

`parseSignatureBody` preserves `sig.Rest` for:

```go
	switch out.Format {
	case KeyAlgoSKECDSA256, KeyAlgoWebAuthnSKECDSA256, CertAlgoSKECDSA256v01, CertAlgoWebAuthnSKECDSA256v01,
		KeyAlgoSKECDSA384, KeyAlgoWebAuthnSKECDSA384, CertAlgoSKECDSA384v01, CertAlgoWebAuthnSKECDSA384v01,
		KeyAlgoSKED25519, CertAlgoSKED25519v01:
		out.Rest = in
		return out, nil, ok
	}
```

### 4. Server Public Key Auth Checks (`ssh/server.go`)

- `serverAuthenticate` checks `keyFormatForAlgorithm(algo) != pubKey.Type()` instead of `algorithmsForKeyFormat(pubKey.Type())`, allowing `KeyAlgoWebAuthnSKECDSA*` with plain SK keys and `CertAlgoWebAuthnSKECDSA*v01` with SK certificates.
- `isAlgoCompatible(algo, sigFormat)` checks `keyFormat := keyFormatForAlgorithm(underlyingAlgo(algo))` against `keyFormatForAlgorithm(sigFormat)` (without stripping certificate types from `sigFormat`, so certificate algorithms are not accepted as signature formats).

### 5. Key Parsing & Signature Verification (`ssh/keys.go`)

- `parsePubKey` and `parseSKECDSA` support both `KeyAlgoSKECDSA256` (`nistp256`) and `KeyAlgoSKECDSA384` (`nistp384`), as well as `CertAlgoSKECDSA384v01`.
- `(*skECDSAPublicKey).Verify`:
  - Checks `keyFormatForAlgorithm(sig.Format) == k.Type()` so the signature format matches the key's curve.
  - Parses `skFields` for `KeyAlgoSKECDSA{256,384}` or `webAuthnSKFields` for `KeyAlgoWebAuthnSKECDSA{256,384}`.
  - Enforces `flagUserPresence` unless `no-touch-required` is set.
  - Computes SHA-256 for both `k.application` and the message/`clientData`, and verifies the ECDSA signature over the authenticator data using `hashFunc(sig.Format)` (SHA-256 for P-256, SHA-384 for P-384).
- `verifyWebAuthnClientData` performs the same checks as OpenSSH's `webauthn_check_prepare_hash`:
  1. `(flags & 0x40) == 0` (the `AT` / AttestedCredentialData flag must not be set in an assertion).
  2. `((flags & 0x80) != 0) == (len(extensions) != 0)` (the `ED` / ExtensionData flag must match whether `extensions` is non-empty).
  3. `origin` contains no `"` or NUL (`\x00`) bytes.
  4. `clientData` starts with `{"type":"webauthn.get","challenge":"<base64url(data)>","origin":"<origin>"`.

---

## How `sshterm` Uses This

- **Browser client** (`github.com/c2FmZQ/webauthn/ssh`, used by `go/internal/app/keys.go`):
  - Generates and discovers both P-256 (`sk-ecdsa-sha2-nistp256@openssh.com`) and P-384 (`sk-ecdsa-sha2-nistp384@openssh.com`) `ecdsa-sk` keys.
  - Uses `sk-ecdsa-sha2-nistp{256,384}@openssh.com` as `PublicKey.Type()` and `webauthn-sk-ecdsa-sha2-nistp{256,384}@openssh.com` as `Signature.Format`.
  - Supports certificate issuance/import (`sk-ecdsa-sha2-nistp{256,384}-cert-v01@openssh.com`), SSH agent forwarding, and authentication to OpenSSH `sshd` and `sshterm-server`.
- **Jump host** (`go/sshterm-server/internal/jumphost.go`):
  - Lists `ssh.KeyAlgoSKECDSA256`, `ssh.KeyAlgoSKECDSA384`, `ssh.KeyAlgoWebAuthnSKECDSA256`, and `ssh.KeyAlgoWebAuthnSKECDSA384` in `jumpPubKeyAuthAlgorithms`, verifying both native CTAP2/U2F and browser WebAuthn signatures for P-256 and P-384 security keys and certificates.
