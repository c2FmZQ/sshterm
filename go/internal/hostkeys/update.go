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
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/ssh"
)

// The global requests that let a client learn the host keys of a server that it
// already trusts. See PROTOCOL in the OpenSSH source, section 2.5.
const (
	// AnnounceRequest is sent by the server after the authentication, with
	// all its host keys. It wants no reply.
	AnnounceRequest = "hostkeys-00@openssh.com"
	// ProveRequest is sent by the client, with the announced keys that it
	// doesn't know. The server replies with a signature by each one.
	ProveRequest = "hostkeys-prove-00@openssh.com"
)

// maxKeys is the maximum number of host keys that a client accepts from a
// server.
const maxKeys = 32

// Conn is the part of ssh.Conn that Update uses.
type Conn interface {
	SessionID() []byte
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
}

func marshalStrings(items [][]byte) []byte {
	var out []byte
	for _, b := range items {
		out = append(out, ssh.Marshal(struct{ B []byte }{b})...)
	}
	return out
}

func parseStrings(in []byte, limit int) ([][]byte, error) {
	var out [][]byte
	for len(in) > 0 {
		if len(out) == limit {
			return nil, fmt.Errorf("more than %d items", limit)
		}
		var item struct {
			B    []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(in, &item); err != nil {
			return nil, err
		}
		out = append(out, item.B)
		in = item.Rest
	}
	return out, nil
}

// proofData returns what the server signs with a host key to prove that it owns
// it, on the connection with this session ID.
func proofData(sessionID, key []byte) []byte {
	return marshalStrings([][]byte{[]byte(ProveRequest), sessionID, key})
}

// Announcement returns the payload of an AnnounceRequest for the public keys of
// signers.
func Announcement(signers []ssh.Signer) []byte {
	keys := make([][]byte, 0, len(signers))
	for _, s := range signers {
		keys = append(keys, s.PublicKey().Marshal())
	}
	return marshalStrings(keys)
}

// Prove returns the reply to a ProveRequest: a signature by each of the keys
// listed in payload, which must be public keys of signers. sessionID is the
// connection's, and hostKeyAlgo is its negotiated host key algorithm.
func Prove(rand io.Reader, sessionID []byte, hostKeyAlgo string, signers []ssh.Signer, payload []byte) ([]byte, error) {
	keys, err := parseStrings(payload, len(signers))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no keys")
	}
	sigs := make([][]byte, 0, len(keys))
	for i, key := range keys {
		n := slices.IndexFunc(signers, func(s ssh.Signer) bool { return bytes.Equal(s.PublicKey().Marshal(), key) })
		if n < 0 {
			return nil, errors.New("not a host key of this server")
		}
		if slices.ContainsFunc(keys[:i], func(k []byte) bool { return bytes.Equal(k, key) }) {
			return nil, errors.New("duplicate key")
		}
		sig, err := signProof(rand, signers[n], hostKeyAlgo, proofData(sessionID, key))
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, ssh.Marshal(sig))
	}
	return marshalStrings(sigs), nil
}

func signProof(rand io.Reader, signer ssh.Signer, hostKeyAlgo string, data []byte) (*ssh.Signature, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoRSA {
		return signer.Sign(rand, data)
	}
	// Sign would use SHA-1. When the connection uses an RSA key, OpenSSH wants
	// the same algorithm in the proofs.
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("the RSA key can't sign with SHA-2")
	}
	algo := ssh.KeyAlgoRSASHA512
	if hostKeyAlgo == ssh.KeyAlgoRSASHA256 {
		algo = hostKeyAlgo
	}
	return as.SignWithAlgorithm(rand, data, algo)
}

// parseAnnouncement returns the keys of an AnnounceRequest that this package can
// use. The others are skipped, e.g. the types that aren't supported.
func parseAnnouncement(payload []byte) ([]ssh.PublicKey, error) {
	blobs, err := parseStrings(payload, maxKeys)
	if err != nil {
		return nil, err
	}
	algos := slices.Concat(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys)
	var keys []ssh.PublicKey
	for _, blob := range blobs {
		key, err := ssh.ParsePublicKey(blob)
		if err != nil {
			continue
		}
		if _, isCert := key.(*ssh.Certificate); isCert {
			continue
		}
		if !slices.ContainsFunc(algos, func(algo string) bool { return keyType(algo) == key.Type() }) {
			continue
		}
		if !contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func contains(keys []ssh.PublicKey, key ssh.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), key.Marshal()) })
}

// Update returns the host keys to trust for a server that sent an
// AnnounceRequest with this payload on conn: the known keys that it still has,
// followed by its other keys, after it proved that it owns them. The known keys
// that it didn't announce are left out: the server doesn't use them anymore.
//
// current is the key that the server used for the connection. It must be
// trusted, i.e. one of the known keys, or the server could be anyone.
func Update(conn Conn, payload []byte, current ssh.PublicKey, known []ssh.PublicKey) ([]ssh.PublicKey, error) {
	if !contains(known, current) {
		return nil, errors.New("the server's current host key is not trusted")
	}
	announced, err := parseAnnouncement(payload)
	if err != nil {
		return nil, fmt.Errorf("invalid announcement: %w", err)
	}
	if !contains(announced, current) {
		return nil, errors.New("the server didn't announce its current host key")
	}
	var keys, unknown []ssh.PublicKey
	for _, k := range known {
		if contains(announced, k) {
			keys = append(keys, k)
		}
	}
	for _, k := range announced {
		if !contains(known, k) {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return keys, nil
	}

	blobs := make([][]byte, 0, len(unknown))
	for _, k := range unknown {
		blobs = append(blobs, k.Marshal())
	}
	ok, reply, err := conn.SendRequest(ProveRequest, true, marshalStrings(blobs))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("the server didn't prove that it owns its host keys")
	}
	sigs, err := parseStrings(reply, len(unknown))
	if err != nil {
		return nil, fmt.Errorf("invalid proofs: %w", err)
	}
	if len(sigs) != len(unknown) {
		return nil, fmt.Errorf("invalid proofs: got %d, want %d", len(sigs), len(unknown))
	}
	for i, k := range unknown {
		var sig ssh.Signature
		if err := ssh.Unmarshal(sigs[i], &sig); err != nil {
			return nil, fmt.Errorf("invalid proof for the %s key: %w", k.Type(), err)
		}
		if sig.Format == ssh.KeyAlgoRSA {
			// SHA-1 proves nothing. The other keys are still good.
			continue
		}
		if err := k.Verify(proofData(conn.SessionID(), blobs[i]), &sig); err != nil {
			return nil, fmt.Errorf("invalid proof for the %s key: %w", k.Type(), err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
