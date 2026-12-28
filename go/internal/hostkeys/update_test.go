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
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeConn is a connection to a server that has these host keys.
type fakeConn struct {
	sessionID   []byte
	hostKeyAlgo string
	signers     []ssh.Signer
	// change changes the reply of the server.
	change func(ok bool, reply []byte) (bool, []byte, error)
	proved int
}

func (c *fakeConn) SessionID() []byte { return c.sessionID }

func (c *fakeConn) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
	if name != ProveRequest || !wantReply {
		return false, nil, errors.New("unexpected request")
	}
	c.proved++
	reply, err := Prove(rand.Reader, c.sessionID, c.hostKeyAlgo, c.signers, payload)
	if c.change != nil {
		return c.change(err == nil, reply)
	}
	return err == nil, reply, nil
}

func publicKeys(signers ...ssh.Signer) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, s := range signers {
		keys = append(keys, s.PublicKey())
	}
	return keys
}

func fingerprints(keys []ssh.PublicKey) []string {
	var out []string
	for _, k := range keys {
		out = append(out, k.Type()+" "+ssh.FingerprintSHA256(k))
	}
	return out
}

func TestUpdate(t *testing.T) {
	ed := newSigner(t, ssh.KeyAlgoED25519)
	ed2 := newSigner(t, ssh.KeyAlgoED25519)
	ec := newSigner(t, ssh.KeyAlgoECDSA256)
	rs := newSigner(t, ssh.KeyAlgoRSA)
	pq := newSigner(t, ssh.KeyAlgoMLDSA44Ed25519)
	edCert := newHostCert(t, ed)

	unknownType := marshalStrings([][]byte{ssh.Marshal(struct {
		Type string
		Key  []byte
	}{"ssh-mldsa87-p384", []byte("key")})})
	allKeys := []ssh.Signer{ed, ec, rs, pq}
	tooMany := bytes.Repeat(Announcement([]ssh.Signer{ed}), maxKeys+1)

	for _, tc := range []struct {
		name     string
		hostKeys []ssh.Signer
		// payload is the announcement, if it isn't hostKeys.
		payload []byte
		current ssh.Signer
		known   []ssh.Signer
		algo    string
		change  func(bool, []byte) (bool, []byte, error)
		want    []ssh.Signer
		wantErr string
		// noProof is true when there is nothing to prove.
		noProof bool
	}{
		{name: "new keys", hostKeys: allKeys, current: ed, known: []ssh.Signer{ed}, want: allKeys},
		{name: "new keys, RSA SHA-256 connection", hostKeys: allKeys, current: rs, known: []ssh.Signer{rs}, algo: ssh.KeyAlgoRSASHA256, want: []ssh.Signer{rs, ed, ec, pq}},
		{name: "same type", hostKeys: []ssh.Signer{ed, ed2}, current: ed, known: []ssh.Signer{ed}, want: []ssh.Signer{ed, ed2}},
		{name: "no change", hostKeys: allKeys, current: ed, known: []ssh.Signer{pq, ed, rs, ec}, want: []ssh.Signer{pq, ed, rs, ec}, noProof: true},
		{name: "retired key", hostKeys: []ssh.Signer{pq}, current: pq, known: []ssh.Signer{ed, pq}, want: []ssh.Signer{pq}, noProof: true},
		{name: "rotation", hostKeys: []ssh.Signer{pq, ec}, current: pq, known: []ssh.Signer{ed, pq}, want: []ssh.Signer{pq, ec}},
		{name: "unsupported type", hostKeys: []ssh.Signer{ed, ec}, payload: slices.Concat(unknownType, Announcement([]ssh.Signer{ed, ec})), current: ed, known: []ssh.Signer{ed}, want: []ssh.Signer{ed, ec}},
		{name: "certificate", hostKeys: []ssh.Signer{ed, edCert}, current: ed, known: []ssh.Signer{ed}, want: []ssh.Signer{ed}, noProof: true},
		{name: "duplicates", hostKeys: []ssh.Signer{ed, ec}, payload: Announcement([]ssh.Signer{ed, ec, ed, ec}), current: ed, known: []ssh.Signer{ed}, want: []ssh.Signer{ed, ec}},

		{name: "current key not trusted", hostKeys: allKeys, current: ec, known: []ssh.Signer{ed}, wantErr: "is not trusted", noProof: true},
		{name: "nothing known", hostKeys: allKeys, current: ec, wantErr: "is not trusted", noProof: true},
		{name: "current key not announced", hostKeys: []ssh.Signer{ec}, current: ed, known: []ssh.Signer{ed}, wantErr: "didn't announce", noProof: true},
		{name: "empty", payload: []byte{}, current: ed, known: []ssh.Signer{ed}, wantErr: "didn't announce", noProof: true},
		{name: "truncated", payload: []byte{0, 0, 1, 0, 1}, current: ed, known: []ssh.Signer{ed}, wantErr: "invalid announcement", noProof: true},
		{name: "too many", payload: tooMany, current: ed, known: []ssh.Signer{ed}, wantErr: "invalid announcement", noProof: true},
		{name: "not the server's key", hostKeys: []ssh.Signer{ed}, payload: Announcement([]ssh.Signer{ed, ec}), current: ed, known: []ssh.Signer{ed}, wantErr: "didn't prove"},
		{name: "no proof", hostKeys: allKeys, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			return true, nil, nil
		}, wantErr: "got 0, want 3"},
		{name: "truncated proof", hostKeys: allKeys, current: ed, known: []ssh.Signer{ed}, change: func(ok bool, b []byte) (bool, []byte, error) {
			return ok, b[:len(b)-1], nil
		}, wantErr: "invalid proofs"},
		{name: "wrong proof", hostKeys: []ssh.Signer{ed, ec}, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			sig, err := ec.Sign(rand.Reader, []byte("something else"))
			return true, marshalStrings([][]byte{ssh.Marshal(sig)}), err
		}, wantErr: "invalid proof for the ecdsa"},
		{name: "proof by another key", hostKeys: []ssh.Signer{ed, ed2}, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			sig, err := ed.Sign(rand.Reader, proofData([]byte("session"), ed2.PublicKey().Marshal()))
			return true, marshalStrings([][]byte{ssh.Marshal(sig)}), err
		}, wantErr: "invalid proof for the ssh-ed25519"},
		{name: "proof for another session", hostKeys: []ssh.Signer{ed, ed2}, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			b, err := Prove(rand.Reader, []byte("other"), "", []ssh.Signer{ed2}, Announcement([]ssh.Signer{ed2}))
			return true, b, err
		}, wantErr: "invalid proof for the ssh-ed25519"},
		{name: "SHA-1 proof", hostKeys: []ssh.Signer{ed, rs}, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			sig, err := rs.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, proofData([]byte("session"), rs.PublicKey().Marshal()), ssh.KeyAlgoRSA)
			return true, marshalStrings([][]byte{ssh.Marshal(sig)}), err
		}, want: []ssh.Signer{ed}},
		{name: "connection closed", hostKeys: allKeys, current: ed, known: []ssh.Signer{ed}, change: func(bool, []byte) (bool, []byte, error) {
			return false, nil, errors.New("closed")
		}, wantErr: "closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &fakeConn{sessionID: []byte("session"), hostKeyAlgo: tc.algo, signers: tc.hostKeys, change: tc.change}
			payload := tc.payload
			if payload == nil {
				payload = Announcement(tc.hostKeys)
			}
			got, err := Update(conn, payload, tc.current.PublicKey(), publicKeys(tc.known...))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Update() = %v, want %q", err, tc.wantErr)
				}
				if got != nil {
					t.Errorf("Update() = %q with an error", fingerprints(got))
				}
			} else if err != nil {
				t.Errorf("Update() = %v", err)
			} else if g, w := fingerprints(got), fingerprints(publicKeys(tc.want...)); !slices.Equal(g, w) {
				t.Errorf("Update() = %q, want %q", g, w)
			}
			if got, want := conn.proved == 0, tc.noProof; got != want {
				t.Errorf("%d proofs requested, want none: %v", conn.proved, want)
			}
		})
	}
}

func TestProve(t *testing.T) {
	ed := newSigner(t, ssh.KeyAlgoED25519)
	rs := newSigner(t, ssh.KeyAlgoRSA)
	other := newSigner(t, ssh.KeyAlgoED25519)
	signers := []ssh.Signer{ed, rs}
	session := []byte("session")

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"truncated", []byte{0, 0, 0, 9, 1}},
		{"other key", Announcement([]ssh.Signer{ed, other})},
		{"duplicate key", Announcement([]ssh.Signer{ed, ed})},
		{"too many keys", Announcement([]ssh.Signer{ed, rs, ed})},
	} {
		if b, err := Prove(rand.Reader, session, "", signers, tc.payload); err == nil || b != nil {
			t.Errorf("%s: Prove() = %q, %v, want an error", tc.name, b, err)
		}
	}

	// The RSA proofs use the algorithm of the connection, if it is RSA.
	for hostKeyAlgo, want := range map[string]string{
		ssh.KeyAlgoED25519:   ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256: ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512: ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSA:       ssh.KeyAlgoRSASHA512,
	} {
		b, err := Prove(rand.Reader, session, hostKeyAlgo, signers, Announcement([]ssh.Signer{rs}))
		if err != nil {
			t.Fatalf("Prove(%s): %v", hostKeyAlgo, err)
		}
		sigs, err := parseStrings(b, 1)
		if err != nil {
			t.Fatalf("parseStrings: %v", err)
		}
		var sig ssh.Signature
		if err := ssh.Unmarshal(sigs[0], &sig); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if sig.Format != want {
			t.Errorf("%s: proof with %s, want %s", hostKeyAlgo, sig.Format, want)
		}
	}
}
