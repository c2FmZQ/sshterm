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

// Package hostkeys helps SSH clients and servers with hosts that have more
// than one host key.
package hostkeys

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// preferredAlgorithms are the host key algorithms, without the certificates,
// that are used first when several keys of a host are known: post-quantum
// first, and then the larger security margins, like OpenSSH.
var preferredAlgorithms = []string{
	ssh.KeyAlgoMLDSA44Ed25519,
	ssh.KeyAlgoMLDSA87,
	ssh.KeyAlgoMLDSA65,
	ssh.KeyAlgoMLDSA44,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSA,
}

// rank returns the position of algo in preferredAlgorithms. The other
// algorithms are last.
func rank(algo string) int {
	if i := slices.Index(preferredAlgorithms, algo); i >= 0 {
		return i
	}
	return len(preferredAlgorithms)
}

func isCertAlgorithm(algo string) bool {
	return strings.Contains(algo, "-cert")
}

// keyType returns the type of the keys that algo is for.
func keyType(algo string) string {
	switch algo {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
		return ssh.KeyAlgoRSA
	default:
		return algo
	}
}

// Algorithms returns the value of ssh.ClientConfig.HostKeyAlgorithms to
// connect to a host whose keys are known. A server that has keys of several
// types uses the first algorithm of the client that it has a key for. The types
// of the known keys are first, so that the server doesn't use a key that isn't
// known when it has one that is, which would look like its key changed. All the
// other algorithms follow, so that a key that really changed is still reported
// as such.
//
// With preferCerts, i.e. when the host is expected to have a certificate from a
// trusted authority, the certificates are before the known keys.
//
// It returns nil, for the default algorithms, when there are no known keys.
func Algorithms(known []ssh.PublicKey, preferCerts bool) []string {
	if len(known) == 0 {
		return nil
	}
	var certs, first, others []string
	for _, algo := range slices.Concat(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys) {
		switch {
		case isCertAlgorithm(algo):
			certs = append(certs, algo)
		case slices.ContainsFunc(known, func(k ssh.PublicKey) bool { return k.Type() == keyType(algo) }):
			first = append(first, algo)
		default:
			others = append(others, algo)
		}
	}
	slices.SortStableFunc(first, func(a, b string) int { return rank(a) - rank(b) })
	if preferCerts {
		return slices.Concat(certs, first, others)
	}
	return slices.Concat(first, certs, others)
}
