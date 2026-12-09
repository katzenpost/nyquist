// Copyright (C) 2021 Yawning Angel. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// 1. Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
// TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// Package kem implments the PQNoise Key Encapsulation Mechanism function
// abstract interface and "standard" functions.
package kem // import "github.com/katzenpost/nyquist/kem"

import (
	"errors"
	"fmt"

	"github.com/katzenpost/hpqc/kem"

	"github.com/katzenpost/nyquist/seec"
)

var (
	// ErrMalformedCiphertext is the error returns when a serialized
	// ciphertext is malformed.
	ErrMalformedCiphertext = errors.New("nyquist/kem: malformed ciphertext")
)

// DeterministicEncapsulator is the optional interface a hpqc kem.Scheme
// may implement to encapsulate with caller-supplied randomness.  When the
// scheme used by a handshake implements it, Enc draws the seed from the
// handshake's SEEC GenRand, which makes KEM handshake transcripts a pure
// function of the configured entropy source (for reproducible test
// vectors, and so that the entropy hardening of a SEEC GenRand also
// covers encapsulation).
//
// Note: As of hpqc v0.0.78 only the standalone sntrup4591761 scheme
// implements this usefully; the NIKE adapter's method is a stub that
// panics with "not implemented" (see encDeterministic), and the hybrid
// combiner does not implement it at all, so the hybrid schemes
// (e.g. Kyber768-X25519, MLKEM768-X25519) still encapsulate with hpqc's
// own randomness and their pqXX transcripts are not reproducible.  A
// parallel hpqc change adding it to the adapter and the combiner is
// being prepared.
type DeterministicEncapsulator interface {
	// EncapsulateDeterministically generates a shared key ss for the
	// public key, deterministically from seed, and encapsulates it into
	// a ciphertext ct.
	EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error)
}

// EncapsulationSeedSizer is the optional interface a DeterministicEncapsulator
// may implement when its encapsulation seed size differs from the key
// derivation seed size returned by `kem.Scheme.SeedSize()`.
type EncapsulationSeedSizer interface {
	// EncapsulationSeedSize returns the size of the seed consumed by
	// EncapsulateDeterministically.
	EncapsulationSeedSize() int
}

// GenerateKeypair generates a KEM keypair for the scheme, with the
// derivation seed drawn from genRand.
func GenerateKeypair(scheme kem.Scheme, genRand seec.GenRand) (kem.PublicKey, kem.PrivateKey) {
	seed, err := genRand(scheme.SeedSize())
	if err != nil {
		panic(err)
	}
	return scheme.DeriveKeyPair(seed)
}

// Enc encapsulates to pubTo, returning the ciphertext and shared secret.
//
// If the public key's scheme implements DeterministicEncapsulator, the
// encapsulation randomness is drawn from genRand (see
// DeterministicEncapsulator for the hpqc caveats), otherwise the scheme's
// randomized Encapsulate is used and genRand is not consulted.
func Enc(genRand seec.GenRand, pubTo kem.PublicKey) ([]byte, []byte, error) {
	scheme := pubTo.Scheme()
	if det, ok := scheme.(DeterministicEncapsulator); ok {
		seedSize := scheme.SeedSize()
		if sizer, ok := scheme.(EncapsulationSeedSizer); ok {
			seedSize = sizer.EncapsulationSeedSize()
		}
		seed, err := genRand(seedSize)
		if err != nil {
			return nil, nil, fmt.Errorf("nyquist/kem: failed to generate encapsulation seed: %w", err)
		}
		ct, ss, supported, err := encDeterministic(det, pubTo, seed)
		if supported && err == nil {
			return ct, ss, nil
		}
		// A stub that panics or returns an error (hpqc v0.0.96 adapters return
		// "not implemented") means no deterministic support: use the
		// randomized path, which reports any genuine error itself.
	}

	ct, ss, err := scheme.Encapsulate(pubTo)
	if err != nil {
		// Peer-supplied public keys reach this path (the s/rs
		// tokens of a KEM handshake). The hybrid combiner returns
		// real errors for a structurally-valid-but-wrong key, so
		// this is reachable from the network and must not panic;
		// return the error and let the caller abort the handshake.
		return nil, nil, fmt.Errorf("nyquist/kem: failed to encapsulate: %w", err)
	}
	return ct, ss, nil
}

// encDeterministic calls det.EncapsulateDeterministically, reporting
// `supported == false` if the method turned out to be a stub.
//
// hpqc's NIKE-to-KEM adapter (hpqc/kem/adapter) satisfies the interface
// but its implementation is `panic("not implemented")`, so the type
// assertion alone can not tell a working implementation from the stub.
// The stub is caught here and the caller falls back to randomized
// encapsulation, which is exactly what those schemes did before genRand
// was honored.  hpqc's working deterministic encapsulators report bad
// input as errors (kem.ErrSeedSize, kem.ErrTypeMismatch), not panics.
func encDeterministic(det DeterministicEncapsulator, pubTo kem.PublicKey, seed []byte) (ct, ss []byte, supported bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			ct, ss, supported, err = nil, nil, false, nil
		}
	}()
	ct, ss, err = det.EncapsulateDeterministically(pubTo, seed)
	return ct, ss, true, err
}

// Dec decapsulates ciphertext with privateKey, returning the shared secret.
func Dec(privateKey kem.PrivateKey, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != privateKey.Scheme().CiphertextSize() {
		return nil, ErrMalformedCiphertext
	}

	ss, err := privateKey.Scheme().Decapsulate(privateKey, ciphertext)
	if err != nil {
		// The "deterministic value on failure" property holds only
		// for the implicit-rejection ML-KEM core, not for the
		// surrounding hybrid combiner: its size/type checks and the
		// X25519 adapter's point parse return real errors on
		// attacker-supplied ciphertext. This is reachable from the
		// network and must not panic; return the error so the caller
		// aborts the handshake cleanly.
		return nil, fmt.Errorf("nyquist/kem: failed to decapsulate: %w", err)
	}

	return ss, nil
}
