// Copyright (C) 2026 David Stainton. All rights reserved.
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

package kem

import (
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/combiner"
	"github.com/katzenpost/hpqc/kem/sntrup"
	"github.com/katzenpost/hpqc/kem/xwing"
	"github.com/katzenpost/hpqc/nike/x25519"

	"github.com/katzenpost/nyquist/seec"
)

func seededGenRand(t *testing.T, seed string) seec.GenRand {
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte(seed))
	genRand, err := seec.GenKeyPassthrough(h, 256)
	require.NoError(t, err)
	return genRand
}

var errGenRand = errors.New("nyquist/kem/test: genRand failure")

func failingGenRand(int) ([]byte, error) {
	return nil, errGenRand
}

// sntrup4591761 is the hpqc scheme that implements deterministic
// encapsulation today: Enc must be a pure function of genRand.
func TestEncDeterministic(t *testing.T) {
	require := require.New(t)

	scheme := sntrup.Scheme()
	_, ok := scheme.(DeterministicEncapsulator)
	require.True(ok, "sntrup implements DeterministicEncapsulator")
	_, ok = scheme.(EncapsulationSeedSizer)
	require.True(ok, "sntrup implements EncapsulationSeedSizer")

	pub, priv := GenerateKeypair(scheme, seededGenRand(t, "keypair"))

	ct1, ss1, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	ct2, ss2, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	require.Equal(ct1, ct2, "same seed, same ciphertext")
	require.Equal(ss1, ss2, "same seed, same shared secret")

	ct3, _, err := Enc(seededGenRand(t, "other"), pub)
	require.NoError(err)
	require.NotEqual(ct1, ct3, "different seed, different ciphertext")

	ss, err := Dec(priv, ct1)
	require.NoError(err)
	require.Equal(ss1, ss)

	_, _, err = Enc(failingGenRand, pub)
	require.ErrorIs(err, errGenRand, "genRand failures are propagated")
}

// hpqc's NIKE adapter satisfies DeterministicEncapsulator with a
// `panic("not implemented")` stub; Enc must fall back to randomized
// encapsulation rather than crash the handshake.
func TestEncAdapterDeterministic(t *testing.T) {
	require := require.New(t)

	scheme := adapter.FromNIKE(x25519.Scheme(rand.Reader))
	pub, priv := GenerateKeypair(scheme, seededGenRand(t, "keypair"))

	ct1, ss1, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	ct2, ss2, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	require.Equal(ct1, ct2, "same entropy, same ciphertext")
	require.Equal(ss1, ss2)

	ss, err := Dec(priv, ct1)
	require.NoError(err)
	require.Equal(ss1, ss)
}

// A scheme that reports an encapsulation seed size of 0 (here a combiner
// with an X-Wing leg) encapsulates with its own randomness.
func TestEncZeroSeedSizeIsRandomized(t *testing.T) {
	require := require.New(t)

	scheme, err := combiner.New("X25519-XWING", []kem.Scheme{adapter.FromNIKE(x25519.Scheme(rand.Reader)), xwing.Scheme()})
	require.NoError(err)
	pub, priv := GenerateKeypair(scheme, seededGenRand(t, "keypair"))

	ct1, ss1, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	ct2, _, err := Enc(seededGenRand(t, "encap"), pub)
	require.NoError(err)
	require.NotEqual(ct1, ct2)

	ss, err := Dec(priv, ct1)
	require.NoError(err)
	require.Equal(ss1, ss)
}

// A scheme without deterministic encapsulation never consults genRand, so
// the pre-existing behavior is preserved for it.
func TestEncRandomizedIgnoresGenRand(t *testing.T) {
	require := require.New(t)

	scheme := &randomizedOnly{sntrup.Scheme()}
	_, ok := kem.Scheme(scheme).(DeterministicEncapsulator)
	require.False(ok)

	_, priv, err := scheme.GenerateKeyPair()
	require.NoError(err)
	pub := &rescopedPublicKey{PublicKey: priv.Public(), scheme: scheme}

	ct, ss1, err := Enc(failingGenRand, pub)
	require.NoError(err, "genRand is not consulted")
	ss, err := Dec(priv, ct)
	require.NoError(err)
	require.Equal(ss1, ss)
}

// The optional EncapsulationSeedSizer selects the seed length; without it
// SeedSize() is used.
func TestEncSeedSize(t *testing.T) {
	require := require.New(t)

	inner := sntrup.Scheme()
	_, priv, err := inner.GenerateKeyPair()
	require.NoError(err)

	for _, tc := range []struct {
		name     string
		sizer    int
		wantSeed int
	}{
		{"SeedSize", 0, inner.SeedSize()},
		{"EncapsulationSeedSize", 7, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := &seedRecorder{Scheme: inner, encapSeedSize: tc.sizer}
			var s kem.Scheme = scheme
			if tc.sizer != 0 {
				s = &seedRecorderSizer{scheme}
			}
			pub := &rescopedPublicKey{PublicKey: priv.Public(), scheme: s}

			ct, ss1, err := Enc(seededGenRand(t, "encap"), pub)
			require.NoError(err)
			require.Equal(tc.wantSeed, scheme.gotSeedLen)

			ss, err := Dec(priv, ct)
			require.NoError(err)
			require.Equal(ss1, ss)
		})
	}
}

// Errors from a working deterministic encapsulator are propagated, not
// mistaken for the stub.
func TestEncDeterministicError(t *testing.T) {
	require := require.New(t)

	errEncap := errors.New("encapsulation failed")
	scheme := &seedRecorder{Scheme: sntrup.Scheme(), failWith: errEncap}
	_, priv, err := scheme.GenerateKeyPair()
	require.NoError(err)
	pub := &rescopedPublicKey{PublicKey: priv.Public(), scheme: scheme}

	_, _, err = Enc(seededGenRand(t, "encap"), pub)
	require.ErrorIs(err, errEncap)
}

// randomizedOnly hides the deterministic methods of the wrapped scheme.
type randomizedOnly struct {
	kem.Scheme
}

func (s *randomizedOnly) Encapsulate(pk kem.PublicKey) ([]byte, []byte, error) {
	return s.Scheme.Encapsulate(pk.(*rescopedPublicKey).PublicKey)
}

// rescopedPublicKey is a public key reporting a wrapping scheme.
type rescopedPublicKey struct {
	kem.PublicKey
	scheme kem.Scheme
}

func (p *rescopedPublicKey) Scheme() kem.Scheme { return p.scheme }

// seedRecorder is a test-only DeterministicEncapsulator that records the
// seed length it was handed, and encapsulates (randomly) with the wrapped
// scheme.
type seedRecorder struct {
	kem.Scheme
	encapSeedSize int
	gotSeedLen    int
	failWith      error
}

func (s *seedRecorder) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) ([]byte, []byte, error) {
	s.gotSeedLen = len(seed)
	if s.failWith != nil {
		return nil, nil, s.failWith
	}
	return s.Scheme.Encapsulate(pk.(*rescopedPublicKey).PublicKey)
}

// seedRecorderSizer additionally implements EncapsulationSeedSizer.
type seedRecorderSizer struct {
	*seedRecorder
}

func (s *seedRecorderSizer) EncapsulationSeedSize() int { return s.encapSeedSize }
