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

package nyquist

import (
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	hpqcKem "github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/sntrup"

	"github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/kem"
	"github.com/katzenpost/nyquist/pattern"
	"github.com/katzenpost/nyquist/seec"
)

// seededRng returns a deterministic entropy source.
func seededRng(seed string) io.Reader {
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte(seed))
	return h
}

// deterministicPQProtocol is a pqXX protocol whose KEM honors the handshake
// RNG for encapsulation (sntrup4591761 is the hpqc scheme that implements
// kem.DeterministicEncapsulator today), so that a handshake run with seeded
// RNGs has a reproducible transcript.
func deterministicPQProtocol() *Protocol {
	return &Protocol{
		Pattern: pattern.PqXX,
		KEM:     sntrup.Scheme(),
		Cipher:  cipher.ChaChaPoly,
		Hash:    hash.BLAKE2s,
	}
}

// delegatedStaticKEM is a StaticKEM standing in for an agent/HSM: it holds
// the real private key out of nyquist's sight and counts the requests.
type delegatedStaticKEM struct {
	priv      hpqcKem.PrivateKey
	pub       hpqcKem.PublicKey
	ctLens    []int
	failWith  error
	nilPublic bool
}

func newDelegatedStaticKEM(priv hpqcKem.PrivateKey) *delegatedStaticKEM {
	return &delegatedStaticKEM{priv: priv, pub: priv.Public()}
}

func (d *delegatedStaticKEM) Public() hpqcKem.PublicKey {
	if d.nilPublic {
		return nil
	}
	return d.pub
}

func (d *delegatedStaticKEM) Decapsulate(ct []byte) ([]byte, error) {
	d.ctLens = append(d.ctLens, len(ct))
	if d.failWith != nil {
		return nil, d.failWith
	}
	return d.priv.Scheme().Decapsulate(d.priv, ct)
}

// runHandshake drives alice and bob to completion, returning the handshake
// messages in order.
func runHandshake(t *testing.T, aliceHs, bobHs *HandshakeState) [][]byte {
	require := require.New(t)

	var msgs [][]byte
	writer, reader := aliceHs, bobHs
	for i := 0; ; i++ {
		payload := []byte{byte(i)}
		msg, werr := writer.WriteMessage(nil, payload)
		if werr != nil && werr != ErrDone {
			require.NoError(werr, "WriteMessage(%d)", i)
		}
		msgs = append(msgs, msg)

		got, rerr := reader.ReadMessage(nil, msg)
		if rerr != nil && rerr != ErrDone {
			require.NoError(rerr, "ReadMessage(%d)", i)
		}
		require.Equal(payload, got, "payload(%d)", i)
		require.Equal(werr, rerr, "both sides agree on completion (%d)", i)
		if werr == ErrDone {
			break
		}
		writer, reader = reader, writer
	}
	return msgs
}

type pqRunResult struct {
	msgs   [][]byte
	alice  *HandshakeStatus
	bob    *HandshakeStatus
	bobHs  *HandshakeState
	aliceD *delegatedStaticKEM
	bobD   *delegatedStaticKEM
}

// runPQXX runs a pqXX handshake with seeded RNGs.  With delegate set, the
// static keys are supplied through KEMConfig.LocalStaticDecapsulator rather
// than KEMConfig.LocalStatic.
func runPQXX(t *testing.T, protocol *Protocol, aliceStatic, bobStatic hpqcKem.PrivateKey, delegate bool) *pqRunResult {
	require := require.New(t)

	aliceCfg := &HandshakeConfig{
		Protocol:    protocol,
		KEM:         &KEMConfig{},
		Rng:         seededRng("alice"),
		IsInitiator: true,
	}
	bobCfg := &HandshakeConfig{
		Protocol: protocol,
		KEM:      &KEMConfig{},
		Rng:      seededRng("bob"),
	}

	res := &pqRunResult{}
	if delegate {
		res.aliceD = newDelegatedStaticKEM(aliceStatic)
		res.bobD = newDelegatedStaticKEM(bobStatic)
		aliceCfg.KEM.LocalStaticDecapsulator = res.aliceD
		bobCfg.KEM.LocalStaticDecapsulator = res.bobD
	} else {
		aliceCfg.KEM.LocalStatic = aliceStatic
		bobCfg.KEM.LocalStatic = bobStatic
	}

	aliceHs, err := NewHandshake(aliceCfg)
	require.NoError(err, "NewHandshake(aliceCfg)")
	bobHs, err := NewHandshake(bobCfg)
	require.NoError(err, "NewHandshake(bobCfg)")

	res.msgs = runHandshake(t, aliceHs, bobHs)
	res.alice, res.bob, res.bobHs = aliceHs.GetStatus(), bobHs.GetStatus(), bobHs

	require.Equal(ErrDone, res.alice.Err)
	require.Equal(ErrDone, res.bob.Err)
	require.Equal(res.alice.HandshakeHash, res.bob.HandshakeHash, "handshake hashes match")
	require.Equal(res.alice.SplitKeys, res.bob.SplitKeys, "split keys match")
	require.True(res.alice.KEM.RemoteStatic.Equal(bobStatic.Public()))
	require.True(res.bob.KEM.RemoteStatic.Equal(aliceStatic.Public()))

	return res
}

func TestKEMStaticDelegation(t *testing.T) {
	for _, v := range []struct {
		n  string
		fn func(*testing.T)
	}{
		{"DeterministicTranscript", testKEMStaticDelegationDeterministic},
		{"Hybrid", testKEMStaticDelegationHybrid},
		{"AmbiguousConfig", testKEMStaticDelegationAmbiguous},
		{"NilPublic", testKEMStaticDelegationNilPublic},
		{"DecapsulateFailure", testKEMStaticDelegationFailure},
	} {
		t.Run(v.n, v.fn)
	}
}

// A pqXX handshake with delegated statics must be byte-identical to the
// undelegated one, given the same keys and entropy.
func testKEMStaticDelegationDeterministic(t *testing.T) {
	require := require.New(t)

	protocol := deterministicPQProtocol()
	genRand, err := seec.GenKeyPassthrough(seededRng("statics"), 256)
	require.NoError(err)
	_, aliceStatic := kem.GenerateKeypair(protocol.KEM, genRand)
	_, bobStatic := kem.GenerateKeypair(protocol.KEM, genRand)

	plain := runPQXX(t, protocol, aliceStatic, bobStatic, false)
	again := runPQXX(t, protocol, aliceStatic, bobStatic, false)
	require.Equal(plain.msgs, again.msgs, "the undelegated transcript is reproducible")

	delegated := runPQXX(t, protocol, aliceStatic, bobStatic, true)
	require.Equal(plain.msgs, delegated.msgs, "delegated transcript is byte-identical")
	require.Equal(plain.alice.HandshakeHash, delegated.alice.HandshakeHash)
	require.Equal(plain.alice.SplitKeys, delegated.alice.SplitKeys)

	// pqXX: -> e, <- ekem s, -> skem s, <- skem.  Each side decapsulates
	// one skem with its static, and only ever sees a full-length ciphertext.
	ctLen := protocol.KEM.CiphertextSize()
	require.Equal([]int{ctLen}, delegated.aliceD.ctLens, "alice's static decapsulated once")
	require.Equal([]int{ctLen}, delegated.bobD.ctLens, "bob's static decapsulated once")

	// Reset (called by onDone) drops the handshake's reference to the
	// delegate; the caller's remains.
	require.Nil(delegated.bobHs.kem.s)
}

// The hybrid schemes built with the hpqc combiner do not implement
// deterministic encapsulation, so their transcripts can not be compared
// byte for byte, but delegation must interoperate.
func testKEMStaticDelegationHybrid(t *testing.T) {
	require := require.New(t)

	protocol, err := NewProtocol("Noise_pqXX_Kyber768-X25519_ChaChaPoly_BLAKE2s")
	require.NoError(err)
	genRand, err := seec.GenKeyPassthrough(rand.Reader, 256)
	require.NoError(err)
	_, aliceStatic := kem.GenerateKeypair(protocol.KEM, genRand)
	_, bobStatic := kem.GenerateKeypair(protocol.KEM, genRand)

	res := runPQXX(t, protocol, aliceStatic, bobStatic, true)
	require.Len(res.aliceD.ctLens, 1)
	require.Len(res.bobD.ctLens, 1)
}

func testKEMStaticDelegationAmbiguous(t *testing.T) {
	require := require.New(t)

	protocol := deterministicPQProtocol()
	_, static, err := protocol.KEM.GenerateKeyPair()
	require.NoError(err)

	_, err = NewHandshake(&HandshakeConfig{
		Protocol: protocol,
		KEM: &KEMConfig{
			LocalStatic:             static,
			LocalStaticDecapsulator: newDelegatedStaticKEM(static),
		},
		IsInitiator: true,
	})
	require.ErrorIs(err, errAmbiguousStaticKEM)
}

func testKEMStaticDelegationNilPublic(t *testing.T) {
	require := require.New(t)

	protocol := deterministicPQProtocol()
	_, static, err := protocol.KEM.GenerateKeyPair()
	require.NoError(err)

	d := newDelegatedStaticKEM(static)
	d.nilPublic = true
	_, err = NewHandshake(&HandshakeConfig{
		Protocol:    protocol,
		KEM:         &KEMConfig{LocalStaticDecapsulator: d},
		IsInitiator: true,
	})
	require.ErrorIs(err, errStaticKEMNoPublic)
}

// A refusal by the key holder aborts the handshake with that error.
func testKEMStaticDelegationFailure(t *testing.T) {
	require := require.New(t)

	protocol := deterministicPQProtocol()
	_, aliceStatic, err := protocol.KEM.GenerateKeyPair()
	require.NoError(err)
	_, bobStatic, err := protocol.KEM.GenerateKeyPair()
	require.NoError(err)

	errRefused := errors.New("agent refused")
	bobD := newDelegatedStaticKEM(bobStatic)
	bobD.failWith = errRefused

	aliceHs, err := NewHandshake(&HandshakeConfig{
		Protocol:    protocol,
		KEM:         &KEMConfig{LocalStatic: aliceStatic},
		IsInitiator: true,
	})
	require.NoError(err)
	bobHs, err := NewHandshake(&HandshakeConfig{
		Protocol: protocol,
		KEM:      &KEMConfig{LocalStaticDecapsulator: bobD},
	})
	require.NoError(err)

	msg1, err := aliceHs.WriteMessage(nil, nil) // -> e
	require.NoError(err)
	_, err = bobHs.ReadMessage(nil, msg1)
	require.NoError(err)
	msg2, err := bobHs.WriteMessage(nil, nil) // <- ekem, s
	require.NoError(err)
	_, err = aliceHs.ReadMessage(nil, msg2)
	require.NoError(err)
	msg3, err := aliceHs.WriteMessage(nil, nil) // -> skem, s
	require.NoError(err)

	_, err = bobHs.ReadMessage(nil, msg3)
	require.ErrorIs(err, errRefused)
	require.ErrorIs(bobHs.GetStatus().Err, errRefused)
	require.Len(bobD.ctLens, 1)
}

// TestHandshakeStatusSplitKeys checks that the exposed Split keys are the
// keys the returned CipherStates were constructed with.
func TestHandshakeStatusSplitKeys(t *testing.T) {
	t.Run("XX", func(t *testing.T) {
		require := require.New(t)

		protocol, err := NewProtocol("Noise_XX_25519_ChaChaPoly_BLAKE2s")
		require.NoError(err)
		aliceStatic, err := protocol.DH.GenerateKeypair(rand.Reader)
		require.NoError(err)
		bobStatic, err := protocol.DH.GenerateKeypair(rand.Reader)
		require.NoError(err)

		aliceHs, err := NewHandshake(&HandshakeConfig{
			Protocol:    protocol,
			DH:          &DHConfig{LocalStatic: aliceStatic},
			IsInitiator: true,
		})
		require.NoError(err)
		bobHs, err := NewHandshake(&HandshakeConfig{
			Protocol: protocol,
			DH:       &DHConfig{LocalStatic: bobStatic},
		})
		require.NoError(err)

		runHandshake(t, aliceHs, bobHs)
		checkSplitKeys(t, protocol, aliceHs.GetStatus(), bobHs.GetStatus())
	})

	t.Run("pqXX", func(t *testing.T) {
		require := require.New(t)

		protocol, err := NewProtocol("Noise_pqXX_Kyber768-X25519_ChaChaPoly_BLAKE2s")
		require.NoError(err)
		genRand, err := seec.GenKeyPassthrough(rand.Reader, 256)
		require.NoError(err)
		_, aliceStatic := kem.GenerateKeypair(protocol.KEM, genRand)
		_, bobStatic := kem.GenerateKeypair(protocol.KEM, genRand)

		res := runPQXX(t, protocol, aliceStatic, bobStatic, false)
		checkSplitKeys(t, protocol, res.alice, res.bob)
	})

	t.Run("OneWay", func(t *testing.T) {
		require := require.New(t)

		aliceHs, bobHs := mustMakeX(t, 0)
		runHandshake(t, aliceHs, bobHs)

		for _, status := range []*HandshakeStatus{aliceHs.GetStatus(), bobHs.GetStatus()} {
			require.Nil(status.CipherStates[1])
			require.Nil(status.SplitKeys[1], "one-way: no k2, mirroring CipherStates")
			require.Len(status.SplitKeys[0], SymmetricKeySize)
			require.Equal(status.CipherStates[0].k, status.SplitKeys[0])
		}
		require.Equal(aliceHs.GetStatus().SplitKeys, bobHs.GetStatus().SplitKeys)
	})
}

func checkSplitKeys(t *testing.T, protocol *Protocol, alice, bob *HandshakeStatus) {
	require := require.New(t)

	require.Equal(alice.SplitKeys, bob.SplitKeys, "both sides derive the same keys")
	require.NotEqual(alice.SplitKeys[0], alice.SplitKeys[1])

	plaintext := []byte("split key test vector")
	ad := []byte("ad")
	for _, status := range []*HandshakeStatus{alice, bob} {
		for i, cs := range status.CipherStates {
			k := status.SplitKeys[i]
			require.Len(k, SymmetricKeySize)
			require.Equal(cs.k, k, "SplitKeys[%d] is the CipherState key", i)

			// A fresh CipherState built from the exposed key must
			// produce the same ciphertext as the one the handshake
			// returned.
			fresh := newCipherState(protocol.Cipher, DefaultMaxMessageSize)
			fresh.InitializeKey(k)
			want, err := cs.EncryptWithAd(nil, ad, plaintext)
			require.NoError(err)
			got, err := fresh.EncryptWithAd(nil, ad, plaintext)
			require.NoError(err)
			require.Equal(want, got, "ciphertexts from SplitKeys[%d] match", i)
		}
	}
}
