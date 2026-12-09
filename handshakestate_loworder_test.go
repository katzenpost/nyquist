// SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package nyquist

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	nikex25519 "github.com/katzenpost/hpqc/nike/x25519"
	nikex448 "github.com/katzenpost/hpqc/nike/x448"

	"github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/dh"
	"github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/pattern"
)

func mustUnhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func lowOrderPoints(size int) map[string][]byte {
	zero := make([]byte, size)
	one := make([]byte, size)
	one[0] = 1
	pts := map[string][]byte{
		"zero": zero,
		"one":  one,
	}
	switch size {
	case 32:
		// X25519 point of order 8 (from the curve25519 small-order list).
		pts["order8"] = mustUnhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
		// p-1 (order 2).
		pm1 := make([]byte, 32)
		for i := range pm1 {
			pm1[i] = 0xff
		}
		pm1[0], pm1[31] = 0xec, 0x7f
		pts["p-1"] = pm1
	case 56:
		// p-1 (order 2), p = 2^448 - 2^224 - 1.
		pm1 := make([]byte, 56)
		for i := range pm1 {
			pm1[i] = 0xff
		}
		pm1[0], pm1[28] = 0xfe, 0xfe
		pts["p-1"] = pm1
	}
	return pts
}

// TestXXRejectsLowOrderPeerKey checks that an XX handshake fails with
// dh.ErrDegenerateSecret when the peer's ephemeral key is a low-order point,
// in both directions, for the built-in DHs and for dh.FromNIKE.
func TestXXRejectsLowOrderPeerKey(t *testing.T) {
	for _, d := range []dh.DH{
		dh.X25519,
		dh.X448,
		dh.FromNIKE(nikex25519.Scheme(rand.Reader)),
		dh.FromNIKE(nikex448.Scheme(rand.Reader)),
	} {
		for name, pt := range lowOrderPoints(d.Size()) {
			t.Run(d.String()+"/"+name, func(t *testing.T) {
				testXXLowOrder(t, d, pt)
			})
		}
	}
}

func testXXLowOrder(t *testing.T, d dh.DH, lowOrder []byte) {
	require := require.New(t)

	protocol := &Protocol{
		Pattern: pattern.XX,
		DH:      d,
		Cipher:  cipher.ChaChaPoly,
		Hash:    hash.BLAKE2s,
	}
	newPair := func() (*HandshakeState, *HandshakeState) {
		aliceStatic, err := d.GenerateKeypair(rand.Reader)
		require.NoError(err)
		bobStatic, err := d.GenerateKeypair(rand.Reader)
		require.NoError(err)
		alice, err := NewHandshake(&HandshakeConfig{
			Protocol:    protocol,
			DH:          &DHConfig{LocalStatic: aliceStatic},
			IsInitiator: true,
		})
		require.NoError(err)
		bob, err := NewHandshake(&HandshakeConfig{
			Protocol: protocol,
			DH:       &DHConfig{LocalStatic: bobStatic},
		})
		require.NoError(err)
		return alice, bob
	}

	// Initiator sends a low-order e: the responder's ee fails.
	alice, bob := newPair()
	_, err := bob.ReadMessage(nil, lowOrder)
	require.NoError(err, "-> e carries no DH")
	_, err = bob.WriteMessage(nil, nil)
	require.ErrorIs(err, dh.ErrDegenerateSecret, "responder ee")
	alice.Reset()
	bob.Reset()

	// Responder sends a low-order e: the initiator's ee fails.
	alice, bob = newPair()
	msg1, err := alice.WriteMessage(nil, nil)
	require.NoError(err)
	_, err = bob.ReadMessage(nil, msg1)
	require.NoError(err)
	msg2, err := bob.WriteMessage(nil, nil)
	require.NoError(err)
	copy(msg2, lowOrder)
	_, err = alice.ReadMessage(nil, msg2)
	require.ErrorIs(err, dh.ErrDegenerateSecret, "initiator ee")
	alice.Reset()
	bob.Reset()
}
