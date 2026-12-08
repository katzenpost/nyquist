### nyquist - nyquist fork - A Noise Protocol Framework implementation


## What's the forking difference?

This is a fork of Yawning Angel's Nyquist, a golang Noise protocol library.
Specifically, this is forked from the "experimental/pqnoise" branch:

https://gitlab.com/yawning/nyquist/-/tree/experimental/pqnoise?ref_type=heads

which was published as the reference implementation of PQ Noise as
part of their efforts in publishing their PQ Noise paper:

https://eprint.iacr.org/2022/539

**Okay but why fork Nyquist's exerimental pq noise branch?**

This fork let's you use the PQ Noise features with our hpqc cryptography library:

https://github.com/katzenpost/hpqc

hpqc is a powerful cryptography library with a secure KEM combiner, it let's you compose any number of KEMs together.

**Fork additions**

Beyond PQ Noise over hpqc, this fork adds a few things to the handshake
API, none of which change the bytes on the wire:

 * **Static KEM delegation.** `KEMConfig.LocalStaticDecapsulator` takes a
   `StaticKEM` (`Public()` + `Decapsulate(ct)`) in place of
   `KEMConfig.LocalStatic`, so the static KEM private key can live in an
   agent or an HSM; the handshake only ever asks it for the public key and
   to decapsulate the `skem` ciphertext (after checking its length).
   Exactly one of the two fields may be set.  `StaticKEMFromPrivateKey`
   is the adapter the handshake uses for an in-process `kem.PrivateKey`.
   The DH side already supports this through the `dh.Keypair` interface.

 * **Split keys.** `HandshakeStatus.SplitKeys` holds the `(k1, k2)` pair
   that `Split()` derived and the returned `CipherStates` were keyed
   with, for callers deriving further (e.g. per-stream) keys from the
   handshake output.  `SymmetricState.SplitKeys()` is the underlying
   accessor.

 * **Deterministic KEM encapsulation.** `kem.Enc` draws the encapsulation
   randomness from the handshake RNG (through the SEEC `GenRand`) when the
   hpqc `kem.Scheme` implements the optional
   `kem.DeterministicEncapsulator` interface
   (`EncapsulateDeterministically(pk, seed)`), falling back to the
   scheme's randomized `Encapsulate` otherwise.  As of hpqc v0.0.78 only
   the standalone sntrup4591761 scheme implements it (the NIKE adapter's
   method is a `not implemented` stub, which is detected and falls back;
   the hybrid combiner does not implement it), so reproducible pqXX
   transcripts for the hybrid schemes depend on a parallel hpqc change.


**original README follows**



#### Yawning Angel (yawning at schwanenlied dot me)

This package implements the [Noise Protocol Framework][1].

#### Why?

> Yeah, well, I'm gonna go build my own theme park with blackjack and
> hookers.  In fact, forget the park.

#### Notes

It is assumed that developers using this package are familiar with the Noise
Protocol Framework specification.

As of revision 34 of the specification, the only standard functionality
that is NOT implemented is "10.2. The `fallback` modifier".

This package used to make a partial attempt to sanitize key material, but
the author is now convinced that it is fundementally a lost cause due to
several reasons including but not limited to copies on stack growth, the
lack of a `memset_s` equivalent, and lack of support by most cryptographic
primitives.  And no, memguard is not a good solution either.

This package will `panic` only if invariants are violated.  Under normal
use this situation should not occur ("normal" being defined as, "Yes, it
will panic if an invalid configuration is provided when initializing a
handshake").

Several non-standard protocol extensions are supported by this implementation:

 * The maximum message size can be set to an arbitrary value or entirely
   disabled, on a per-session basis.  The implementation will default to
   the value in the specification.

 * AEAD algorithms with authentication tags that are not 128 bits (16 bytes)
   in size should be supported.  While the package will not reject algorithms
   with tags sizes that are less than 128 bits, this is NOT RECOMMENED.

 * Non-standard DH, Cipher and Hash functions are trivial to support by
   implementing the appropriate interface, as long as the following
   constraints are met:

    * For any given DH scheme, all public keys must be `DHLEN` bytes in size.

    * For any given Hash function, `HASHLEN` must be at least 256 bits
      (32 bytes) in size.  The specification requires exactly 256 or 512
      bits, however this package will tollerate any length, greater than
      or equal to 256 bits.

    * AEAD implementations must be able to tollerate always being passed
      a key that is 256 bits (32 bytes) in size.

 * Non-standard (or unimplemented) patterns are trivial to support by
   implementing the appropriate interface.  The `pattern` sub-package
   includes a pattern validator that can verify a pattern against the
   specification's pattern validity rules.

 * A Cipher implementation backed by the Deoxys-II-256-128 MRAE primitive
   is provided.

The test vectors under `testdata` were shamelessly stolen out of the [Snow][2]
repository.

[1]: https://noiseprotocol.org/
[2]: https://github.com/mcginty/snow/tree/master/tests/vectors
