# ALATYR-256, a 256-bit cryptographic hash function

Output size 256 bits. The construction is a sponge over an ARX permutation. Status: a candidate for public review, not yet independently audited. The canonical definition is the accompanying reference file `alatyr.cpp`, which prints the test vectors below when it is run.

## Purpose

ALATYR-256 maps an input of any length to a fixed 256-bit digest. It is meant as an independent, conservatively designed alternative to SHA-256 for proof of work, Merkle trees, commitments, integrity checks and hash-based signature schemes. The whole design is public. Security rests on the output size and on the strength of the permutation, never on a secret inside the algorithm.

## Parameters

| Symbol | Value | Meaning |
|--------|-------|---------|
| state | 32 words | 32 words of 32 bits, 1024 bits in total |
| rate | 16 words | 512 bits, XORed with the message |
| capacity | 16 words | 512 bits, never touched by the message |
| rounds | 16 | permutation rounds per block |
| output | 8 words | the first 8 state words, 256 bits |
| domain | `0x21` | domain separation byte |
| block | 64 bytes | absorbed one block at a time |

All words are 32-bit unsigned integers. All conversions between bytes and words are little-endian.

## Constants

The constant `PHI32 = 0x9E3779B9` is the 32-bit fractional part of the golden ratio, and `IV0 = 0x6A09E667` is the SHA-2 initial word. The initial state is `s[j] = IV0 XOR (PHI32 * j)` for `j` from 0 to 31, and the round constants are `RC[j] = PHI32 * (j + 1)`. All multiplications are taken modulo 2^32. These are nothing-up-my-sleeve values, so no structure can be hidden in the round keys.

## Permutation

Each permutation applies 16 identical rounds. The quarter-round works on four state words A, B, C, D with rotation amounts 16, 12, 8 and 7:

```
A += B;  D = rotl(D XOR A, 16);
C += D;  B = rotl(B XOR C, 12);
A += B;  D = rotl(D XOR A,  8);
C += D;  B = rotl(B XOR C,  7);
```

Each round has three steps. First, a round-dependent constant is injected into every word, `s[j] = s[j] XOR (RC[j] + r)` for round `r`. Second, eight column quarter-rounds `QR(c, 8+c, 16+c, 24+c)` for `c` from 0 to 7. Third, eight diagonal quarter-rounds `QR(c, 8+((c+1) mod 8), 16+((c+2) mod 8), 24+((c+3) mod 8))`. The column step mixes within aligned lanes. The diagonal step shifts the lanes so that mixing crosses lane boundaries.

## Padding, absorb and squeeze

The padding is injective. One domain byte `0x21` is appended, then zero bytes until the length is a multiple of 64, then the top bit of the final byte is set, `last |= 0x80`. The message is absorbed one 64-byte block at a time. Each block is read as sixteen little-endian words and XORed into the rate words `s[0..15]`, after which the permutation is applied. When every block has been absorbed, the digest is the state words `s[0..7]` written out as little-endian bytes. The capacity words `s[16..31]` are never XORed with the message and never output directly, and they carry the security of the sponge.

## Test vectors

Printed by the reference implementation `alatyr.cpp`:

| input | digest (hex) |
|-------|--------------|
| `""` | `0d5308233b93d45d5edbd687fe5e6d95231d8907eb201c1bcceeed8baec56228` |
| `"abc"` | `6033eb6c532aa5744f418766b69d29fd377bed4f2973e4d67870ca304a012489` |
| `"abd"` | `55015be7246f1c040556798926095d70697bb976273db8892444813caa0f7090` |
| `"The quick brown fox jumps over the lazy dog"` | `b5ca28a8344ed9022c61b7c7c6404b1932988cb11965a87681464e23baf0b48a` |
| `"A"` repeated 64 times | `db63171153b4cd4e9aa92d62a4237f2d9f657fc35522073de1e70c01d017fac5` |

## Security targets

The design targets about 2^256 work for pre-image and second pre-image, and about 2^128 for collisions, which is the birthday bound on a 256-bit output. These are targets, not theorems. Shor's algorithm does not apply to hash functions. Only Grover's algorithm applies, and it gives at most a square root speed-up, so a 256-bit output keeps roughly 128 bits of security against a quantum adversary. This is why hash-based signatures built on ALATYR-256 are a sound post-quantum direction.

## Review status

The function has been screened in house for the usual weaknesses, covering avalanche, differential and linear behaviour, rotational relations, integral distinguishers, fixed points, invertibility of the permutation, and reduced-round collision and pre-image attempts. Nothing anomalous was found, and there is a large round margin above the point of full diffusion. None of this is a security proof. A hash function earns trust only through sustained, independent public cryptanalysis. Reviewers are invited to attack reduced-round variants, to search for better differential and linear trails, and to attempt collision and pre-image attacks. The specification is complete and unambiguous so that this work can begin.
