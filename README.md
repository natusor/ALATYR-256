# ALATYR-256

**ALATYR-256 IS AN EXPERIMENTAL ALGORITHM AND SHOULD NOT BE USED UNTIL IT HAS BEEN REVIEWED BY PROFESSIONAL CRYPTOGRAPHERS. IT IS SHARED FOR RESEARCH PURPOSES.**

ALATYR-256 is a 256 bit cryptographic hash function. It is a sponge
construction built on an ARX permutation that uses the ChaCha quarter round.
The whole design is public and nothing is hidden in it.

The name comes from Alatyr, the stone at the centre of the world in Slavic
myth that was said to be unbreakable.

## Files

`alatyr.cpp` is the reference implementation and the canonical definition
of the algorithm.

`ALATYR.md` is the full specification.

`LICENSE` is the MIT licence.

## Build and run

You only need a C++ compiler.

```
g++ -O2 -o alatyr alatyr.cpp
./alatyr
```

The program prints the official test vectors.

```
ALATYR-256 reference implementation - official test vectors
------------------------------------------------------
  ""      (empty)         = 0d5308233b93d45d5edbd687fe5e6d95231d8907eb201c1bcceeed8baec56228
  "abc"                   = 6033eb6c532aa5744f418766b69d29fd377bed4f2973e4d67870ca304a012489
  "abd"  (1-bit change)   = 55015be7246f1c040556798926095d70697bb976273db8892444813caa0f7090
  "The quick brown fox..." = b5ca28a8344ed9022c61b7c7c6404b1932988cb11965a87681464e23baf0b48a
  64*'A' (two blocks)      = db63171153b4cd4e9aa92d62a4237f2d9f657fc35522073de1e70c01d017fac5
------------------------------------------------------
  avalanche "abc" vs "abd": 119 / 256 bits flipped (ideal ~128)
```

If your own port gives the same digests then it matches the reference.

## Using it in your own code

Call `init_constants()` once before the first call to `alatyr256()`.
Without it the round constants stay at zero and every digest comes out wrong.

```
init_constants();
uint8_t out[32];
alatyr256(data, len, out);
```

## For reviewers

Attacks on reduced round versions, better differential and linear trails,
and collision or pre-image attempts are all welcome. The specification is
complete so the work can start straight away.

## Licence

Distributed under the MIT licence. See [LICENSE](LICENSE) for details.
