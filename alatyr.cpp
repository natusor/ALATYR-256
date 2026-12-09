/*
 * ALATYR-256
 * Copyright (c) 2026 natusor
 * Distributed under the MIT software licence, see the accompanying
 * file LICENSE or http://www.opensource.org/licenses/mit-license.php.
 *
 * Bear in mind this is an experimental algorithm. It has not yet been
 * properly looked at by cryptographers, so do not rely on it for
 * anything that matters until it has.
 * It is given to the open source community under the MIT licence and
 * anyone is welcome to pick it apart, improve it or change it.
 *
 * The name comes from Alatyr, the stone at the centre of the world in
 * Slavic myth that was said to be unbreakable. Any input of any length
 * ends up as a digest of exactly 256 bits. Half of the state lies hidden
 * like the stone beneath the sea and it is never output.
 *
 *  This is a complete, self-contained reference implementation. Compiling and
 *  running it prints the official test vectors so any third party can verify
 *  that their own port (Rust, COBOL, hardware, etc.) reproduces identical
 *  output. The specification below is exhaustive: nothing is hidden, in line
 *  with Kerckhoffs's principle (security must rest on the key, never on a
 *  secret algorithm).
 *
 *  ----------------------------------------------------------------------------
 *  DESIGN OVERVIEW
 *  ----------------------------------------------------------------------------
 *  ALATYR-256 is a sponge construction built on an ARX permutation.
 *
 *    - State           : 1024 bits = 32 words of 32 bits (little-endian).
 *    - Rate            :  512 bits = 16 words (the part XORed with the message).
 *    - Capacity        :  512 bits = 16 words (never touched by the message;
 *                         this is what provides the security margin).
 *    - Output          :  256 bits = the first 8 state words after the final
 *                         permutation (little-endian).
 *    - Rounds          : 16 per permutation call.
 *    - Permutation      : "ARX" = Addition, Rotation, XOR only. No lookup
 *                         tables, so the function is inherently constant-time
 *                         and immune to cache-timing side channels.
 *
 *  The quarter-round is the ChaCha quarter-round (rotations 16, 12, 8, 7).
 *  Each round first injects a round-dependent constant into every word, then
 *  applies 8 "column" quarter-rounds followed by 8 "diagonal" quarter-rounds,
 *  so that after two rounds every input word has influenced every output word
 *  (full diffusion).
 *
 *  ----------------------------------------------------------------------------
 *  CONSTANTS
 *  ----------------------------------------------------------------------------
 *    PHI32 = 0x9E3779B9  (the 32-bit fractional part of the golden ratio; the
 *                         same nothing-up-my-sleeve constant used by many ARX
 *                         designs). Using a well-known constant demonstrates
 *                         that no trapdoor is embedded in the round keys.
 *
 *    Initial state:      s[j] = 0x6A09E667 XOR (PHI32 * j),   j = 0 .. 31
 *                        (0x6A09E667 is the SHA-2 IV word, i.e. frac(sqrt(2))).
 *
 *    Round constants:    RC[j] = PHI32 * (j + 1),             j = 0 .. 31
 *                        and in round r every word gets RC[j] + r added by XOR.
 *
 *  ----------------------------------------------------------------------------
 *  PADDING (domain-separated pad10*1-style)
 *  ----------------------------------------------------------------------------
 *    1. Append one domain-separation byte: DOMAIN = 0x21.
 *    2. Append zero bytes until the length is a multiple of the 64-byte block.
 *    3. Set the top bit of the final byte (last_byte |= 0x80).
 *  This makes the padding injective, so two distinct messages can never share
 *  the same padded block sequence.
 *
 *  ----------------------------------------------------------------------------
 *  ABSORB / SQUEEZE
 *  ----------------------------------------------------------------------------
 *    Absorb : for each 64-byte block, read it as 16 little-endian 32-bit words
 *             and XOR them into state words s[0..15] (the rate), then apply the
 *             permutation once.
 *    Squeeze: after the last block has been absorbed and permuted, output state
 *             words s[0..7] as little-endian bytes (32 bytes total).
 *
 *  ----------------------------------------------------------------------------
 *  SECURITY CLAIMS (target, pending external audit)
 *  ----------------------------------------------------------------------------
 *    - Pre-image resistance    : ~2^256 classical work  (~2^128 under Grover).
 *    - Second pre-image        : ~2^256.
 *    - Collision resistance    : ~2^128 (birthday bound on a 256-bit output).
 *    Shor's algorithm does NOT apply to hash functions; only Grover does, and
 *    it gives at most a square-root speed-up, which the 256-bit output already
 *    accounts for. These are design targets, not proofs. A hash function is
 *    only trustworthy after sustained public cryptanalysis.
 * ============================================================================ */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

/* ---- parameters ---------------------------------------------------------- */
static const int      NW     = 32;          /* words in the state (1024 bit)   */
static const int      RATE   = 16;          /* words absorbed per block (512)  */
static const int      ROUNDS = 16;          /* permutation rounds              */
static const uint8_t  DOMAIN = 0x21;        /* domain-separation byte          */
static const uint32_t PHI32  = 0x9E3779B9u; /* golden-ratio constant           */

/* ---- round constants (derived, no magic) --------------------------------- */
static uint32_t RC[NW];
static void init_constants() {
    for (int j = 0; j < NW; ++j) RC[j] = PHI32 * (uint32_t)(j + 1);
}

/* ---- 32-bit left rotate -------------------------------------------------- */
static inline uint32_t rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

/* ---- ChaCha quarter-round (rotations 16, 12, 8, 7) ----------------------- */
#define QR(A, B, C, D)                               \
    s[A] += s[B]; s[D] = rotl(s[D] ^ s[A], 16);      \
    s[C] += s[D]; s[B] = rotl(s[B] ^ s[C], 12);      \
    s[A] += s[B]; s[D] = rotl(s[D] ^ s[A],  8);      \
    s[C] += s[D]; s[B] = rotl(s[B] ^ s[C],  7);

/* ---- the permutation ----------------------------------------------------- */
static void permute(uint32_t s[NW]) {
    for (int r = 0; r < ROUNDS; ++r) {
        /* 1. inject the round-dependent constant into every word */
        for (int j = 0; j < NW; ++j) s[j] ^= (RC[j] + (uint32_t)r);

        /* 2. eight column quarter-rounds */
        for (int c = 0; c < 8; ++c) {
            int a = c, b = 8 + c, cc = 16 + c, d = 24 + c;
            QR(a, b, cc, d)
        }
        /* 3. eight diagonal quarter-rounds (shifted lanes -> cross-diffusion) */
        for (int c = 0; c < 8; ++c) {
            int a = c, b = 8 + ((c + 1) & 7), cc = 16 + ((c + 2) & 7), d = 24 + ((c + 3) & 7);
            QR(a, b, cc, d)
        }
    }
}

/* ---- the hash: absorb then squeeze --------------------------------------- */
void alatyr256(const uint8_t* data, size_t len, uint8_t out[32]) {
    /* initial state */
    uint32_t s[NW];
    for (int j = 0; j < NW; ++j) s[j] = 0x6A09E667u ^ (PHI32 * (uint32_t)j);

    /* padding: DOMAIN, zero-fill to a 64-byte boundary, set top bit of last byte */
    std::vector<uint8_t> m(data, data + len);
    m.push_back(DOMAIN);
    while (m.size() % 64 != 0) m.push_back(0);
    m.back() |= 0x80;

    /* absorb */
    for (size_t off = 0; off < m.size(); off += 64) {
        for (int i = 0; i < RATE; ++i) {
            uint32_t w =  (uint32_t)m[off + 4*i]
                       | ((uint32_t)m[off + 4*i + 1] << 8)
                       | ((uint32_t)m[off + 4*i + 2] << 16)
                       | ((uint32_t)m[off + 4*i + 3] << 24);
            s[i] ^= w;
        }
        permute(s);
    }

    /* squeeze: first 8 words, little-endian */
    for (int i = 0; i < 8; ++i) {
        out[4*i]     =  s[i]        & 0xff;
        out[4*i + 1] = (s[i] >> 8)  & 0xff;
        out[4*i + 2] = (s[i] >> 16) & 0xff;
        out[4*i + 3] = (s[i] >> 24) & 0xff;
    }
}

/* ---- helper: hash a std::string ------------------------------------------ */
static std::string hex_of(const std::string& in) {
    uint8_t out[32];
    alatyr256(reinterpret_cast<const uint8_t*>(in.data()), in.size(), out);
    char buf[65];
    for (int i = 0; i < 32; ++i) sprintf(buf + 2*i, "%02x", out[i]);
    return std::string(buf, 64);
}

/* ---- test vectors -------------------------------------------------------- */
int main() {
    init_constants();

    printf("ALATYR-256 reference implementation - official test vectors\n");
    printf("------------------------------------------------------\n");

    struct { const char* label; std::string msg; } tv[] = {
        { "\"\"      (empty)        ", std::string("") },
        { "\"abc\"                  ", std::string("abc") },
        { "\"abd\"  (1-bit change)  ", std::string("abd") },
        { "\"The quick brown fox...\"", std::string("The quick brown fox jumps over the lazy dog") },
        { "64*'A' (two blocks)     ", std::string(64, 'A') },
    };

    for (auto& t : tv)
        printf("  %s = %s\n", t.label, hex_of(t.msg).c_str());

    /* avalanche sanity check: "abc" vs "abd" should differ in ~128 of 256 bits */
    {
        uint8_t a[32], b[32];
        alatyr256((const uint8_t*)"abc", 3, a);
        alatyr256((const uint8_t*)"abd", 3, b);
        int diff = 0;
        for (int i = 0; i < 32; ++i)
            for (int bit = 0; bit < 8; ++bit)
                diff += ((a[i] ^ b[i]) >> bit) & 1;
        printf("------------------------------------------------------\n");
        printf("  avalanche \"abc\" vs \"abd\": %d / 256 bits flipped (ideal ~128)\n", diff);
    }
    return 0;
}
