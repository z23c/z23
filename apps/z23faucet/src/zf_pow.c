/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Issue proof-of-work challenges and verify SHA-256 solutions.
 */
#ifdef _WIN32
#define _CRT_RAND_S
#endif
#include "zf.h"

#include <stdlib.h>
#include <string.h>

struct zf_sha256_state {
    uint32_t h[8];
    uint8_t block[64];
    uint64_t bytes;
    size_t used;
};

static const struct zf_sha256_state zf_sha256_initial = {
    .h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}
};

static const uint32_t zf_sha256_k[] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t zf_sha256_rotr(uint32_t x, int shift)
{
    return (x >> shift) | (x << (32 - shift));
}

static uint32_t zf_sha256_read_word(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void zf_sha256_compress(struct zf_sha256_state *state, const uint8_t block[64])
{
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) w[i] = zf_sha256_read_word(block + 4 * i);
    for (size_t i = 16; i < 64; ++i) {
        uint32_t x = w[i - 15], y = w[i - 2];
        uint32_t s0 = zf_sha256_rotr(x, 7) ^ zf_sha256_rotr(x, 18) ^ (x >> 3);
        uint32_t s1 = zf_sha256_rotr(y, 17) ^ zf_sha256_rotr(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t *h = state->h;
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], v = h[7];
    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = zf_sha256_rotr(e, 6) ^ zf_sha256_rotr(e, 11) ^ zf_sha256_rotr(e, 25);
        uint32_t choice = (e & f) ^ (~e & g);
        uint32_t t1 = v + s1 + choice + zf_sha256_k[i] + w[i];
        uint32_t s0 = zf_sha256_rotr(a, 2) ^ zf_sha256_rotr(a, 13) ^ zf_sha256_rotr(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        v = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + s0 + majority;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += v;
}

static void zf_sha256_update(struct zf_sha256_state *state, const uint8_t *data, size_t len)
{
    state->bytes += len;
    while (len) {
        size_t room = sizeof(state->block) - state->used;
        size_t take = len < room ? len : room;
        memcpy(state->block + state->used, data, take);
        state->used += take;
        data += take;
        len -= take;
        if (state->used == sizeof(state->block)) {
            zf_sha256_compress(state, state->block);
            state->used = 0;
        }
    }
}

static void zf_sha256_finish(struct zf_sha256_state *state, uint8_t out[32])
{
    uint64_t bits = state->bytes * 8;
    uint8_t padding[64] = {0x80}, length[8];
    size_t pad = state->used < 56 ? 56 - state->used : 120 - state->used;
    for (size_t i = 0; i < sizeof(length); ++i) length[i] = (uint8_t)(bits >> (56 - 8 * i));
    zf_sha256_update(state, padding, pad);
    zf_sha256_update(state, length, sizeof(length));
    for (size_t i = 0; i < 32; ++i) out[i] = (uint8_t)(state->h[i / 4] >> (24 - 8 * (i % 4)));
}

void zf_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    struct zf_sha256_state state = zf_sha256_initial;
    zf_sha256_update(&state, data, len);
    zf_sha256_finish(&state, out);
}

int zf_pow_leading_zeros(const uint8_t hash[32])
{
    int bits = 0;
    for (size_t i = 0; i < 32; ++i) {
        if (hash[i]) {
            for (unsigned mask = 0x80; !(hash[i] & mask); mask >>= 1) ++bits;
            break;
        }
        bits += 8;
    }
    return bits;
}

static struct zf_sha256_state zf_pow_prefix(const char *challenge, const char *address)
{
    struct zf_sha256_state state = zf_sha256_initial;
    const uint8_t colon = ':';
    zf_sha256_update(&state, (const uint8_t *)challenge, strlen(challenge));
    zf_sha256_update(&state, &colon, 1);
    zf_sha256_update(&state, (const uint8_t *)address, strlen(address));
    zf_sha256_update(&state, &colon, 1);
    return state;
}

static bool zf_pow_check_nonce(struct zf_sha256_state state, uint64_t nonce, int bits)
{
    uint8_t hash[32];
    uint8_t digits[20], *start = digits + sizeof(digits);
    do {
        *--start = (uint8_t)('0' + nonce % 10);
        nonce /= 10;
    } while (nonce);
    zf_sha256_update(&state, start, (size_t)(digits + sizeof(digits) - start));
    zf_sha256_finish(&state, hash);
    return zf_pow_leading_zeros(hash) >= bits;
}

bool zf_pow_verify(const char *challenge, const char *address, uint64_t nonce, int bits)
{
    if (!challenge || !address || bits < 0 || bits > 256) return false;
    return zf_pow_check_nonce(zf_pow_prefix(challenge, address), nonce, bits);
}

bool zf_pow_solve(const char *challenge, const char *address, int bits, uint64_t max_iters,
                  uint64_t *nonce_out)
{
    if (!challenge || !address || !nonce_out || bits < 0 || bits > 256) return false;
    struct zf_sha256_state prefix = zf_pow_prefix(challenge, address);
    for (uint64_t nonce = 0; nonce < max_iters; ++nonce) {
        if (zf_pow_check_nonce(prefix, nonce, bits)) {
            *nonce_out = nonce;
            return true;
        }
    }
    return false;
}

bool zf_pow_parse_bits(const char *text, int *out)
{
    uint64_t bits = ZF_DEFAULT_POW_BITS;
    if (text && !zf_parse_u64(text, ZF_MAX_POW_BITS, &bits)) return false;
    *out = (int)bits;
    return true;
}

static bool zf_random_challenge_bytes(uint8_t bytes[16])
{
#ifdef _WIN32
    for (size_t i = 0; i < 16; i += 4) {
        unsigned int word;
        if (rand_s(&word)) return false;
        for (size_t j = 0; j < 4; ++j) bytes[i + j] = (uint8_t)(word >> (8 * j));
    }
    return true;
#else
    FILE *file = fopen("/dev/urandom", "rb");
    if (!file) return false;
    bool ok = fread(bytes, 1, 16, file) == 16;
    return fclose(file) == 0 && ok;
#endif
}

bool zf_challenge_generate(char token[ZF_CHALLENGE_CAP])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t bytes[16];
    if (!zf_random_challenge_bytes(bytes)) return false;
    for (size_t i = 0; i < sizeof(bytes); ++i) {
        token[2 * i] = hex[bytes[i] >> 4];
        token[2 * i + 1] = hex[bytes[i] & 15];
    }
    token[ZF_CHALLENGE_CAP - 1] = '\0';
    return true;
}
