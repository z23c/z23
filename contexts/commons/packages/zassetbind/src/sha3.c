/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> ((64 - n) % 64));
}

static void permute(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        UINT64_C(0x1), UINT64_C(0x8082), UINT64_C(0x800000000000808a),
        UINT64_C(0x8000000080008000), UINT64_C(0x808b), UINT64_C(0x80000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x8a), UINT64_C(0x88), UINT64_C(0x80008009), UINT64_C(0x8000000a),
        UINT64_C(0x8000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x80000001), UINT64_C(0x8000000080008008)};
    static const unsigned rho[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
        25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};
    for (unsigned round = 0; round < 24; ++round) {
        uint64_t c[5], b[25];
        for (unsigned x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (unsigned y = 0; y < 5; ++y) {
            for (unsigned x = 0; x < 5; ++x) {
                unsigned i = x + 5 * y;
                uint64_t d = c[(x + 4) % 5] ^ rotate(c[(x + 1) % 5], 1);
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(a[i] ^ d, rho[i]);
            }
        }
        for (unsigned row = 0; row < 25; row += 5)
            for (unsigned x = 0; x < 5; ++x)
                a[row + x] = b[row + x] ^
                             (~b[row + (x + 1) % 5] & b[row + (x + 2) % 5]);
        a[0] ^= rc[round];
    }
}

static void absorb(uint64_t state[25], size_t at, uint8_t byte)
{
    state[at / 8] ^= (uint64_t)byte << (8 * (at % 8));
}

bool zab_sha3_256(const uint8_t *bytes, size_t length, uint8_t out[32])
{
    if (!out || (length && !bytes))
        return false;
    uint64_t state[25] = {0};
    size_t position = 0;
    for (size_t i = 0; i < length; ++i) {
        absorb(state, position++, bytes[i]);
        if (position == 136) {
            permute(state);
            position = 0;
        }
    }
    absorb(state, position, 6);
    absorb(state, 135, 128);
    permute(state);
    for (unsigned i = 0; i < 32; ++i)
        out[i] = (uint8_t)(state[i / 8] >> (8 * (i % 8)));
    return true;
}
