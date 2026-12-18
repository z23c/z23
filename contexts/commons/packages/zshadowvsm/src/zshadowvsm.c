// SPDX-License-Identifier: Apache-2.0
#include <zshadowvsm/zshadowvsm.h>
#include <float.h>
#include <math.h>
#include <string.h>

static_assert(sizeof(double) == 8 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

static uint64_t rotate(uint64_t a, unsigned n) { return n ? (a << n) | (a >> (64 - n)) : a; }

/* SHA3-256 on a single fixed-length record. */
static void permute(uint64_t a[25])
{
    static const unsigned shift[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                       25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};
    uint8_t rc = 1;
    for (unsigned round = 0; round < 24; ++round) {
        uint64_t c[5], b[25];
        for (unsigned x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (unsigned x = 0; x < 5; ++x) {
            uint64_t d = c[(x + 4) % 5] ^ rotate(c[(x + 1) % 5], 1);
            for (unsigned y = 0; y < 5; ++y) {
                unsigned i = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(a[i] ^ d, shift[i]);
            }
        }
        for (unsigned i = 0; i < 25; i += 5)
            for (unsigned x = 0; x < 5; ++x)
                a[i + x] = b[i + x] ^ (~b[i + (x + 1) % 5] & b[i + (x + 2) % 5]);
        for (unsigned j = 0; j < 7; ++j) {
            if (rc & 1)
                a[0] ^= UINT64_C(1) << ((1u << j) - 1);
            rc = (uint8_t)((rc << 1) ^ ((rc & 128) ? 0x71 : 0));
        }
    }
}

bool zvsm_digest(const zvsm_result *r, uint8_t out[32])
{
    if (!r || !out || r->visibility > 1)
        return false;
    double fields[] = {r->bias, r->blocker, r->penumbra, r->visibility};
    uint64_t a[25] = {};
    for (size_t i = 0; i < 4; ++i) {
        if (!isfinite(fields[i]) || fields[i] < 0)
            return false;
        memcpy(&a[i], &fields[i], 8);
    }
    a[4] = r->blockers;
    a[5] = 0x06;
    a[16] = UINT64_C(1) << 63;
    permute(a);
    for (size_t i = 0; i < 32; ++i)
        out[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
    return true;
}
