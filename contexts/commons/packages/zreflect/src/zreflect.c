// SPDX-License-Identifier: Apache-2.0
#include "zref_internal.h"

static uint64_t rotate(uint64_t x, unsigned n)
{
    return n ? (x << n) | (x >> (64-n)) : x;
}

static void round_state(uint64_t s[25], uint64_t rc)
{
    static const unsigned shifts[25] = {
        0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39,
        41,45,15,21,8, 18,2,61,56,14
    };
    uint64_t c[5], b[25];
    for (int x = 0; x < 5; ++x)
        c[x] = s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
    for (int x = 0; x < 5; ++x) {
        uint64_t d = c[(x+4)%5]^rotate(c[(x+1)%5],1);
        for (int y = 0; y < 5; ++y) {
            int i = x+5*y;
            b[y+5*((2*x+3*y)%5)] = rotate(s[i]^d,shifts[i]);
        }
    }
    for (int i = 0; i < 25; i += 5)
        for (int x = 0; x < 5; ++x)
            s[i+x] = b[i+x]^(~b[i+(x+1)%5]&b[i+(x+2)%5]);
    s[0] ^= rc;
}

static void permute(uint64_t s[25])
{
    unsigned lfsr = 1;
    for (int i = 0; i < 24; ++i) {
        uint64_t rc = 0;
        for (int j = 0; j < 7; ++j) {
            if (lfsr & 1) rc ^= UINT64_C(1) << ((1 << j)-1);
            lfsr = ((lfsr << 1) ^ (lfsr & 128 ? 0x71u : 0u)) & 255;
        }
        round_state(s,rc);
    }
}

bool zref_digest(const void *data, size_t length, uint8_t out[32])
{
    if (!out || (length && (!data || zr_overlap(data,length,out,32)))) return false;
    const unsigned char *bytes = data;
    uint64_t s[25] = {0};
    unsigned j = 0;
    for (size_t i = 0; i < length; ++i) {
        s[j/8] ^= (uint64_t)bytes[i] << (8*(j%8));
        if (++j == 136) {
            permute(s);
            j = 0;
        }
    }
    s[j/8] ^= UINT64_C(6) << (8*(j%8));
    s[16] ^= UINT64_C(1) << 63;
    permute(s);
    for (unsigned i = 0; i < 32; ++i) out[i] = (uint8_t)(s[i/8] >> (8*(i%8)));
    return true;
}
