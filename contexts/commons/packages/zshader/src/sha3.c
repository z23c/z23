/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

static void permute(uint64_t a[25])
{
    static const unsigned shift[24] = {
        1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
    };
    static const unsigned lane[24] = {
        10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
    };
    static const uint64_t rc[24] = {
        0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
        0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
        0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
        0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
        0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
        0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008
    };
    for (unsigned r = 0; r < 24; ++r) {
        uint64_t b[5];
        for (unsigned x = 0; x < 5; ++x)
            b[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (unsigned i = 0; i < 25; ++i)
            a[i] ^= b[(i+4)%5] ^ rotate(b[(i+1)%5], 1);
        uint64_t prev = a[1];
        for (unsigned i = 0; i < 24; ++i) {
            uint64_t next = a[lane[i]];
            a[lane[i]] = rotate(prev, shift[i]);
            prev = next;
        }
        for (unsigned i = 0; i < 25; i += 5) {
            memcpy(b, a+i, sizeof b);
            for (unsigned x = 0; x < 5; ++x)
                a[i+x] ^= ~b[(x+1)%5] & b[(x+2)%5];
        }
        a[0] ^= rc[r];
    }
}

void zs_sha3(const void *data, size_t size, unsigned char digest[32])
{
    uint64_t a[25] = {0};
    const unsigned char *p = data;
    while (size >= 136) {
        for (unsigned i = 0; i < 17; ++i)
            a[i] ^= zs_read(p + 8*i, 8);
        permute(a);
        size -= 136;
        p += 136;
    }
    for (size_t i = 0; i < size; ++i)
        a[i/8] ^= (uint64_t)p[i] << (8*(i%8));
    a[size/8] ^= UINT64_C(6) << (8*(size%8));
    a[16] ^= UINT64_C(1) << 63;
    permute(a);
    for (unsigned i = 0; i < 4; ++i)
        zs_write(digest + 8*i, a[i], 8);
}
