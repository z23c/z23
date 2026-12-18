// SPDX-License-Identifier: Apache-2.0
#include "zlmi_internal.h"

// Portable SHA3-256 sponge. Lanes use x + 5*y, least significant byte first.
typedef struct {
    uint64_t a[25];
    unsigned used;
} sponge;

static uint64_t rotate(uint64_t v, unsigned n)
{
    return (v << n) | (v >> ((64-n) & 63));
}

static void round_step(uint64_t *a, uint64_t rc)
{
    static const unsigned rho[25] = {
         0, 1,62,28,27, 36,44, 6,55,20,  3,10,43,25,39,
        41,45,15,21, 8, 18, 2,61,56,14
    };
    uint64_t c[5], b[25];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t d = c[(x+4)%5] ^ rotate(c[(x+1)%5], 1);
        for (unsigned y = 0; y < 5; ++y) {
            unsigned i = x+5*y;
            b[y+5*((2*x+3*y)%5)] = rotate(a[i]^d, rho[i]);
        }
    }
    for (unsigned row = 0; row < 25; row += 5)
        for (unsigned x = 0; x < 5; ++x)
            a[row+x] = b[row+x] ^ (~b[row+(x+1)%5] & b[row+(x+2)%5]);
    a[0] ^= rc;
}

static void permute(sponge *s)
{
    static const uint64_t rc[24] = {
        0x1, 0x8082, 0x800000000000808a, 0x8000000080008000,
        0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009,
        0x8a, 0x88, 0x80008009, 0x8000000a,
        0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008
    };
    for (unsigned i = 0; i < 24; ++i)
        round_step(s->a, rc[i]);
    s->used = 0;
}

static void absorb(sponge *s, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned j = s->used++;
        s->a[j/8] ^= (uint64_t)p[i] << (8*(j%8));
        if (s->used == 136)
            permute(s);
    }
}

static void finish(sponge *s, uint8_t out[32])
{
    s->a[s->used/8] ^= UINT64_C(6) << (8*(s->used%8));
    s->a[16] ^= UINT64_C(1) << 63;
    permute(s);
    for (unsigned i = 0; i < 4; ++i)
        zlmi_put(out+i*8, s->a[i], 8);
}

void zlmi_checksum(const uint8_t *src, size_t bytes, uint8_t out[32])
{
    sponge s = {0};
    absorb(&s, src, 76);
    absorb(&s, src+ZLMI_HEADER, bytes-ZLMI_HEADER);
    finish(&s, out);
}

void zlmi_digest(const zlmi_instance *items, size_t count, uint8_t digest[32])
{
    sponge s = {0};
    for (size_t i = 0; i < count; ++i) {
        const zlmi_instance *a = items+i;
        uint8_t record[48];
        for (unsigned j = 0; j < 3; ++j) {
            zlmi_put(record+4*j, zlmi_bits(a->pos[j]), 4);
            zlmi_put(record+28+4*j, zlmi_bits(a->scale[j]), 4);
        }
        for (unsigned j = 0; j < 4; ++j)
            zlmi_put(record+12+4*j, zlmi_bits(a->quat[j]), 4);
        zlmi_put(record+40, a->kind, 4);
        zlmi_put(record+44, a->weathering_seed, 4);
        absorb(&s, record, sizeof record);
    }
    finish(&s, digest);
}
