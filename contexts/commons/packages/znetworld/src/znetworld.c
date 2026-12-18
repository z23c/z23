// SPDX-License-Identifier: Apache-2.0
#include "znw_internal.h"

// SHA3-256, 1088-bit rate. Lanes are indexed x + 5*y.
static uint64_t rotate(uint64_t lane, unsigned n)
{
    return n ? (lane << n) | (lane >> (64 - n)) : lane;
}

static void round_step(uint64_t a[25], uint64_t constant)
{
    static const unsigned rho[25] = {
        0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39,
        41,45,15,21,8, 18,2,61,56,14
    };
    uint64_t c[5], b[25];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t d = c[(x+4)%5] ^ rotate(c[(x+1)%5], 1);
        for (unsigned y = 0; y < 5; ++y) {
            unsigned i = x + 5*y;
            b[y + 5*((2*x + 3*y)%5)] = rotate(a[i] ^ d, rho[i]);
        }
    }
    for (unsigned row = 0; row < 25; row += 5)
        for (unsigned x = 0; x < 5; ++x)
            a[row+x] = b[row+x] ^ (~b[row+(x+1)%5] & b[row+(x+2)%5]);
    a[0] ^= constant;
}

static void permute(uint64_t a[25])
{
    static const uint64_t constants[24] = {
        0x1, 0x8082, 0x800000000000808a, 0x8000000080008000,
        0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009,
        0x8a, 0x88, 0x80008009, 0x8000000a,
        0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008
    };
    for (unsigned i = 0; i < 24; ++i)
        round_step(a, constants[i]);
}

typedef struct { uint64_t a[25]; unsigned used; } sponge;

static void absorb(sponge *s, uint8_t byte)
{
    s->a[s->used / 8] ^= (uint64_t)byte << (8 * (s->used % 8));
    if (++s->used == 136) {
        permute(s->a);
        s->used = 0;
    }
}

static void finish(sponge *s, znw_root *out)
{
    s->a[s->used / 8] ^= UINT64_C(6) << (8 * (s->used % 8));
    s->a[16] ^= UINT64_C(1) << 63;
    permute(s->a);
    for (unsigned i = 0; i < 32; ++i)
        out->bytes[i] = (uint8_t)(s->a[i / 8] >> (8 * (i % 8)));
}

void znw_sha3(const void *bytes, size_t length, znw_root *out)
{
    const unsigned char *data = bytes;
    sponge s = {0};
    for (size_t i = 0; i < length; ++i)
        absorb(&s, data[i]);
    finish(&s, out);
}

static void number(sponge *s, uint64_t n)
{
    for (unsigned i = 0; i < 8; ++i)
        absorb(s, (uint8_t)(n >> (8 * i)));
}

int znw_digest(const znw_world *world, znw_root *out)
{
    if (!world || !out || !world->region_id ||
        znw_overlap(world, sizeof *world, out, sizeof *out))
        return ZNW_ERR_INVALID;
    sponge s = {0};
    number(&s, world->region_id);
    number(&s, world->world_rev);
    for (size_t i = 0; i < ZNW_CELLS; ++i) {
        const znw_edit *e = &world->cells[i];
        number(&s, e->base_world_rev);
        number(&s, e->peer_id);
        number(&s, e->edit_seq);
        number(&s, e->operation);
        number(&s, e->value);
        for (size_t j = 0; j < 32; ++j)
            absorb(&s, e->asset.bytes[j]);
    }
    finish(&s, out);
    return ZNW_OK;
}
