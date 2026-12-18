/* SPDX-License-Identifier: Apache-2.0 */
/* Standalone SHA3-256 for the dependency-free package. */
#include "zscene/zscene.h"

#include <string.h>

struct sponge {
    uint64_t a[25];
    unsigned offset;
};

static uint64_t rotate(uint64_t x, unsigned n)
{
    return n ? (x << n) | (x >> (64 - n)) : x;
}

static void round_step(uint64_t a[25], uint64_t rc)
{
    static const unsigned rotation[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21, 8, 18, 2, 61, 56, 14
    };
    uint64_t c[5], b[25];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t d = c[(x+4)%5] ^ rotate(c[(x+1)%5], 1);
        for (unsigned y = 0; y < 5; ++y) {
            unsigned i = x + 5*y;
            b[y + 5*((2*x + 3*y)%5)] = rotate(a[i] ^ d, rotation[i]);
        }
    }
    for (unsigned i = 0; i < 25; i += 5)
        for (unsigned x = 0; x < 5; ++x)
            a[i+x] = b[i+x] ^ (~b[i+(x+1)%5] & b[i+(x+2)%5]);
    a[0] ^= rc;
}

static void permute(struct sponge *s)
{
    uint8_t lfsr = 1;
    for (unsigned r = 0; r < 24; ++r) {
        uint64_t rc = 0;
        for (unsigned j = 0; j < 7; ++j) {
            rc ^= (uint64_t)(lfsr & 1) << ((1u << j) - 1);
            lfsr = (uint8_t)((lfsr << 1) ^ (lfsr & 128 ? 0x71 : 0));
        }
        round_step(s->a, rc);
    }
    s->offset = 0;
}

static void absorb(struct sponge *s, unsigned char byte)
{
    s->a[s->offset / 8] ^= (uint64_t)byte << (8 * (s->offset % 8));
    if (++s->offset == 136)
        permute(s);
}

static void word(struct sponge *s, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i)
        absorb(s, (unsigned char)(v >> (8*i)));
}

static void digest_row(struct sponge *s, struct zsc_columns c, uint32_t i)
{
    word(s, c.entity[i]);
    word(s, c.component_mask[i]);
    word(s, c.cell_id[i]);
    const double *fields[] = {
        c.pos_x, c.pos_y, c.pos_z, c.vel_x, c.vel_y, c.vel_z,
        c.rot_w, c.rot_x, c.rot_y, c.rot_z, c.scale
    };
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (unsigned j = 0; j < sizeof fields / sizeof *fields; ++j) {
        uint64_t bits;
        memcpy(&bits, &fields[j][i], sizeof bits);
        word(s, bits);
    }
}

bool zsc_ecs_digest(const struct zsc_ecs_world *w, unsigned char out[32])
{
    if (!w || !out || !w->capacity)
        return false;
    struct sponge s = {0};
    word(&s, w->count);
    for (uint32_t i = 0; i < w->count; ++i)
        digest_row(&s, w->col, i);
    for (unsigned b = 0; b < 64; ++b) {
        struct zsc_column c = w->extra[b];
        if (!c.data)
            continue;
        word(&s, b);
        word(&s, c.type_id);
        word(&s, c.stride);
        const unsigned char *p = c.data;
        for (size_t i = 0; i < c.stride * w->count; ++i)
            absorb(&s, p[i]);
    }
    s.a[s.offset / 8] ^= UINT64_C(6) << (8 * (s.offset % 8));
    s.a[16] ^= UINT64_C(1) << 63;
    permute(&s);
    for (unsigned i = 0; i < 32; ++i)
        out[i] = (unsigned char)(s.a[i / 8] >> (8 * (i % 8)));
    return true;
}
