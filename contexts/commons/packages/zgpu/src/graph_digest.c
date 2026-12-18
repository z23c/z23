/* SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"

/* SHA3-256 over little-endian 64-bit fields, independent of struct padding. */
struct sponge {
    uint64_t lane[25];
    unsigned used;
};

static uint64_t rotate(uint64_t x, unsigned n)
{
    return n ? (x << n) | (x >> (64 - n)) : x;
}

static void round_step(uint64_t a[25], uint64_t constant)
{
    static const unsigned rotation[25] = {
         0,  1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21,  8, 18,  2, 61, 56, 14
    };
    uint64_t col[5], b[25];
    for (unsigned x = 0; x < 5; ++x)
        col[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t delta = col[(x+4)%5] ^ rotate(col[(x+1)%5], 1);
        for (unsigned y = 0; y < 5; ++y) {
            unsigned i = x + 5*y;
            b[y + 5*((2*x + 3*y)%5)] = rotate(a[i] ^ delta, rotation[i]);
        }
    }
    for (unsigned row = 0; row < 25; row += 5)
        for (unsigned x = 0; x < 5; ++x)
            a[row+x] = b[row+x] ^ (~b[row+(x+1)%5] & b[row+(x+2)%5]);
    a[0] ^= constant;
}

static void permute(struct sponge *s)
{
    unsigned lfsr = 1;
    for (unsigned i = 0; i < 24; ++i) {
        uint64_t constant = 0;
        for (unsigned j = 0; j < 7; ++j) {
            if (lfsr & 1) constant ^= UINT64_C(1) << ((1u << j) - 1);
            lfsr = (lfsr << 1) ^ ((lfsr & 128) ? 0x171u : 0);
        }
        round_step(s->lane, constant);
    }
    s->used = 0;
}

static void absorb(struct sponge *s, uint64_t value)
{
    s->lane[s->used++] ^= value;
    if (s->used == 17) permute(s);
}

void zgpu_plan_digest(const struct zgpu_graph *g, const struct zgpu_plan *p, uint8_t out[32])
{
    struct sponge s = {0};
    absorb(&s, g->resource_count);
    for (unsigned r = 0; r < g->resource_count; ++r) {
        const struct zgpu_resource *res = &g->resources[r];
        absorb(&s, res->kind);
        absorb(&s, res->bytes);
        absorb(&s, res->alignment);
        absorb(&s, res->imported);
        absorb(&s, res->present);
        absorb(&s, res->initial);
        absorb(&s, p->life[r].offset == SIZE_MAX ? UINT64_MAX : p->life[r].offset);
    }
    absorb(&s, p->count);
    for (unsigned i = 0; i < p->count; ++i) {
        const struct zgpu_pass *pass = &g->passes[p->order[i]];
        absorb(&s, p->order[i]);
        absorb(&s, pass->kind);
        for (unsigned r = 0; r < g->resource_count; ++r) absorb(&s, pass->use[r]);
    }
    absorb(&s, p->barrier_count);
    for (unsigned i = 0; i < p->barrier_count; ++i) {
        const struct zgpu_barrier *b = &p->barriers[i];
        absorb(&s, b->resource_id);
        absorb(&s, b->before_pass);
        absorb(&s, b->old_layout);
        absorb(&s, b->new_layout);
        absorb(&s, b->src_stage);
        absorb(&s, b->dst_stage);
        absorb(&s, b->src_access);
        absorb(&s, b->dst_access);
        absorb(&s, b->alias_mask);
    }
    s.lane[s.used] ^= 6;
    s.lane[16] ^= UINT64_C(1) << 63;
    permute(&s);
    for (unsigned i = 0; i < 32; ++i) out[i] = (uint8_t)(s.lane[i/8] >> (8*(i%8)));
}
