// SPDX-License-Identifier: Apache-2.0
#include "zprb_internal.h"
#include <string.h>

// Non-cryptographic state fingerprint. Feed low bytes first, omitting padding.
static uint64_t word(uint64_t h, uint64_t bits)
{
    for (int i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static uint64_t scalar(uint64_t h, double value)
{
    uint64_t bits;
    static_assert(sizeof(bits) == sizeof(value));
    memcpy(&bits, &value, sizeof(bits));
    return word(h,bits);
}

static uint64_t vector(uint64_t h, zprb_vec v)
{
    return scalar(scalar(scalar(h,v.x),v.y),v.z);
}

uint64_t zprb_digest(const zprb_grid *g)
{
    if (!zprb_grid_valid(g))
        return 0;
    uint64_t h = scalar(vector(UINT64_C(14695981039346656037),g->origin),g->spacing);
    size_t count = 1;
    for (int k = 0; k < 3; ++k) {
        h = word(word(h,g->size[k]),g->ring[k]);
        count *= g->size[k];
    }
    for (size_t i = 0; i < count; ++i) {
        const zprb_probe *p = &g->probes[i];
        h = vector(word(h,p->valid),p->offset);
        for (int y = 0; y < 10; ++y)
            for (int x = 0; x < 10; ++x)
                h = vector(h,p->irradiance[y][x]);
        for (int y = 0; y < 18; ++y) {
            for (int x = 0; x < 18; ++x) {
                zprb_moments m = p->depth[y][x];
                h = scalar(scalar(h,m.mean),m.second);
            }
        }
    }
    return h;
}
