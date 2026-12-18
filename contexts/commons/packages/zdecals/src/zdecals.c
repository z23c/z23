/* SPDX-License-Identifier: Apache-2.0 */
#include "zdec_internal.h"
#include <float.h>
#include <string.h>

static_assert(sizeof(float) == sizeof(uint32_t) && FLT_RADIX == 2 &&
              FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);

/* Feed fixed-width words least significant byte first. No struct padding,
   addresses, or indeterminate storage enter the replay checksum. */
static uint64_t word(uint64_t hash, uint64_t value)
{
    for (int i = 0; i < 8; ++i) {
        hash ^= value & 255;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

static uint64_t record(uint64_t hash, const zdec_slot *s)
{
    const zdec_decal *d = &s->decal;
    const float values[] = {
        d->center.x, d->center.y, d->center.z, d->half.x, d->half.y, d->half.z,
        d->rot.x, d->rot.y, d->rot.z, d->rot.w, d->cos_max_angle, d->depth_fade
    };
    for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {
        uint32_t bits;
        memcpy(&bits, &values[i], sizeof(bits));
        hash = word(hash, bits);
    }
    hash = word(hash, d->lifetime);
    hash = word(hash, d->fade_out);
    hash = word(hash, d->layer);
    hash = word(hash, d->material_id);
    hash = word(hash, d->clusters);
    hash = word(hash, d->pinned);
    return word(hash, s->born);
}

uint64_t zdec_digest(const zdec_pool *p)
{
    if (!zd_ready(p)) return 0;
    uint64_t hash = word(UINT64_C(14695981039346656037), p->cap);
    hash = word(hash, p->cursor);
    hash = word(hash, p->count);
    hash = word(hash, p->now);
    hash = word(hash, p->sequence);
    for (size_t i = 0; i < p->cap; ++i) {
        hash = word(hash, p->slots[i].spawn_seq);
        if (p->slots[i].spawn_seq) hash = record(hash, &p->slots[i]);
    }
    return hash;
}
