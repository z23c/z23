/* SPDX-License-Identifier: Apache-2.0 */
#include "zwrt_internal.h"

static const zwrt_budget budgets[] = {
    [ZWRT_LOW_60FPS] = {"LOW_60FPS", 16670000, 512, 2048},
    [ZWRT_MID_60FPS] = {"MID_60FPS", 16670000, 2048, 4096},
    [ZWRT_HIGH_120FPS] = {"HIGH_120FPS", 8330000, 4096, 8192}
};

const zwrt_budget *zwrt_profile_budget(zwrt_profile p)
{
    return (unsigned)p <= ZWRT_HIGH_120FPS ? &budgets[p] : NULL;
}

bool zwrt_qualifies(zwrt_profile p, uint64_t ns, uint32_t draws, uint32_t mib)
{
    const zwrt_budget *b = zwrt_profile_budget(p);
    return b && ns && ns <= b->frame_ns && draws <= b->draws && mib <= b->vram_mib;
}

/* Simulation checksum only. No authentication or content identity. */
static uint64_t fold(uint64_t sum, uint64_t word)
{
    for (unsigned i = 0; i < 8; i++) {
        sum = (sum ^ (word & 255)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return sum;
}

static uint64_t number(uint64_t sum, double x)
{
    uint64_t bits;
    static_assert(sizeof(bits) == sizeof(x));
    memcpy(&bits, &x, sizeof(bits));
    return fold(sum, bits);
}

uint64_t zwrt_digest(const zwrt_world *w)
{
    if (!w || !w->live.blocks)
        return 0;
    uint64_t sum = fold(UINT64_C(14695981039346656037), w->live.tick);
    sum = fold(fold(sum, w->cap), w->live.count);
    sum = fold(sum, w->live.hint);
    for (uint32_t i = 0; i < w->cap; i++) {
        zwrt_handle h;
        zwrt_entity e;
        if (!zwrt_handle_at(w, i, &h) || !zwrt_get(w, h, &e))
            continue;
        sum = fold(fold(fold(sum, i), h.gen), e.kind);
        sum = fold(fold(sum, e.asset_rev), e.active_flags);
        sum = number(sum, e.bounds_radius);
        for (int k = 0; k < 3; k++) {
            sum = number(sum, e.world_pos[k]);
            sum = number(sum, e.vel[k]);
        }
        for (int k = 0; k < 4; k++)
            sum = number(sum, e.quat[k]);
    }
    return sum;
}
