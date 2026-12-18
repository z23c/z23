// SPDX-License-Identifier: Apache-2.0
#include "zgpl_internal.h"

// Versioned, injective state encoding. No object padding or host byte order.
uint64_t zgpl_digest(const zgpl_quality *q)
{
    if (!zgpl_valid_quality(q))
        return 0;
    // Tiers follow from percent, so they are not repeated here.
    return UINT64_C(0x0200000000000000) | (uint64_t)q->load << 40 |
           (uint64_t)q->deviation << 32 | (uint64_t)q->percent << 24 |
           (uint64_t)q->calm << 16 | (uint64_t)q->cooldown << 8 | q->hot;
}

static bool projections(void)
{
    const zgpl_matrix m = {{{1,0,0,0},{0,1,0,0},{0,0,0,1},{0,0,-1,0}}};
    const zgpl_point v = {1, 1, -2};
    for (unsigned i = 0; i < ZGPL_API_COUNT; ++i) {
        zgpl_matrix native;
        zgpl_point pixel;
        if (!zgpl_adapt(i, &m, &native) || !zgpl_project(i, &native, &v, 8, 8, &pixel))
            return false;
        if (pixel.x != 6 || pixel.y != 2 || pixel.z != .5)
            return false;
    }
    return true;
}

bool zgpl_qualify(void)
{
    zgpl_stream s = {4, {{ZGPL_BEGIN,1,0}, {ZGPL_BIND,0,256}, {ZGPL_DRAW,3,0}, {ZGPL_END,0,0}}};
    zgpl_queue queue = {};
    if (!projections() || !zgpl_submit(&queue, &s))
        return false;
    zgpl_quality q = zgpl_full();
    for (unsigned i = 0; i < 8; ++i) {
        double scale = q.percent * .01;
        if (!zgpl_step(&q, 32 * scale * scale, 16.67, 0))
            return false;
    }
    return zgpl_digest(&q) == UINT64_C(0x0203AD0046000100);
}
