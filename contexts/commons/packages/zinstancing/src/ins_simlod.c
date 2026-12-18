// SPDX-License-Identifier: Apache-2.0
#include "zins_internal.h"

static bool valid(const zins_world *w, const zins_sim *s)
{
    zins_ranges r = {0};
    if (!zins_validate(&r, w) || !zins_add(&r, s, 1, sizeof *s) ||
        s->capacity < w->count ||
        !zins_add(&r, s->tier, s->capacity, sizeof *s->tier) ||
        !zins_add(&r, s->ids, s->capacity, sizeof *s->ids))
        return false;
    double previous = 0;
    for (unsigned i = 0; i < 3; ++i) {
        double d = s->distance[i];
        if (!isfinite(d) || !(d - s->margin > previous))
            return false;
        previous = d + s->margin;
    }
    return isfinite(s->x) && isfinite(s->y) && isfinite(s->z) && s->margin >= 0;
}

static zins_tier classify(const zins_world *w, uint32_t i, const zins_sim *s)
{
    double x = (double)w->x[i] - s->x, y = (double)w->y[i] - s->y;
    double z = (double)w->z[i] - s->z, d2 = x*x + y*y + z*z;
    unsigned t = s->tier[i];
    while (t < SIM_SLEEP) {
        double limit = (double)s->distance[t] + s->margin;
        if (d2 <= limit * limit)
            break;
        ++t;
    }
    while (t > 0) {
        double limit = (double)s->distance[t-1] - s->margin;
        if (d2 >= limit * limit)
            break;
        --t;
    }
    return (zins_tier)t;
}

bool zins_partition(const zins_world *w, zins_sim *s)
{
    if (!valid(w, s))
        return false;
    for (uint32_t i = 0; i < w->count; ++i)
        if ((unsigned)s->tier[i] > SIM_SLEEP)
            return false;
    uint32_t cursor[4] = {0};
    for (uint32_t i = 0; i < w->count; ++i) {
        s->tier[i] = classify(w, i, s);
        ++cursor[s->tier[i]];
    }
    s->start[0] = 0;
    for (unsigned t = 0; t < 4; ++t) {
        s->start[t+1] = s->start[t] + cursor[t];
        cursor[t] = s->start[t];
    }
    for (uint32_t i = 0; i < w->count; ++i)
        s->ids[cursor[s->tier[i]]++] = i;
    return true;
}
