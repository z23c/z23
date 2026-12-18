/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"
#include <float.h>

static void accrue(const zrep_state *s, zrep_budget *b, zrep_vec eye, double radius)
{
    double d = zrep_distance(eye, s->position);
    double speed = zrep_distance((zrep_vec){0}, s->velocity);
    if (!(d <= radius) || !isfinite(speed) || !isfinite(b->priority) || b->priority <= 0) {
        b->credit = 0;
        return;
    }
    double near = radius > 0 ? 1 - d/radius : 1;
    double gain = b->priority * (1 + 3*near + fmin(speed, 100));
    b->credit = fmin(DBL_MAX, fmax(0, b->credit) + gain);
}

size_t zrep_interest(const zrep_state *world, zrep_budget *b, size_t count,
                     zrep_vec eye, double radius, size_t remaining,
                     size_t *indices, size_t capacity)
{
    if (!world || !b || !indices || !isfinite(radius) || radius < 0) return 0;
    for (size_t i = 0; i < count; ++i) accrue(world + i, b + i, eye, radius);
    size_t used = 0;
    while (used < capacity && remaining) {
        double best = 0;
        size_t slot = count;
        for (size_t i = 0; i < count; ++i) {
            if (b[i].bytes && b[i].bytes <= remaining && b[i].credit > best) {
                slot = i;
                best = b[i].credit;
            }
        }
        if (slot == count) break;
        indices[used++] = slot;
        remaining -= b[slot].bytes;
        b[slot].credit = 0;
    }
    return used;
}
