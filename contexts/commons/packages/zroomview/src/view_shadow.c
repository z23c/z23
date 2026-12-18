/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "view_internal.h"

#include <float.h>
#include <string.h>

static bool valid_cascade(const zvsm_cascade *c, uint32_t side)
{
    if ((int64_t)c->x + side - 1 > INT32_MAX || (int64_t)c->y + side - 1 > INT32_MAX ||
        !(c->texel > 0) || !isfinite(c->texel))
        return false;
    for (unsigned r = 0; r < 3; ++r)
        for (unsigned col = 0; col < 4; ++col)
            if (!(fabs(c->matrix[r][col]) <= DBL_MAX / (8.0 * FLT_MAX)))
                return false;
    return c->matrix[3][0] == 0 && c->matrix[3][1] == 0 &&
           c->matrix[3][2] == 0 && c->matrix[3][3] == 1;
}

bool zrv_shadow_begin(zrv_shadow *s)
{
    if (!s)
        return true;
    if (!s->side || !s->levels || s->levels > 32 || !s->cascades || !s->requests)
        return false;
    size_t cap = s->capacity < SIZE_MAX / sizeof(*s->requests) ?
                 s->capacity : SIZE_MAX / sizeof(*s->requests);
    if (cap / s->side / s->side < s->levels)
        return false;
    for (uint32_t i = 0; i < s->levels; ++i)
        if (!valid_cascade(&s->cascades[i], s->side))
            return false;
    memset(s->requests, 0, (size_t)s->levels * s->side * s->side * sizeof(*s->requests));
    return true;
}

static void box_extent(const double row[4], zprt_aabb box, double *lo, double *hi)
{
    const float min[3] = {box.min.x, box.min.y, box.min.z};
    const float max[3] = {box.max.x, box.max.y, box.max.z};
    *lo = *hi = row[3];
    for (unsigned i = 0; i < 3; ++i) {
        double a = row[i] * min[i], b = row[i] * max[i];
        *lo += fmin(a, b);
        *hi += fmax(a, b);
    }
}

static uint32_t page_index(double ndc, uint32_t side)
{
    double local = (ndc * 0.5 + 0.5) * side;
    return (uint32_t)fmin(fmax(local, 0), side - 1);
}

void zrv_shadow_mark(zrv_shadow *s, zprt_aabb box)
{
    if (!s)
        return;
    for (uint32_t level = 0; level < s->levels; ++level) {
        double lo[3], hi[3];
        for (unsigned axis = 0; axis < 3; ++axis)
            box_extent(s->cascades[level].matrix[axis], box, &lo[axis], &hi[axis]);
        if (hi[0] < -1 || lo[0] > 1 || hi[1] < -1 || lo[1] > 1 || hi[2] < -1 || lo[2] > 1)
            continue;

        uint32_t x0 = page_index(lo[0], s->side), x1 = page_index(hi[0], s->side);
        uint32_t y0 = page_index(lo[1], s->side), y1 = page_index(hi[1], s->side);
        for (uint32_t y = y0; y <= y1; ++y)
            for (uint32_t x = x0; x <= x1; ++x)
                s->requests[((size_t)level * s->side + y) * s->side + x] = true;
    }
}
