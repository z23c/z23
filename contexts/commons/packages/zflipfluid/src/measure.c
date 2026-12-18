/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
static_assert(DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);
#include "internal.h"
#include <string.h>

static uint64_t mix(uint64_t h, double x)
{
    uint64_t bits;
    static_assert(sizeof(bits) == sizeof(x));
    if (x == 0) x = 0;
    memcpy(&bits, &x, sizeof(bits));
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static void accumulate(zff_stats *s, unsigned dim, double d, const zff_particle *p)
{
    double m = p->mass;
    s->digest = mix(s->digest, m);
    for (unsigned i = 0; i < dim; ++i) {
        s->digest = mix(mix(s->digest, p->x[i]), p->v[i]);
        s->linear[i] += m * p->v[i];
        s->energy += 0.5 * m * p->v[i] * p->v[i];
        for (unsigned j = 0; j < dim; ++j) {
            double c = p->c[i][j];
            s->digest = mix(s->digest, c);
            s->energy += 0.5 * m * d * c * c;
            if (i == j) continue;
            double sign = (i+1)%3 == j ? 1 : -1;
            s->angular[3-i-j] += sign * m * (p->x[i]*p->v[j] + d*p->c[j][i]);
        }
    }
}

bool zff_measure(zff_grid g, const zff_particle *p, size_t count, zff_stats *out)
{
    if (!out || !zff_valid(g, p, count) ||
        !separate(out, sizeof(*out), p, count*sizeof(*p)) ||
        !separate(out, sizeof(*out), g.nodes, zff_shape(g)*sizeof(*g.nodes)))
        return false;
    zff_stats s = {.digest = mix(UINT64_C(14695981039346656037), g.dim)};
    s.digest = mix(s.digest, g.dx);
    for (size_t k = 0; k < count; ++k)
        accumulate(&s, g.dim, 0.25*g.dx*g.dx, p + k);
    *out = s;
    return true;
}
