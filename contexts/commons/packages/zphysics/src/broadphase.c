/* SPDX-License-Identifier: Apache-2.0 */
#include "zphysics/zphysics.h"
#include <math.h>

typedef struct zphys_broadphase Sweep;
typedef struct zphys_bounds Bounds;

static bool later(const Bounds *box, uint32_t i, uint32_t j, int axis)
{
    double a = box[i].min[axis], b = box[j].min[axis];
    return a > b || (a == b && i > j);
}

/* In-place heap sort avoids library sort implementations with heap scratch. */
static void sift(Sweep *s, size_t i, size_t n, int axis)
{
    uint32_t *v = s->order, key = v[i];
    while (i < n/2) {
        size_t k = 2*i + 1;
        if (k+1 < n && later(s->bounds,v[k+1],v[k],axis))
            ++k;
        if (!later(s->bounds,v[k],key,axis))
            break;
        v[i] = v[k];
        i = k;
    }
    v[i] = key;
}

static int prepare(Sweep *s, size_t n)
{
    double lo[3] = {INFINITY,INFINITY,INFINITY};
    double hi[3] = {-INFINITY,-INFINITY,-INFINITY}, widths[3] = {0};
    for (size_t i = 0; i < n; ++i) {
        s->order[i] = (uint32_t)i;
        for (int k = 0; k < 3; ++k) {
            double a = s->bounds[i].min[k], b = s->bounds[i].max[k];
            if (!isfinite(a) || !isfinite(b) || a > b)
                return -1;
            lo[k] = fmin(lo[k],a);
            hi[k] = fmax(hi[k],b);
            widths[k] += b-a;
        }
    }
    int axis = 0;
    double best = -1;
    for (int k = 0; k < 3; ++k) {
        double score = (hi[k]-lo[k])/fmax(widths[k],1e-30);
        if (score > best) {
            best = score;
            axis = k;
        }
    }
    return axis;
}

static bool overlap(const Bounds *a, const Bounds *b)
{
    for (int k = 0; k < 3; ++k)
        if (a->max[k] < b->min[k] || b->max[k] < a->min[k])
            return false;
    return true;
}

static bool scan(Sweep *s, size_t n, int axis)
{
    for (size_t i = 0; i < n; ++i) {
        uint32_t a = s->order[i];
        for (size_t j = i+1; j < n; ++j) {
            uint32_t b = s->order[j];
            ++s->checks;
            if (s->bounds[b].min[axis] > s->bounds[a].max[axis])
                break;
            if (!overlap(&s->bounds[a],&s->bounds[b]))
                continue;
            if (s->count == s->pair_capacity)
                return false;
            s->pairs[s->count++] = a < b ? (struct zphys_pair){a,b}
                                         : (struct zphys_pair){b,a};
        }
    }
    return true;
}

bool zphys_sweep(Sweep *s, size_t n)
{
    if (!s)
        return false;
    s->count = s->checks = 0;
    if (!n)
        return true;
    if (n > s->capacity || n > UINT32_MAX || !s->order || !s->bounds ||
        (s->pair_capacity && !s->pairs))
        return false;
    int axis = prepare(s,n);
    if (axis < 0)
        return false;
    for (size_t i = n/2; i; --i)
        sift(s,i-1,n,axis);
    for (size_t i = n-1; i; --i) {
        uint32_t top = s->order[0];
        s->order[0] = s->order[i];
        s->order[i] = top;
        sift(s,0,i,axis);
    }
    if (scan(s,n,axis))
        return true;
    s->count = 0;
    return false;
}
