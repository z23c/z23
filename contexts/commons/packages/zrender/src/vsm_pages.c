/* SPDX-License-Identifier: Apache-2.0 */
#include "zrender/zrender.h"
#include <math.h>
#include <stddef.h>

enum { SIDE = ZRENDER_VSM_SIDE, LEVELS = ZRENDER_VSM_LEVELS };

static unsigned slot(unsigned level, int32_t x, int32_t y)
{
    return (level * SIDE + (unsigned)y % SIDE) * SIDE + (unsigned)x % SIDE;
}

bool zrender_vsm_init(zrender_vsm *v, uint16_t capacity, float page_size)
{
    if (!v || !capacity || capacity > ZRENDER_VSM_PAGES ||
        !(page_size > 0) || !isfinite(page_size))
        return false;
    v->capacity = capacity;
    v->resident = v->requests = v->hits = 0;
    v->page_size = page_size;
    for (unsigned i = 0; i < LEVELS; ++i)
        v->origin[i][0] = v->origin[i][1] = -SIDE / 2;
    for (unsigned i = 0; i < ZRENDER_VSM_PAGES; ++i) {
        v->pages[i] = (zrender_vsm_page){.physical = UINT16_MAX};
        v->owner[i] = UINT16_MAX;
    }
    return true;
}

static void scroll(zrender_vsm *v, unsigned level, int32_t left, int32_t bottom)
{
    int32_t *o = v->origin[level];
    for (int y = 0; y < SIDE; ++y) {
        for (int x = 0; x < SIDE; ++x) {
            int32_t px = left + x, py = bottom + y;
            zrender_vsm_page *p = &v->pages[slot(level, px, py)];
            p->priority = 0;
            if (p->physical == UINT16_MAX)
                continue;
            if (px >= o[0] && px < o[0] + SIDE && py >= o[1] && py < o[1] + SIDE)
                continue;
            v->owner[p->physical] = UINT16_MAX;
            --v->resident;
            *p = (zrender_vsm_page){.physical = UINT16_MAX};
        }
    }
    o[0] = left;
    o[1] = bottom;
}

bool zrender_vsm_begin_frame(zrender_vsm *v, float x, float y)
{
    if (!v || !v->capacity || !isfinite(x) || !isfinite(y))
        return false;
    double u = (double)x / v->page_size, w = (double)y / v->page_size;
    if (fabs(u) > INT32_MAX - SIDE || fabs(w) > INT32_MAX - SIDE)
        return false;
    for (unsigned i = 0; i < LEVELS; ++i) {
        scroll(v, i, (int32_t)floor(u) - SIDE / 2, (int32_t)floor(w) - SIDE / 2);
        u *= 0.5;
        w *= 0.5;
    }
    v->requests = v->hits = 0;
    return true;
}

static unsigned allocate(zrender_vsm *v, uint16_t priority)
{
    unsigned best = UINT16_MAX;
    for (unsigned i = 0; i < v->capacity; ++i) {
        if (v->owner[i] == UINT16_MAX) {
            ++v->resident;
            return i;
        }
        zrender_vsm_page *p = v->pages + v->owner[i];
        if (p->priority < priority) {
            best = i;
            priority = p->priority;
        }
    }
    if (best != UINT16_MAX)
        v->pages[v->owner[best]] = (zrender_vsm_page){.physical = UINT16_MAX};
    return best;
}

zrender_vsm_page *zrender_vsm_request(zrender_vsm *v, unsigned level, unsigned x,
                                      unsigned y, uint16_t priority)
{
    if (!v || !v->capacity || level >= LEVELS || x >= SIDE || y >= SIDE)
        return NULL;
    ++v->requests;
    unsigned index = slot(level, v->origin[level][0] + (int)x, v->origin[level][1] + (int)y);
    zrender_vsm_page *p = v->pages + index;
    if (p->physical == UINT16_MAX) {
        unsigned id = allocate(v, priority);
        if (id == UINT16_MAX)
            return NULL;
        v->owner[id] = index;
        p->physical = id;
        p->dirty = true;
    } else if (!p->dirty) {
        ++v->hits;
    }
    if (priority > p->priority)
        p->priority = priority;
    return p;
}

static int edge(double value, int origin)
{
    double local = value - origin;
    return local <= 0 ? 0 : local >= SIDE ? SIDE : (int)local;
}

unsigned zrender_vsm_invalidate_aabb(zrender_vsm *v, const float min[2], const float max[2])
{
    if (!v || !v->capacity || !min || !max)
        return 0;
    for (unsigned a = 0; a < 2; ++a)
        if (!isfinite(min[a]) || !isfinite(max[a]) || min[a] >= max[a])
            return 0;
    unsigned changed = 0;
    double size = v->page_size;
    for (unsigned i = 0; i < LEVELS; ++i, size *= 2) {
        int32_t *o = v->origin[i];
        int x0 = edge(floor(min[0] / size), o[0]), x1 = edge(ceil(max[0] / size), o[0]);
        int y0 = edge(floor(min[1] / size), o[1]), y1 = edge(ceil(max[1] / size), o[1]);
        for (int y = y0; y < y1; ++y)
            for (int x = x0; x < x1; ++x) {
                zrender_vsm_page *p = &v->pages[slot(i, o[0] + x, o[1] + y)];
                if (p->physical != UINT16_MAX && !p->dirty) {
                    p->dirty = true;
                    ++changed;
                }
            }
    }
    return changed;
}
