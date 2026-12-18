/* SPDX-License-Identifier: Apache-2.0 */
#include "vector.h"

bool zrt_rcache_init(zrt_rcache *c, zrt_probe *p, size_t n, double spacing, double alpha)
{
    if (!c || !p || !n || n > SIZE_MAX/sizeof *p) return false;
    if (!(spacing > 0 && spacing <= far_m && alpha > 0 && alpha <= 1)) return false;
    memset(p, 0, n*sizeof *p);
    *c = (zrt_rcache){p,n,spacing,alpha};
    return true;
}

static bool coordinates(const zrt_rcache *c, const zrt_vec pos, zrt_vec grid)
{
    if (!c || !c->probes || !c->capacity || !bounded(pos) || !(c->spacing > 0))
        return false;
    for (int k = 0; k < 3; ++k) {
        grid[k] = pos[k]/c->spacing;
        if (fabs(grid[k]) > INT32_MAX-2) return false;
    }
    return true;
}

static zrt_probe *lookup(const zrt_rcache *c, const int32_t key[3])
{
    uint32_t hash = 0;
    for (int k = 0; k < 3; ++k)
        hash = (hash ^ (uint32_t)key[k])*16777619u;
    size_t i = hash%c->capacity;
    for (size_t j = 0; j < c->capacity; ++j) {
        zrt_probe *p = c->probes+i;
        if (!p->used || !memcmp(key,p->cell,sizeof p->cell)) return p;
        i = (i+1)%c->capacity;
    }
    return NULL;
}

bool zrt_rcache_insert(zrt_rcache *c, const zrt_vec pos, const zrt_vec rgb)
{
    zrt_vec g;
    if (!coordinates(c,pos,g) || !color(rgb)) return false;
    int32_t key[3];
    for (int k = 0; k < 3; ++k) key[k] = (int32_t)floor(g[k]+0.5);
    zrt_probe *p = lookup(c,key);
    if (!p) return false;
    memcpy(p->cell,key,sizeof key);
    for (int k = 0; k < 3; ++k)
        p->rgb[k] = p->used ? p->rgb[k]+c->alpha*(rgb[k]-p->rgb[k]) : rgb[k];
    p->used = true;
    return true;
}

bool zrt_rcache_query(const zrt_rcache *c, const zrt_vec pos, zrt_vec rgb)
{
    if (!rgb) return false;
    memset(rgb,0,sizeof(zrt_vec));
    zrt_vec g;
    if (!coordinates(c,pos,g)) return false;
    bool found = false;
    for (int i = 0; i < 8; ++i) {
        int32_t key[3];
        double w = 1;
        for (int k = 0; k < 3; ++k) {
            key[k] = (int32_t)floor(g[k]) + ((i>>k)&1);
            w *= 1-fabs(g[k]-key[k]);
        }
        if (w <= 0) continue;
        const zrt_probe *p = lookup(c,key);
        if (!p || !p->used) continue;
        found = true;
        for (int k = 0; k < 3; ++k) rgb[k] += w*p->rgb[k];
    }
    return found;
}
