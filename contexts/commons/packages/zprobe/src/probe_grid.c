// SPDX-License-Identifier: Apache-2.0
#include "zprb_internal.h"
#include <limits.h>

static bool spacing_ok(double s)
{
    return isfinite(s) && s > 0;
}

bool zprb_grid_valid(const zprb_grid *g)
{
    if (!g || !g->probes || !spacing_ok(g->spacing) || !finite3(g->origin))
        return false;
    size_t limit = SIZE_MAX / sizeof(zprb_probe);
    double origin[] = {g->origin.x, g->origin.y, g->origin.z};
    for (int i = 0; i < 3; ++i) {
        size_t n = g->size[i];
        if (!n || n > INT_MAX || n > limit || g->ring[i] >= n)
            return false;
        if (!isfinite(origin[i] + (n-1)*g->spacing))
            return false;
        limit /= n;
    }
    return true;
}

bool zprb_grid_init(zprb_grid *g, zprb_probe *storage, size_t capacity,
                    size_t nx, size_t ny, size_t nz, zprb_vec origin, double spacing)
{
    zprb_grid next = {storage, {nx, ny, nz}, {0}, origin, spacing};
    if (!g || !zprb_grid_valid(&next) || nx*ny*nz > capacity)
        return false;
    for (size_t i = 0; i < nx*ny*nz; ++i)
        storage[i] = (zprb_probe){0};
    *g = next;
    return true;
}

size_t zprb_grid_index(const zprb_grid *g, size_t x, size_t y, size_t z)
{
    if (!g || x >= g->size[0] || y >= g->size[1] || z >= g->size[2])
        return SIZE_MAX;
    x = (x + g->ring[0]) % g->size[0];
    y = (y + g->ring[1]) % g->size[1];
    z = (z + g->ring[2]) % g->size[2];
    return x + g->size[0]*(y + g->size[1]*z);
}

// Retain the intersection after each axis so entering slabs are disjoint.
static void clear_slab(zprb_grid *g, size_t lo[3], size_t hi[3], int axis, int delta)
{
    size_t n = g->size[axis];
    int64_t shift = delta;
    size_t width = (size_t)(shift < 0 ? -shift : shift);
    if (width > n)
        width = n;
    if (delta > 0)
        lo[axis] = n-width;
    else
        hi[axis] = width;
    for (size_t z = lo[2]; z < hi[2]; ++z)
        for (size_t y = lo[1]; y < hi[1]; ++y)
            for (size_t x = lo[0]; x < hi[0]; ++x)
                g->probes[zprb_grid_index(g,x,y,z)] = (zprb_probe){0};
    lo[axis] = delta > 0 ? 0 : width;
    hi[axis] = delta > 0 ? n-width : n;
}

bool zprb_grid_scroll(zprb_grid *g, int dx, int dy, int dz)
{
    if (!zprb_grid_valid(g))
        return false;
    zprb_grid next = *g;
    next.origin = add(g->origin, scale((zprb_vec){dx,dy,dz}, g->spacing));
    if (!zprb_grid_valid(&next))
        return false;
    int delta[] = {dx,dy,dz};
    size_t lo[3] = {0}, hi[3];
    for (int i = 0; i < 3; ++i) {
        int64_t n = g->size[i];
        hi[i] = g->size[i];
        next.ring[i] = ((int64_t)g->ring[i] + delta[i]%n + n)%n;
    }
    *g = next;
    for (int i = 0; i < 3; ++i)
        if (delta[i])
            clear_slab(g, lo, hi, i, delta[i]);
    return true;
}

bool zprb_relocate(zprb_probe *p, const zprb_ray *rays, size_t count, double spacing)
{
    if (!p || !spacing_ok(spacing) || !zprb_rays_valid(rays, count))
        return false;
    const zprb_ray *exit_ray = NULL;
    size_t backs = 0;
    for (size_t i = 0; i < count; ++i) {
        if (rays[i].backface) {
            ++backs;
            if (!exit_ray || rays[i].distance < exit_ray->distance)
                exit_ray = &rays[i];
        }
    }
    if (backs <= count/4)
        return false;
    double step = exit_ray->distance + spacing*0.01;
    zprb_vec offset = add(p->offset, scale(exit_ray->direction, step));
    if (!finite3(offset) || length3(offset) > spacing*0.49) {
        p->valid = false;
        return false;
    }
    *p = (zprb_probe){.offset = offset};
    return true;
}
