/* SPDX-License-Identifier: Apache-2.0 */
#include "zwrt_internal.h"
#include <float.h>

static_assert(sizeof(float) == 4 && FLT_MANT_DIG == 24 && DBL_MANT_DIG == 53);

static bool vector_ok(const double p[3])
{
    for (int k = 0; k < 3; k++)
        if (!(fabs(p[k]) <= 1e15))
            return false;
    return true;
}

bool zwrt_valid_entity(const zwrt_entity *e)
{
    double norm = 0;
    for (int k = 0; k < 4; k++) {
        if (!(fabs(e->quat[k]) <= 1.000001))
            return false;
        norm += e->quat[k] * e->quat[k];
    }
    return (unsigned)e->kind <= ZWRT_PORTAL && vector_ok(e->world_pos) &&
           vector_ok(e->vel) && fabs(norm - 1) <= 1e-6 &&
           e->bounds_radius >= 0 && e->bounds_radius <= 1e15;
}

bool zwrt_valid_camera(const zwrt_camera *c)
{
    return c && vector_ok(c->pos) && c->near_z >= 1e-9 && c->near_z < c->far_z &&
           c->far_z <= 1e15 && c->tan_x > 0 && c->tan_x <= 1e6 &&
           c->tan_y > 0 && c->tan_y <= 1e6;
}

bool zwrt_init(zwrt_world *w, zwrt_block *storage, size_t n, uint32_t cap,
               uint32_t max_steps, size_t budget)
{
    size_t stride = cap / ZWRT_WIDTH + (cap % ZWRT_WIDTH != 0);
    if (!w || !storage || !cap || !max_steps || !budget || stride > n / 3 ||
        stride > SIZE_MAX / sizeof(*storage) / 3)
        return false;
    memset(storage, 0, 3 * stride * sizeof(*storage));
    *w = (zwrt_world){ .live.blocks = storage, .scratch.blocks = storage + stride,
        .prior.blocks = storage + 2 * stride, .cap = cap,
        .max_substeps = max_steps, .edit_budget = budget };
    return true;
}

bool zwrt_handle_at(const zwrt_world *w, uint32_t i, zwrt_handle *h)
{
    if (!w || !h || i >= w->cap || !w->live.blocks)
        return false;
    uint32_t gen = w->live.blocks[i / ZWRT_WIDTH].gen[i % ZWRT_WIDTH];
    if (!gen)
        return false;
    *h = (zwrt_handle){i, gen};
    return true;
}

bool zwrt_get(const zwrt_world *w, zwrt_handle h, zwrt_entity *e)
{
    zwrt_handle current;
    if (!e || !zwrt_handle_at(w, h.idx, &current) || current.gen != h.gen)
        return false;
    const zwrt_block *b = &w->live.blocks[h.idx / ZWRT_WIDTH];
    unsigned j = h.idx % ZWRT_WIDTH;
    e->kind = b->kind[j];
    e->bounds_radius = b->radius[j];
    e->asset_rev = b->rev[j];
    e->active_flags = b->flags[j];
    for (int k = 0; k < 3; k++) {
        e->world_pos[k] = b->pos[k][j];
        e->vel[k] = b->vel[k][j];
    }
    for (int k = 0; k < 4; k++)
        e->quat[k] = b->quat[k][j];
    return true;
}

void zwrt_store(zwrt_state *s, uint32_t i, const zwrt_entity *e)
{
    zwrt_block *b = &s->blocks[i / ZWRT_WIDTH];
    unsigned j = i % ZWRT_WIDTH;
    b->kind[j] = e->kind;
    b->radius[j] = e->bounds_radius;
    b->rev[j] = e->asset_rev;
    b->flags[j] = e->active_flags;
    for (int k = 0; k < 3; k++) {
        b->pos[k][j] = e->world_pos[k];
        b->vel[k][j] = e->vel[k];
    }
    for (int k = 0; k < 4; k++)
        b->quat[k][j] = e->quat[k];
}

static bool project(const zwrt_camera *c, const zwrt_entity *e, zwrt_instance *v)
{
    double x = e->world_pos[0] - c->pos[0], y = e->world_pos[1] - c->pos[1];
    double z = e->world_pos[2] - c->pos[2], r = e->bounds_radius;
    if (z + r < c->near_z || z - r > c->far_z ||
        fabs(x) > z * c->tan_x + r * sqrt(1 + c->tan_x * c->tan_x) ||
        fabs(y) > z * c->tan_y + r * sqrt(1 + c->tan_y * c->tan_y))
        return false;
    double d = sqrt(x*x + y*y + z*z);
    v->dist_bucket = d >= UINT32_MAX ? UINT32_MAX : (uint32_t)d;
    v->p_rel[0] = (float)x;
    v->p_rel[1] = (float)y;
    v->p_rel[2] = (float)z;
    v->reversed_z = z <= c->near_z ? 1 : z >= c->far_z ? 0 :
        (float)((c->near_z / z) * ((c->far_z - z) / (c->far_z - c->near_z)));
    return true;
}

uint32_t zwrt_cull(const zwrt_world *w, const zwrt_camera *c, zwrt_instance *out)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < w->cap; i++) {
        zwrt_handle h;
        zwrt_entity e;
        if (!zwrt_handle_at(w, i, &h) || !zwrt_get(w, h, &e))
            continue;
        zwrt_instance v = {.handle = h, .kind = e.kind, .asset_rev = e.asset_rev,
            .active_flags = e.active_flags, .radius = (float)e.bounds_radius};
        if (!project(c, &e, &v))
            continue;
        for (int k = 0; k < 4; k++)
            v.quat[k] = (float)e.quat[k];
        out[n++] = v;
    }
    return n;
}

static bool before(const zwrt_instance *a, const zwrt_instance *b)
{
    if (a->kind != b->kind)
        return a->kind < b->kind;
    if (a->dist_bucket != b->dist_bucket)
        return a->dist_bucket < b->dist_bucket;
    return a->handle.idx < b->handle.idx;
}

static void swap(zwrt_instance *a, zwrt_instance *b)
{
    zwrt_instance t = *a;
    *a = *b;
    *b = t;
}

static void sift(zwrt_instance *v, uint32_t i, uint32_t n)
{
    while (i < n / 2) {
        uint32_t child = 2*i + 1;
        if (child + 1 < n && before(v + child, v + child + 1))
            child++;
        if (!before(v + i, v + child))
            break;
        swap(v + i, v + child);
        i = child;
    }
}

void zwrt_sort(zwrt_instance *v, uint32_t n)
{
    for (uint32_t i = n / 2; i; i--)
        sift(v, i - 1, n);
    while (n > 1) {
        swap(v, v + --n);
        sift(v, 0, n);
    }
}

bool zwrt_extract(const zwrt_world *w, const zwrt_camera *c, zwrt_instance *out,
                  size_t capacity, uint32_t *visible)
{
    if (!w || !w->live.blocks || !zwrt_valid_camera(c) || !out ||
        capacity < w->live.count || !visible)
        return false;
    *visible = zwrt_cull(w, c, out);
    zwrt_sort(out, *visible);
    return true;
}
