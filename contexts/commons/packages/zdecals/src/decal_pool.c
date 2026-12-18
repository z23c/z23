/* SPDX-License-Identifier: Apache-2.0 */
#include "zdec_internal.h"

bool zdec_init(zdec_pool *p, zdec_slot *storage, size_t cap)
{
    if (!p || !storage || !cap || cap > SIZE_MAX / sizeof(*storage)) return false;
    for (size_t i = 0; i < cap; ++i) storage[i] = (zdec_slot){0};
    *p = (zdec_pool){.slots = storage, .cap = cap};
    return true;
}

bool zdec_tick(zdec_pool *p, uint64_t now)
{
    if (!zd_ready(p) || now < p->now) return false;
    p->now = now;
    for (size_t i = 0; i < p->cap; ++i) {
        zdec_slot *s = &p->slots[i];
        uint64_t life = s->decal.lifetime;
        if (s->spawn_seq && life && now - s->born >= life) {
            *s = (zdec_slot){0};
            --p->count;
        }
    }
    return true;
}

/* Gaps from expiry break physical FIFO order. Compare sequence numbers
   when full, even after wrapping around pinned slots. */
static size_t replacement(const zdec_pool *p)
{
    size_t oldest = p->cap, i = p->cursor;
    for (size_t n = 0; n < p->cap; ++n) {
        const zdec_slot *s = &p->slots[i];
        if (!s->spawn_seq) return i;
        if (!s->decal.pinned &&
            (oldest == p->cap || s->spawn_seq < p->slots[oldest].spawn_seq))
            oldest = i;
        if (++i == p->cap) i = 0;
    }
    return oldest;
}

bool zdec_spawn(zdec_pool *p, const zdec_decal *d)
{
    if (!zd_ready(p) || !zdec_valid(d) || p->sequence == UINT64_MAX) return false;
    size_t i = replacement(p);
    if (i == p->cap) return false;
    if (!p->slots[i].spawn_seq) ++p->count;
    p->slots[i] = (zdec_slot){*d, p->now, ++p->sequence};
    p->cursor = (i + 1) % p->cap;
    return true;
}

static bool view_valid(const zdec_view *v)
{
    if (!v || v->count > ZDEC_PLANES) return false;
    for (size_t i = 0; i < v->count; ++i) {
        zdec_plane plane = v->planes[i];
        if (!zd_finite(plane.normal) || !isfinite(plane.offset)) return false;
        zd_vec n = zd_from(plane.normal);
        if (zd_dot(n, n) == 0) return false;
    }
    return true;
}

static bool intersects(const zdec_decal *d, const zdec_view *view)
{
    if (d->clusters && !(view->clusters & d->clusters)) return false;
    zd_box box = zd_basis(d);
    for (size_t i = 0; i < view->count; ++i) {
        zd_vec n = zd_from(view->planes[i].normal);
        double distance = zd_dot(zd_from(d->center), n) + view->planes[i].offset;
        double radius = 0;
        for (int j = 0; j < 3; ++j)
            radius += box.h[j] * fabs(zd_dot(n, box.axis[j]));
        if (distance < -radius) return false;
    }
    return true;
}

static bool before(const zdec_slot *a, const zdec_slot *b)
{
    if (a->decal.layer != b->decal.layer)
        return a->decal.layer < b->decal.layer;
    if (a->decal.material_id != b->decal.material_id)
        return a->decal.material_id < b->decal.material_id;
    return a->spawn_seq < b->spawn_seq;
}

static void sift(const zdec_slot *s, size_t *ids, size_t root, size_t n)
{
    size_t key = ids[root];
    while (root < n / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < n && before(&s[ids[child]], &s[ids[child+1]])) ++child;
        if (!before(&s[key], &s[ids[child]])) break;
        ids[root] = ids[child];
        root = child;
    }
    ids[root] = key;
}

size_t zdec_visible(const zdec_pool *p, const zdec_view *view,
                    size_t *ids, size_t capacity)
{
    if (!zd_ready(p) || !view_valid(view) || !ids || capacity < p->cap)
        return SIZE_MAX;
    size_t n = 0;
    for (size_t i = 0; i < p->cap; ++i) {
        const zdec_slot *s = &p->slots[i];
        if (s->spawn_seq && intersects(&s->decal, view)) ids[n++] = i;
    }
    for (size_t i = n / 2; i > 0; --i) sift(p->slots, ids, i-1, n);
    for (size_t i = n; i > 1; --i) {
        size_t last = ids[i-1];
        ids[i-1] = ids[0];
        ids[0] = last;
        sift(p->slots, ids, 0, i-1);
    }
    return n;
}
