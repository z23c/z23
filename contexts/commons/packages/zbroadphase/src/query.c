/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* First node after the entire subtree in depth-first order. */
static uint32_t after(const zb_node *n, uint32_t i)
{
    while (n[i].parent != ZB_NONE) {
        uint32_t p = n[i].parent;
        if (n[p].child[0] == i) return n[p].child[1];
        i = p;
    }
    return ZB_NONE;
}

static bool overlap(zb_box a, zb_box b)
{
    for (int k = 0; k < 3; ++k)
        if (a.lo[k] > b.hi[k] || b.lo[k] > a.hi[k]) return false;
    return true;
}

static zb_id handle(const zb_node *n, uint32_t i)
{
    return (zb_id){i, n[i].generation};
}

static size_t collect(const zb_node *n, uint32_t a, zb_pair *out, size_t cap, size_t total)
{
    uint32_t i = after(n, a);
    while (i != ZB_NONE) {
        if (n[i].height) {
            i = overlap(n[a].tight, n[i].fat) ? n[i].child[0] : after(n, i);
            continue;
        }
        if (overlap(n[a].tight, n[i].tight)) {
            if (total == SIZE_MAX - 1) return SIZE_MAX;
            if (total < cap) {
                zb_id x = handle(n, a), y = handle(n, i);
                out[total] = a < i ? (zb_pair){x,y} : (zb_pair){y,x};
            }
            ++total;
        }
        i = after(n, i);
    }
    return total;
}

size_t zb_pairs(const zb_tree *t, zb_pair *out, size_t cap)
{
    if (!t || !t->nodes || cap > SIZE_MAX / sizeof *out ||
        (cap && (!out || !outside(t, out, cap * sizeof *out)))) return SIZE_MAX;
    size_t total = 0;
    const zb_node *n = t->nodes;
    for (uint32_t i = t->root; i != ZB_NONE;) {
        if (n[i].height) i = n[i].child[0];
        else {
            total = collect(n, i, out, cap, total);
            if (total == SIZE_MAX) break;
            i = after(n, i);
        }
    }
    return total;
}

static bool normal(const double v[3])
{
    return bounded(v[0]) && bounded(v[1]) && bounded(v[2]) &&
           (v[0] != 0 || v[1] != 0 || v[2] != 0);
}

zb_query zb_cast(const zb_tree *t, zb_ray r)
{
    if (!t || !t->nodes || !normal(r.direction.v) || !bounded(r.limit) || r.limit < 0)
        return (zb_query){0};
    for (int i = 0; i < 3; ++i)
        if (!bounded(r.origin.v[i])) return (zb_query){0};
    return (zb_query){t, t->revision, t->root, true, {.ray = r}};
}

zb_query zb_cull(const zb_tree *t, zb_frustum f)
{
    if (!t || !t->nodes) return (zb_query){0};
    for (int i = 0; i < 6; ++i)
        if (!normal(f.planes[i].n) || !bounded(f.planes[i].offset)) return (zb_query){0};
    return (zb_query){t, t->revision, t->root, false, {.view = f}};
}

static double parameter(double delta, double direction)
{
    if (fabs(direction) < 1e-160 && fabs(delta) > 1e141 * fabs(direction))
        return (delta > 0) == (direction > 0) ? 1e141 : -1e141;
    return delta / direction;
}

static bool slab(const zb_ray *r, zb_box b)
{
    double near = 0, far = r->limit;
    for (int k = 0; k < 3; ++k) {
        double o = r->origin.v[k], d = r->direction.v[k];
        if (d == 0) {
            if (o < b.lo[k] || o > b.hi[k]) return false;
            continue;
        }
        double a = ((d > 0 ? b.lo[k] : b.hi[k]) - o);
        double z = ((d > 0 ? b.hi[k] : b.lo[k]) - o);
        double start = parameter(a, d), end = parameter(z, d);
        if (start > near) near = start;
        if (end < far) far = end;
        if (near > far) return false;
    }
    return true;
}

static bool visible(const zb_frustum *f, zb_box b)
{
    for (int j = 0; j < 6; ++j) {
        const zb_plane *p = &f->planes[j];
        double distance = p->offset;
        for (int k = 0; k < 3; ++k)
            distance += p->n[k] * (p->n[k] < 0 ? b.lo[k] : b.hi[k]);
        if (distance < 0) return false;
    }
    return true;
}

zb_id zb_next(zb_query *c)
{
    if (!c || !c->tree || !outside(c->tree, c, sizeof *c) ||
        c->revision != c->tree->revision || c->next >= c->tree->capacity) return missing;
    const zb_node *n = c->tree->nodes;
    while (c->next != ZB_NONE) {
        uint32_t i = c->next;
        zb_box b = n[i].height ? n[i].fat : n[i].tight;
        bool hit = c->is_ray ? slab(&c->ray, b) : visible(&c->view, b);
        if (hit && n[i].height) c->next = n[i].child[0];
        else {
            c->next = after(n, i);
            if (hit) return handle(n, i);
        }
    }
    return missing;
}

zb_quality zb_measure(const zb_tree *t)
{
    if (!t || !t->nodes || !t->count) return (zb_quality){0};
    const zb_node *n = t->nodes;
    double sum = 0, root = area(n[t->root].fat);
    for (uint32_t i = t->root; i != ZB_NONE;) {
        sum += area(n[i].fat);
        i = n[i].height ? n[i].child[0] : after(n, i);
    }
    return (zb_quality){n[t->root].height, root ? sum / root : 1};
}

static uint64_t mix(uint64_t h, uint64_t x)
{
    return (h ^ x) * UINT64_C(1099511628211);
}

static uint64_t number(uint64_t h, double x)
{
    union { double d; uint64_t u; } value = {.d = x == 0 ? 0 : x};
    return mix(h, value.u);
}

static uint64_t bounds(uint64_t h, zb_box b)
{
    for (int k = 0; k < 3; ++k)
        h = number(number(h, b.lo[k]), b.hi[k]);
    return h;
}

uint64_t zb_digest(const zb_tree *t)
{
    if (!t || !t->nodes) return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037), t->capacity);
    h = number(number(h, t->margin), t->prediction);
    h = mix(mix(mix(h, t->root), t->spare), t->revision);
    for (uint32_t i = 0; i < t->capacity; ++i) {
        const zb_node *p = &t->nodes[i];
        h = mix(mix(mix(h, p->generation), p->height), p->parent);
        if (p->height == ZB_NONE) continue;
        h = bounds(h, p->fat);
        if (p->height) h = mix(mix(h, p->child[0]), p->child[1]);
        else h = bounds(h, p->tight);
    }
    return h;
}
