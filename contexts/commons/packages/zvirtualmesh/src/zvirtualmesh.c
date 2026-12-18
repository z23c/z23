/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvirtualmesh/zvirtualmesh.h"
#include <math.h>
#include <string.h>

static double norm(double x, double y, double z)
{
    return sqrt(x*x + y*y + z*z);
}

static bool valid_cluster(const zvm_cluster *c)
{
    return c->triangles && isfinite(c->radius) && c->radius >= 0 &&
           isfinite(c->error) && c->error >= 0 && isfinite(c->center[0]) &&
           isfinite(c->center[1]) && isfinite(c->center[2]);
}

/* Expand to enclose both spheres, retaining the larger if nested. */
static void include_sphere(zvm_group *g, const double p[3], double radius, double error)
{
    double d = norm(p[0]-g->center[0], p[1]-g->center[1], p[2]-g->center[2]);
    if (error > g->error) g->error = error;
    if (d + radius <= g->radius) return;
    if (d + g->radius <= radius) {
        memcpy(g->center, p, sizeof g->center);
        g->radius = radius;
        return;
    }
    double r = (d + radius + g->radius) / 2;
    double old[3];
    memcpy(old, g->center, sizeof old);
    for (unsigned i = 0; i < 3; ++i)
        g->center[i] += (p[i] - g->center[i]) * ((r - g->radius) / d);
    /* Recheck both distances at the rounded center. */
    const double *c = g->center;
    double a = norm(old[0]-c[0], old[1]-c[1], old[2]-c[2]) + g->radius;
    double b = norm(p[0]-c[0], p[1]-c[1], p[2]-c[2]) + radius;
    g->radius = fmax(a, b);
}

static bool build_group(zvm_hierarchy *m, unsigned i, zvm_group_spec s,
                        const zvm_cluster *input, unsigned remaining)
{
    if (!s.clusters || s.clusters > remaining || s.first_child > i ||
        s.children > i - s.first_child) return false;
    zvm_group *g = &m->group[i];
    g->spec = s;
    g->first_cluster = m->count;
    g->parent = ZVM_MAX;
    g->radius = -1;
    for (unsigned j = 0; j < s.clusters; ++j) {
        const zvm_cluster *c = &input[m->count];
        if (!valid_cluster(c) || (!s.children && c->error != 0)) return false;
        double p[] = {c->center[0], c->center[1], c->center[2]};
        if (!j) memcpy(g->center, p, sizeof p);
        include_sphere(g, p, c->radius, c->error);
        m->cluster[m->count++] = *c;
    }
    for (unsigned j = 0; j < s.children; ++j) {
        zvm_group *child = &m->group[s.first_child + j];
        if (child->parent != ZVM_MAX) return false;
        child->parent = i;
        include_sphere(g, child->center, child->radius, child->error);
    }
    return true;
}

bool zvm_build_hierarchy(zvm_hierarchy *out, const zvm_cluster *clusters,
                         unsigned count, const zvm_group_spec *spec, unsigned groups)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!clusters || !spec || !groups || groups > count || count > ZVM_MAX) return false;
    unsigned links = 0;
    for (unsigned i = 0; i < groups; ++i) {
        if (!build_group(out, i, spec[i], clusters, count - out->count)) goto fail;
        links += spec[i].children;
    }
    if (links != groups - 1 || out->count != count) goto fail;
    out->groups = groups;
    return true;
fail:
    memset(out, 0, sizeof *out);
    return false;
}

static bool valid_view(const zvm_view *v)
{
    if (!v || v->planes > ZVM_PLANES || !isfinite(v->scale) || v->scale <= 0 ||
        !isfinite(v->threshold) || v->threshold < 0) return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(v->eye[i])) return false;
    for (unsigned i = 0; i < v->planes; ++i) {
        const float *p = v->plane[i];
        double length = norm(p[0], p[1], p[2]);
        if (!isfinite(p[3]) || !isfinite(length) || length <= 0) return false;
    }
    return true;
}

static bool visible(const zvm_view *v, const double c[3], double radius)
{
    for (unsigned i = 0; i < v->planes; ++i) {
        const float *p = v->plane[i];
        double side = p[0]*c[0] + p[1]*c[1] + p[2]*c[2] + p[3];
        if (side < -radius * norm(p[0], p[1], p[2])) return false;
    }
    return true;
}

static bool refine(const zvm_group *g, const zvm_view *v)
{
    double d = norm(g->center[0]-v->eye[0], g->center[1]-v->eye[1],
                    g->center[2]-v->eye[2]);
    return g->error > 0 && (d <= g->radius ||
           g->error * v->scale > v->threshold * (d - g->radius));
}

static bool valid_size(const zvm_hierarchy *m)
{
    return m && m->groups && m->groups <= m->count && m->count <= ZVM_MAX;
}

static bool valid_group_range(const zvm_group *g, unsigned count)
{
    return g->parent <= ZVM_MAX && g->first_cluster <= count &&
           g->spec.clusters <= count - g->first_cluster;
}

bool zvm_select_detail(zvm_cut *out, const zvm_hierarchy *m, const zvm_view *v)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!valid_size(m) || !valid_view(v)) return false;
    bool descend[ZVM_MAX + 1] = {[ZVM_MAX] = true};
    bool selected[ZVM_MAX] = {false};
    for (unsigned i = m->groups; i-- > 0;) {
        const zvm_group *g = &m->group[i];
        if (!valid_group_range(g, m->count)) return false;
        if (!descend[g->parent] || !visible(v, g->center, g->radius)) continue;
        descend[i] = refine(g, v);
        if (!descend[i])
            for (unsigned j = 0; j < g->spec.clusters; ++j)
                selected[g->first_cluster + j] = true;
    }
    for (unsigned i = 0; i < m->count; ++i) {
        if (!selected[i]) continue;
        const zvm_cluster *c = &m->cluster[i];
        double p[] = {c->center[0], c->center[1], c->center[2]};
        if (visible(v, p, c->radius)) out->index[out->count++] = i;
    }
    return true;
}

static bool valid_cache(const zvm_cache *c)
{
    return c && c->budget && c->budget <= ZVM_PAGES &&
           c->resident <= c->budget && c->pending <= ZVM_PAGES;
}

static unsigned find_page(const zvm_page *pages, unsigned n, uint32_t id)
{
    for (unsigned i = 0; i < n; ++i)
        if (pages[i].id == id) return i;
    return n;
}

static void remove_page(zvm_page *pages, unsigned *n, unsigned i)
{
    --*n;
    memmove(pages+i, pages+i+1, (*n-i) * sizeof *pages);
    pages[*n] = (zvm_page){0};
}

static void prioritize(zvm_cache *c, unsigned i, zvm_page page)
{
    while (i) {
        zvm_page prev = c->queue[i-1];
        if (prev.priority > page.priority ||
            (prev.priority == page.priority && prev.id < page.id)) break;
        c->queue[i--] = prev;
    }
    c->queue[i] = page;
}

bool zvm_request_page(zvm_cache *c, uint32_t id, uint32_t priority, bool pin)
{
    if (!valid_cache(c)) return false;
    unsigned i = find_page(c->lru, c->resident, id);
    if (i < c->resident) {
        zvm_page page = c->lru[i];
        if (pin && page.pins == UINT32_MAX) return false;
        page.pins += pin;
        remove_page(c->lru, &c->resident, i);
        c->lru[c->resident++] = page;
        return true;
    }
    i = find_page(c->queue, c->pending, id);
    if (i == ZVM_PAGES) return false;
    zvm_page page = {.id = id};
    if (i < c->pending) page = c->queue[i];
    if (pin && page.pins == UINT32_MAX) return false;
    page.pins += pin;
    if (priority > page.priority) page.priority = priority;
    if (i == c->pending) ++c->pending;
    prioritize(c, i, page);
    return true;
}

bool zvm_unpin(zvm_cache *c, uint32_t id)
{
    if (!valid_cache(c)) return false;
    unsigned i = find_page(c->lru, c->resident, id);
    zvm_page *page;
    if (i < c->resident) page = &c->lru[i];
    else {
        i = find_page(c->queue, c->pending, id);
        if (i == c->pending) return false;
        page = &c->queue[i];
    }
    if (!page->pins) return false;
    --page->pins;
    return true;
}

bool zvm_evict(zvm_cache *c, uint32_t *evicted)
{
    if (!evicted) return false;
    *evicted = 0;
    if (!valid_cache(c)) return false;
    for (unsigned i = 0; i < c->resident; ++i) {
        if (c->lru[i].pins) continue;
        *evicted = c->lru[i].id;
        remove_page(c->lru, &c->resident, i);
        return true;
    }
    return false;
}

bool zvm_stream(zvm_cache *c, uint32_t *loaded)
{
    if (!loaded) return false;
    *loaded = 0;
    if (!valid_cache(c) || !c->pending) return false;
    uint32_t victim;
    if (c->resident == c->budget && !zvm_evict(c, &victim)) return false;
    zvm_page page = c->queue[0];
    remove_page(c->queue, &c->pending, 0);
    page.priority = 0;
    c->lru[c->resident++] = page;
    *loaded = page.id;
    return true;
}

unsigned zvm_resident_pages(const zvm_cache *c)
{
    return valid_cache(c) ? c->resident : 0;
}

static uint64_t hash_word(uint64_t h, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        h = (h ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

uint64_t zvm_digest(const zvm_cache *c)
{
    if (!valid_cache(c)) return 0;
    uint64_t h = hash_word(UINT64_C(14695981039346656037), c->budget);
    h = hash_word(hash_word(h, c->resident), c->pending);
    for (unsigned i = 0; i < c->resident + c->pending; ++i) {
        const zvm_page *p = i < c->resident ? &c->lru[i] : &c->queue[i-c->resident];
        h = hash_word(hash_word(hash_word(h, p->id), p->pins), p->priority);
    }
    return h;
}
