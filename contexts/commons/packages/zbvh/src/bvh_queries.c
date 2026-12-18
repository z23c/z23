/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool visible(const struct zbvh_node *n, const struct zbvh_frustum *f)
{
    for (unsigned i = 0; i < 6; ++i) {
        struct zbvh_vec3 p = f->planes[i].normal;
        double d = (double)p.x * (p.x < 0 ? n->min[0] : n->max[0])
                 + (double)p.y * (p.y < 0 ? n->min[1] : n->max[1])
                 + (double)p.z * (p.z < 0 ? n->min[2] : n->max[2]);
        if (d + f->planes[i].offset < 0) return false;
    }
    return true;
}

static bool within(const struct zbvh_node *n, const struct zbvh_sphere *s)
{
    double c[] = {s->center.x, s->center.y, s->center.z};
    double sum = 0;
    for (unsigned i = 0; i < 3; ++i) {
        double d = c[i] < n->min[i] ? n->min[i] - c[i] :
                   c[i] > n->max[i] ? c[i] - n->max[i] : 0;
        sum += d*d;
    }
    return sum <= (double)s->radius * s->radius;
}

static uint32_t query(const struct zbvh_dyn_tree *t, const struct zbvh_frustum *f,
                      const struct zbvh_sphere *s, uint32_t *ids, uint32_t cap)
{
    if (!t || t->root < 0 || (cap && !ids)) return 0;
    int32_t stack[levels] = {t->root};
    unsigned top = 1;
    uint32_t count = 0;
    while (top) {
        const struct zbvh_dyn_node *n = t->nodes + stack[--top];
        const struct zbvh_node *b = n->height ? &n->fat : &n->tight;
        if (!(f ? visible(b, f) : within(b, s))) continue;
        if (n->height) {
            stack[top++] = n->child[0];
            stack[top++] = n->child[1];
        } else {
            if (count < cap) ids[count] = n->id;
            ++count;
        }
    }
    return count;
}

uint32_t zbvh_dyn_query_frustum(const struct zbvh_dyn_tree *t, const struct zbvh_frustum *f,
                                uint32_t *ids, uint32_t cap)
{
    if (!f) return 0;
    for (unsigned i = 0; i < 6; ++i)
        if (!finite_vec(f->planes[i].normal) || !isfinite(f->planes[i].offset)) return 0;
    return query(t, f, NULL, ids, cap);
}

uint32_t zbvh_dyn_query_sphere(const struct zbvh_dyn_tree *t, struct zbvh_sphere s,
                               uint32_t *ids, uint32_t cap)
{
    if (!finite_vec(s.center) || !isfinite(s.radius) || s.radius < 0) return 0;
    return query(t, NULL, &s, ids, cap);
}

static bool batch(const struct zbvh_dyn_tree *t, const struct zbvh_frustum *f,
                  const struct zbvh_sphere *s, uint32_t count, uint32_t *ids,
                  uint32_t cap, uint32_t *totals)
{
    if (!t || (count && (!totals || (!f && !s)))) return false;
    if (count && cap && (!ids || count > SIZE_MAX / sizeof *ids / cap)) return false;
    for (uint32_t i = 0; i < count; ++i) {
        totals[i] = f ? zbvh_dyn_query_frustum(t, f+i, ids, cap)
                      : zbvh_dyn_query_sphere(t, s[i], ids, cap);
        if (cap) ids += cap;
    }
    return true;
}

bool zbvh_dyn_query_frustum_batch(const struct zbvh_dyn_tree *t, const struct zbvh_frustum *f,
                                  uint32_t count, uint32_t *ids, uint32_t cap, uint32_t *totals)
{
    return batch(t, f, NULL, count, ids, cap, totals);
}

bool zbvh_dyn_query_sphere_batch(const struct zbvh_dyn_tree *t, const struct zbvh_sphere *s,
                                 uint32_t count, uint32_t *ids, uint32_t cap, uint32_t *totals)
{
    return batch(t, NULL, s, count, ids, cap, totals);
}
