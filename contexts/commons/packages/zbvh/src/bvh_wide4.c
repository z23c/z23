/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static unsigned expand(const struct zbvh_node *v, uint32_t i, uint32_t *out)
{
    if (v[i].count) {
        out[0] = i;
        return 1;
    }
    out[0] = v[i].left_or_first;
    out[1] = out[0] + 1;
    return 2;
}

static int32_t flatten(struct zbvh_wide4 *w, uint32_t cap, const struct zbvh_node *v, uint32_t i)
{
    if (w->node_count == cap) return -1;
    int32_t index = (int32_t)w->node_count++;
    struct zbvh_node4 *n = w->nodes + index;
    *n = (struct zbvh_node4){};
    uint32_t first[2], lanes[4];
    unsigned width = expand(v, i, first), used = 0;
    for (unsigned j = 0; j < width; ++j)
        used += expand(v, first[j], lanes + used);
    for (unsigned j = 0; j < used; ++j) {
        const struct zbvh_node *b = v + lanes[j];
        n->min_x[j] = b->min[0];
        n->min_y[j] = b->min[1];
        n->min_z[j] = b->min[2];
        n->max_x[j] = b->max[0];
        n->max_y[j] = b->max[1];
        n->max_z[j] = b->max[2];
        n->count[j] = b->count;
        if (b->count) n->child[j] = -(int32_t)b->left_or_first - 1;
        else {
            n->child[j] = flatten(w, cap, v, lanes[j]);
            if (n->child[j] < 0) return -1;
        }
    }
    return index;
}

bool zbvh_wide4_build(struct zbvh_wide4 *w, struct zbvh_node4 *nodes, uint32_t cap,
                      const struct zbvh_tree *t)
{
    if (!w) return false;
    *w = (struct zbvh_wide4){};
    if (!t || !matches(t, t->prim_count) || t->prim_count > INT32_MAX) return false;
    if (!t->prim_count) return true;
    struct zbvh_wide4 tmp = {nodes, t->prim_indices, 0, t->prim_count};
    if (!nodes || flatten(&tmp, cap, t->nodes, 0) < 0) return false;
    *w = tmp;
    return true;
}

struct cast {
    struct trace q;
    const struct zbvh_aabb *boxes;
    const uint32_t *ids;
    uint32_t visits;
};

static void span(struct cast *c, uint32_t first, uint32_t count)
{
    struct zbvh_hit *h = c->q.hit;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t id = c->ids[first+i];
        struct zbvh_node b = box_node(c->boxes[id]);
        double d = entry(&b, &c->q);
        if (d > c->q.limit || (d == c->q.limit && h->hit && id >= h->prim_index)) continue;
        c->q.limit = d;
        *h = (struct zbvh_hit){true, (float)d, 0, 0, id, id};
    }
}

static void wide(struct cast *c, const struct zbvh_node4 *base, const struct zbvh_node4 *n)
{
    ++c->visits;
    double d[4];
    unsigned order[4], used = 0;
    for (unsigned i = 0; i < 4; ++i) {
        struct zbvh_node b = {.min = {n->min_x[i],n->min_y[i],n->min_z[i]},
                              .max = {n->max_x[i],n->max_y[i],n->max_z[i]}};
        d[i] = entry(&b, &c->q);
    }
    for (unsigned i = 0; i < 4; ++i) {
        if (!n->child[i] || d[i] > c->q.limit) continue;
        unsigned j = used++;
        while (j && d[order[j-1]] > d[i]) {
            order[j] = order[j-1];
            --j;
        }
        order[j] = i;
    }
    for (unsigned j = 0; j < used; ++j) {
        unsigned i = order[j];
        if (d[i] > c->q.limit) break;
        if (n->count[i]) span(c, (uint32_t)(-n->child[i]-1), n->count[i]);
        else wide(c, base, base + n->child[i]);
    }
}

static void binary(struct cast *c, const struct zbvh_node *v, uint32_t index)
{
    const struct zbvh_node *n = v + index;
    uint32_t a = n->left_or_first;
    if (n->count) {
        span(c, a, n->count);
        return;
    }
    c->visits += 2;
    double x = entry(v+a, &c->q), y = entry(v+a+1, &c->q);
    if (x <= y) {
        if (x <= c->q.limit) binary(c, v, a);
        if (y <= c->q.limit) binary(c, v, a+1);
    } else {
        if (y <= c->q.limit) binary(c, v, a+1);
        if (x <= c->q.limit) binary(c, v, a);
    }
}

bool zbvh_raycast(const struct zbvh_tree *t, const struct zbvh_aabb *boxes, uint32_t count,
                  struct zbvh_ray ray, struct zbvh_hit *hit, uint32_t *visits)
{
    if (visits) *visits = 0;
    if (!hit) return false;
    *hit = (struct zbvh_hit){};
    if (!matches(t,count) || !count || !boxes || !valid_ray(ray)) return false;
    struct cast c = {{ray, ray.t_max, hit}, boxes, t->prim_indices, 1};
    if (entry(t->nodes, &c.q) <= c.q.limit) binary(&c, t->nodes, 0);
    if (visits) *visits = c.visits;
    return hit->hit;
}

bool zbvh_wide4_raycast(const struct zbvh_wide4 *w, const struct zbvh_aabb *boxes, uint32_t count,
                        struct zbvh_ray ray, struct zbvh_hit *hit, uint32_t *visits)
{
    if (visits) *visits = 0;
    if (!hit) return false;
    *hit = (struct zbvh_hit){};
    if (!w || !count || count != w->prim_count || !boxes || !valid_ray(ray)) return false;
    struct cast c = {{ray, ray.t_max, hit}, boxes, w->prim_indices, 0};
    wide(&c, w->nodes, w->nodes);
    if (visits) *visits = c.visits;
    return hit->hit;
}
