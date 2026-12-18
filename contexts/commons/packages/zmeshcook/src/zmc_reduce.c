/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_internal.h"

#include <math.h>

static uint32_t gather_vertex(struct zmc_build *b, zsim_mesh *m, uint32_t id)
{
    struct zmc_scratch *s = b->s;
    uint32_t local = s->remap[id];
    if (local != ZMC_NONE) return local;
    local = (uint32_t)m->vertices++;
    s->remap[id] = local;
    s->global_id[local] = id;
    struct zmsh_vec3 p = s->positions[id];
    s->points[local] = (zsim_point){{p.x, p.y, p.z}};
    const uint8_t *locks = b->mesh->locked_vertices;
    s->locked[local] = s->owner[id] == SHARED_VERTEX || (locks && locks[id]);
    return local;
}

static void gather_group(struct zmc_build *b, zsim_mesh *m, const struct zmc_group *g)
{
    for (uint32_t i = 0; i < g->cluster_count; ++i) {
        const struct zmc_cluster *c = b->out->clusters + g->first_cluster+i;
        for (uint32_t j = 0; j < c->triangle_count; ++j) {
            const uint8_t *t = c->triangle + 3*j;
            zsim_face *f = m->faces + m->triangles++;
            for (unsigned k = 0; k < 3; ++k)
                f->v[k] = gather_vertex(b, m, c->vertex_id[t[k]]);
        }
    }
}

static unsigned orientation(const zsim_mesh *m, const zsim_face *f)
{
    const float *a = m->points[f->v[0]].xyz, *b = m->points[f->v[1]].xyz;
    const float *c = m->points[f->v[2]].xyz;
    unsigned mask = 0;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = (i+1)%3, k = (i+2)%3;
        double det = ((double)b[j]-a[j])*((double)c[k]-a[k]) -
                     ((double)b[k]-a[k])*((double)c[j]-a[j]);
        if (det > 0) mask |= 1u << i;
        if (det < 0) mask |= 8u << i;
    }
    return mask;
}

static unsigned common_orientation(const zsim_mesh *m)
{
    unsigned mask = 63;
    for (size_t i = 0; i < m->triangles && mask; ++i) mask &= orientation(m, m->faces+i);
    return mask;
}

static void gather(struct zmc_build *b, zsim_mesh *m, const struct zmc_group *g)
{
    m->vertices = m->triangles = 0;
    for (uint32_t i = 0; i < g->child_count; ++i)
        gather_group(b, m, b->out->groups + g->child[i]);
    for (size_t i = 0; i < m->vertices; ++i) b->s->remap[b->s->global_id[i]] = ZMC_NONE;
}

static float coordinate(struct zmsh_vec3 p, unsigned axis)
{
    const float v[] = {p.x, p.y, p.z};
    return v[axis];
}

static bool reduce_projection(struct zmc_build *b, zsim_mesh *m, const struct zmc_group *g,
                              unsigned projection, zsim_result *result)
{
    gather(b, m, g);
    unsigned axis = 0;
    while (!((9u << axis) & projection)) ++axis;
    float low = m->points[0].xyz[axis], high = low;
    for (size_t i = 0; i < m->vertices; ++i) {
        float *v = m->points[i].xyz+axis;
        low = fminf(low, *v);
        high = fmaxf(high, *v);
        *v = 0;
    }
    if (!zsim_simplify(m, (m->triangles+1)/2, 1, result)) return false;
    for (size_t i = 0; i < m->vertices; ++i)
        m->points[i].xyz[axis] = coordinate(b->s->positions[b->s->global_id[i]], axis);
    if ((common_orientation(m) & projection) == projection) {
        /* Both surfaces cover the same projection and stay within this height range. */
        result->distance_bound = fmax(result->distance_bound, (double)high-low);
    } else {
        gather(b, m, g);
        *result = (zsim_result){0};
    }
    return true;
}

static bool reduce(struct zmc_build *b, struct zmc_group *g, zsim_result *result)
{
    struct zmc_scratch *s = b->s;
    zsim_mesh m = {
        .points = s->points, .faces = s->faces, .locked_vertex_mask = s->locked,
        .work = s->work, .capacity = 3 * ZMC_REDUCE_TRIANGLES
    };
    gather(b, &m, g);
    unsigned projection = common_orientation(&m);
    if (!zsim_simplify(&m, (m.triangles+1)/2, 1, result)) return false;
    /* Preserve injective coordinate projections for heightfield patches. */
    if (projection && (common_orientation(&m) & projection) != projection &&
        !reduce_projection(b, &m, g, projection, result)) return false;
    for (size_t i = 0; i < m.vertices; ++i) {
        const float *p = m.points[i].xyz;
        s->reduced_positions[i] = s->positions[s->global_id[i]] = (struct zmsh_vec3){p[0], p[1], p[2]};
    }
    for (size_t i = 0; i < m.triangles; ++i)
        for (unsigned k = 0; k < 3; ++k) s->reduced_indices[3*i+k] = m.faces[i].v[k];
    g->triangle_count = (uint32_t)m.triangles;
    return zmc_reorder(s, s->reduced_indices, 3*g->triangle_count, (uint32_t)m.vertices) &&
           zmc_emit_clusters(b, 3*g->triangle_count, (uint32_t)m.vertices, &g->cluster_count);
}

static double quantization_bound(const struct zml_bounds *c)
{
    double magnitude = fmax(fabs(c->center[0]), fmax(fabs(c->center[1]), fabs(c->center[2])));
    /* A half step on each axis plus a margin for binary32 frame and decoding. */
    return 0.001*c->radius + 0x1p-20*(magnitude + c->radius) + 0x1p-145;
}

static bool enclose(struct zmc_build *b, struct zmc_group *g, zsim_result result)
{
    zsim_cluster children[ZMC_MAX_CHILDREN];
    for (uint32_t i = 0; i < g->child_count; ++i)
        children[i] = b->out->groups[g->child[i]].bounds;
    if (!zsim_parent(children, g->child_count, result.peak_qem, result.distance_bound,
                     &g->bounds)) return false;
    g->reduction_error = fmax(sqrt(result.peak_qem), result.distance_bound);
    double quantization = 0;
    for (uint32_t i = 0; i < g->cluster_count; ++i) {
        const struct zml_bounds *c = &b->out->clusters[g->first_cluster+i].bounds;
        double x = g->bounds.center[0]-c->center[0], y = g->bounds.center[1]-c->center[1];
        double z = g->bounds.center[2]-c->center[2];
        quantization = fmax(quantization, quantization_bound(c));
        double r = sqrt(x*x + y*y + z*z) + c->radius;
        g->bounds.radius = fmax(g->bounds.radius, nextafter(r * (1 + 0x1p-49), INFINITY));
    }
    g->bounds.error = nextafter(g->bounds.error + quantization, INFINITY);
    return isfinite(g->bounds.radius) && isfinite(g->bounds.error);
}

bool zmc_reduce_batch(struct zmc_build *b, const struct zmc_batch *batch, uint32_t *id)
{
    struct zmc_hierarchy *out = b->out;
    *id = b->s->active[batch->member[0]];
    if (batch->count == 1) return true;
    if (out->group_count == out->group_capacity) return false;
    struct zmc_group g = {
        .first_cluster = out->cluster_count, .parent = ZMC_NONE, .child_count = batch->count
    };
    for (uint32_t i = 0; i < batch->count; ++i) {
        g.child[i] = b->s->active[batch->member[i]];
        uint32_t level = out->groups[g.child[i]].level;
        if (g.level <= level) g.level = level + 1;
    }
    zsim_result result;
    if (!reduce(b, &g, &result) || !enclose(b, &g, result)) return false;
    *id = out->group_count++;
    out->groups[*id] = g;
    for (uint32_t i = 0; i < batch->count; ++i) out->groups[g.child[i]].parent = *id;
    if (out->level_count <= g.level) out->level_count = g.level + 1;
    return true;
}
