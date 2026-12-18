/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_internal.h"
#include "zmeshopt/zmeshopt.h"

#include <math.h>
#include <string.h>

static bool finite_point(struct zmsh_vec3 p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static bool accumulate_normal(const struct zmsh_vec3 *positions, double (*sum)[3],
                              const uint32_t *t)
{
    struct zmsh_vec3 a = positions[t[0]], b = positions[t[1]], c = positions[t[2]];
    double u[] = {(double)b.x-a.x, (double)b.y-a.y, (double)b.z-a.z};
    double v[] = {(double)c.x-a.x, (double)c.y-a.y, (double)c.z-a.z};
    double n[] = {u[1]*v[2]-u[2]*v[1], u[2]*v[0]-u[0]*v[2], u[0]*v[1]-u[1]*v[0]};
    if (n[0] == 0 && n[1] == 0 && n[2] == 0) return false;
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned j = 0; j < 3; ++j) sum[t[i]][j] += n[j];
    return true;
}

static struct zmsh_vec3 unit(const double n[3], struct zmsh_vec3 fallback)
{
    double len = sqrt(n[0]*n[0] + n[1]*n[1] + n[2]*n[2]);
    if (!len) return fallback;
    return (struct zmsh_vec3){(float)(n[0]/len), (float)(n[1]/len), (float)(n[2]/len)};
}

static bool prepare_normals(const struct zmc_mesh *m, struct zmc_scratch *s)
{
    memset(s->normal_sum, 0, m->vertex_count * sizeof *s->normal_sum);
    for (uint32_t i = 0; i < m->triangle_count; ++i) {
        const uint32_t *t = m->indices + 3*i;
        for (unsigned j = 0; j < 3; ++j)
            if (t[j] >= m->vertex_count) return false;
        if (!accumulate_normal(m->positions, s->normal_sum, t)) return false;
    }
    for (uint32_t i = 0; i < m->vertex_count; ++i)
        s->normals[i] = unit(s->normal_sum[i], (struct zmsh_vec3){0, 0, 1});
    return true;
}

bool zmc_prepare(struct zmc_build *b)
{
    struct zmc_scratch *s = b->s;
    const struct zmc_mesh *m = b->mesh;
    for (uint32_t i = 0; i < m->vertex_count; ++i)
        if (!finite_point(m->positions[i])) return false;
    if (!prepare_normals(m, s) || !zmc_adjacency(b, true)) return false;
    memcpy(s->positions, m->positions, m->vertex_count * sizeof *s->positions);
    memset(s->vertex_cluster, 0xff, m->vertex_count * sizeof *s->vertex_cluster);
    memset(s->remap, 0xff, m->vertex_count * sizeof *s->remap);
    return zmc_reorder(s, m->indices, 3*m->triangle_count, m->vertex_count);
}

bool zmc_reorder(struct zmc_scratch *s, const uint32_t *indices, uint32_t count, uint32_t vertices)
{
    struct zmeshopt_reorder_scratch reorder = {
        .offset = s->offsets, .adj = s->adjacency, .live = s->live,
        .cpos = s->cache_position, .score = s->scores, .emitted = s->emitted
    };
    return zmeshopt_reorder(indices, count, vertices,
                            &reorder, s->ordered) == ZMESHOPT_OK;
}

static void mark_vertex(struct zmc_build *b, uint32_t cluster, uint32_t slot, bool grouped)
{
    struct zmc_scratch *s = b->s;
    struct zmc_cluster *c = b->out->clusters + cluster;
    uint32_t id = c->vertex_id[slot], previous = s->vertex_cluster[id];
    if (previous != ZMC_NONE) {
        b->out->clusters[previous].exact |= UINT64_C(1) << s->vertex_slot[id];
        c->exact |= UINT64_C(1) << slot;
    }
    if ((grouped && s->owner[id] == SHARED_VERTEX) ||
        (b->mesh->locked_vertices && b->mesh->locked_vertices[id]))
        c->exact |= UINT64_C(1) << slot;
    s->vertex_cluster[id] = cluster;
    s->vertex_slot[id] = slot;
}

static void mark_open_edges(struct zmc_cluster *c)
{
    uint64_t forward[ZMESHLET_MAX_VERTS] = {0}, reverse[ZMESHLET_MAX_VERTS] = {0};
    for (uint32_t i = 0; i < c->triangle_count; ++i) {
        const uint8_t *t = c->triangle + 3*i;
        for (unsigned k = 0; k < 3; ++k) {
            unsigned a = t[k], b = t[(k+1)%3];
            forward[a] |= UINT64_C(1) << b;
            reverse[b] |= UINT64_C(1) << a;
        }
    }
    for (uint32_t i = 0; i < c->vertex_count; ++i) {
        uint64_t edges = forward[i] ^ reverse[i];
        if (edges) c->exact |= edges | (UINT64_C(1) << i);
    }
}

static bool save_cluster(struct zmc_build *b, const struct zmsh_meshlet *m, uint32_t id,
                         const uint32_t *mapping)
{
    struct zmc_scratch *s = b->s;
    struct zmc_cluster *c = b->out->clusters + id;
    c->group = b->out->group_count;
    c->vertex_count = m->vert_count;
    c->triangle_count = m->tri_count;
    c->exact = 0;
    memcpy(c->triangle, s->packed_triangles + m->tri_offset, 3*m->tri_count);
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        uint32_t local = s->packed_ids[m->vert_offset+i];
        uint32_t v = mapping ? mapping[local] : local;
        c->vertex_id[i] = v;
        c->position[i] = s->positions[v];
        c->normal[i] = mapping ? unit(s->normal_sum[local], s->normals[v]) : s->normals[v];
        mark_vertex(b, id, i, mapping != NULL);
    }
    mark_open_edges(c);
    struct zml_cluster_view view = {
        s->positions, b->mesh->vertex_count, c->vertex_id, c->vertex_count,
        c->triangle, c->triangle_count
    };
    return zml_compute_bounds(&view, &c->bounds);
}

bool zmc_emit_clusters(struct zmc_build *b, uint32_t count, uint32_t local_vertices,
                       uint32_t *emitted)
{
    struct zmc_scratch *s = b->s;
    uint32_t verts, bytes, first = b->out->cluster_count;
    const struct zmsh_vec3 *positions = local_vertices ? s->reduced_positions : s->positions;
    uint32_t vertices = local_vertices ? local_vertices : b->mesh->vertex_count;
    const uint32_t *mapping = local_vertices ? s->global_id : NULL;
    if (local_vertices) {
        memset(s->normal_sum, 0, local_vertices * sizeof *s->normal_sum);
        for (uint32_t i = 0; i < count; i += 3)
            accumulate_normal(positions, s->normal_sum, s->reduced_indices+i);
    }
    if (!zmsh_build_meshlets(positions, vertices, s->ordered, count,
            ZMESHLET_MAX_VERTS, 48, s->meshlets, ZMC_MAX_TRIANGLES,
            s->packed_ids, ZMC_MAX_VERTICES, s->packed_triangles, ZMC_MAX_VERTICES,
            emitted, &verts, &bytes) || *emitted > b->out->cluster_capacity-first) return false;
    for (uint32_t i = 0; i < *emitted; ++i)
        if (!save_cluster(b, s->meshlets+i, first+i, mapping)) return false;
    for (uint32_t i = 0; i < verts; ++i) {
        uint32_t id = s->packed_ids[i];
        s->vertex_cluster[mapping ? mapping[id] : id] = ZMC_NONE;
    }
    b->out->cluster_count += *emitted;
    return true;
}
