/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_internal.h"

#include <float.h>
#include <math.h>

static bool valid_view(const zvm_view *v)
{
    return v && v->planes == 0 && isfinite(v->eye[0]) && isfinite(v->eye[1]) &&
           isfinite(v->eye[2]) && isfinite(v->scale) && v->scale > 0 &&
           isfinite(v->threshold) && v->threshold >= 0;
}

static bool refine(const struct zmc_group *g, const zvm_view *v)
{
    if (!g->bounds.error) return false;
    const double *c = g->bounds.center;
    double x = c[0]-v->eye[0], y = c[1]-v->eye[1], z = c[2]-v->eye[2];
    double d = sqrt(x*x + y*y + z*z) - g->bounds.radius;
    return d <= 0 || g->bounds.error * v->scale > v->threshold * d;
}

bool zmc_select_cut(const struct zmc_hierarchy *mesh, const zvm_view *view,
                    uint32_t *clusters, size_t capacity, size_t *count)
{
    if (!count) return false;
    *count = 0;
    if (!mesh || !mesh->groups || !mesh->group_count || !clusters || !valid_view(view))
        return false;
    size_t n = 0;
    for (uint32_t i = 0; i < mesh->group_count; ++i) {
        const struct zmc_group *g = mesh->groups+i;
        if (refine(g, view)) continue;
        if (g->parent != ZMC_NONE && !refine(mesh->groups + g->parent, view)) continue;
        if (g->cluster_count > capacity-n) return false;
        for (uint32_t j = 0; j < g->cluster_count; ++j) clusters[n++] = g->first_cluster+j;
    }
    *count = n;
    return true;
}

bool zmc_stream_page(const struct zmc_hierarchy *mesh, const struct zmc_page *page,
                     uint64_t parent_id, struct zgs_page_desc *out)
{
    if (!out) return false;
    *out = (struct zgs_page_desc){0};
    if (!mesh || !mesh->groups || !page || !page->id || page->id == parent_id ||
        page->group >= mesh->group_count || !page->cluster_count || !page->bytes) return false;
    const struct zmc_group *g = mesh->groups + page->group;
    if (page->first_cluster < g->first_cluster ||
        page->first_cluster - g->first_cluster >= g->cluster_count ||
        page->cluster_count > g->cluster_count - (page->first_cluster - g->first_cluster))
        return false;
    *out = (struct zgs_page_desc){
        .page_id = page->id, .parent_page_id = parent_id, .compressed_bytes = page->bytes,
        .uncompressed_vram_bytes = (uint64_t)page->cluster_count * sizeof(struct zmc_cluster),
        .screen_error_metric = g->bounds.error, .radius = g->bounds.radius,
        .center = {g->bounds.center[0], g->bounds.center[1], g->bounds.center[2]},
        .pinned = g->parent == ZMC_NONE
    };
    return true;
}

struct export_order {
    const struct zmc_hierarchy *mesh;
    const uint32_t *pages;
    uint32_t *queue, *parents, *old_clusters;
    struct zvm_paged_dag dag;
};

static float rounded_up(double n)
{
    if (n > FLT_MAX) return INFINITY;
    float f = (float)n;
    return f < n ? nextafterf(f, INFINITY) : f;
}

static bool export_group(struct export_order *e, uint32_t new_id, uint32_t *tail,
                         uint32_t *offset, struct zvm_group_desc *groups,
                         struct zvm_cluster_desc *clusters)
{
    uint32_t old_id = e->queue[new_id];
    const struct zmc_group *g = e->mesh->groups + old_id;
    uint32_t parent = e->parents[new_id];
    if (g->child_count > ZMC_MAX_CHILDREN || g->child_count > e->dag.group_count-*tail ||
        g->first_cluster > e->dag.cluster_count ||
        g->cluster_count > e->dag.cluster_count-g->first_cluster ||
        g->cluster_count > e->dag.cluster_count-*offset) return false;
    groups[new_id] = (struct zvm_group_desc){*offset, g->cluster_count, *tail, g->child_count};
    e->dag.nodes[new_id] = (struct zvm_bvh_node){
        .center = {g->bounds.center[0], g->bounds.center[1], g->bounds.center[2]},
        .radius = g->bounds.radius, .error = g->bounds.error,
        .parent_error = new_id ? e->dag.nodes[parent].error : INFINITY
    };
    for (uint32_t i = 0; i < g->child_count; ++i) {
        if (g->child[i] >= old_id || e->mesh->groups[g->child[i]].parent != old_id) return false;
        e->queue[*tail] = g->child[i];
        e->parents[(*tail)++] = new_id;
    }
    for (uint32_t i = 0; i < g->cluster_count; ++i) {
        uint32_t old = g->first_cluster+i, k = (*offset)++;
        const struct zmc_cluster *c = e->mesh->clusters + old;
        if (!e->pages[old]) return false;
        e->old_clusters[k] = old;
        clusters[k] = (struct zvm_cluster_desc){
            .center = {c->bounds.center[0], c->bounds.center[1], c->bounds.center[2]},
            .radius = c->bounds.radius, .lod_error = rounded_up(g->bounds.error),
            .page_id = e->pages[old], .group_id = new_id, .parent_group_id = parent,
            .tri_count = (uint16_t)c->triangle_count
        };
    }
    return true;
}

static bool encloses(const struct zvm_bvh_node *n, const double center[3], double radius)
{
    double x = n->center[0]-center[0], y = n->center[1]-center[1], z = n->center[2]-center[2];
    /* The builder's sphere merges can round at the boundary. */
    return sqrt(x*x + y*y + z*z) + radius <= n->radius * (1 + 0x1p-48);
}

static bool verify_node(const struct zvm_paged_dag *dag, const struct zvm_bvh_node *built,
                        uint32_t i)
{
    const struct zvm_bvh_node *n = dag->nodes+i, *b = built+i;
    const struct zvm_group_desc *g = dag->groups+i;
    if (!isfinite(n->radius) || !isfinite(b->radius) || !isfinite(n->error) ||
        b->error != rounded_up(n->error) || b->parent_error != rounded_up(n->parent_error))
        return false;
    for (size_t j = 0; j < g->cluster_count; ++j) {
        const struct zvm_cluster_desc *c = dag->clusters+g->first_cluster+j;
        double center[] = {c->center[0], c->center[1], c->center[2]};
        if (!encloses(n, center, c->radius) || !encloses(b, center, c->radius)) return false;
    }
    for (uint32_t j = 0; j < g->child_count; ++j) {
        uint32_t k = g->first_child+j;
        if (!encloses(n, dag->nodes[k].center, dag->nodes[k].radius) ||
            !encloses(b, built[k].center, built[k].radius) || n->error < dag->nodes[k].error)
            return false;
    }
    return true;
}

static bool export_all(struct export_order *e, struct zvm_cluster_desc *clusters,
                       struct zvm_group_desc *groups, struct zvm_bvh_node *built_nodes)
{
    uint32_t tail = 1, n = 0;
    e->queue[0] = e->mesh->group_count-1;
    if (e->mesh->groups[e->queue[0]].parent != ZMC_NONE) return false;
    e->parents[0] = ZVM_NO_GROUP;
    for (uint32_t i = 0; i < tail; ++i)
        if (!export_group(e, i, &tail, &n, groups, clusters)) return false;
    if (tail != e->dag.group_count || n != e->dag.cluster_count) return false;

    /* The generic builder refits spheres from cluster descriptors. Validate
     * that fit alongside the cooked spheres used for exact cut parity. */
    struct zvm_paged_dag built = e->dag;
    built.nodes = built_nodes;
    if (!zvm_paged_build(&built)) return false;
    for (uint32_t i = 0; i < tail; ++i)
        if (!verify_node(&e->dag, built.nodes, i)) return false;
    return true;
}

bool zmc_export_paged(const struct zmc_hierarchy *mesh, const uint32_t *pages,
                      struct zmc_scratch *scratch, struct zvm_cluster_desc *clusters,
                      struct zvm_group_desc *groups, struct zvm_bvh_node *nodes,
                      uint32_t *old_clusters, struct zvm_paged_dag *out)
{
    if (!out) return false;
    *out = (struct zvm_paged_dag){0};
    if (!mesh || !mesh->groups || !mesh->clusters || mesh->root_count != 1 ||
        !mesh->group_count || mesh->group_count > ZMC_MAX_TRIANGLES || !pages || !scratch ||
        !clusters || !groups || !nodes || !old_clusters) return false;
    struct export_order e = {
        .mesh = mesh, .pages = pages, .queue = scratch->active, .parents = scratch->next,
        .old_clusters = old_clusters,
        .dag = {clusters, mesh->cluster_count, groups, nodes, mesh->group_count}
    };
    if (!export_all(&e, clusters, groups, scratch->built_nodes)) return false;
    *out = e.dag;
    return true;
}
