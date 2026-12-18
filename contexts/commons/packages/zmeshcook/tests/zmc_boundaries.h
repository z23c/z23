/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMC_BOUNDARIES_H
#define ZMC_BOUNDARIES_H

#include "zmc_fixture.h"

enum { EDGE_SLOTS = 32768 };

struct test_edge {
    struct zmsh_vec3 point[2][2];
    uint32_t low, high, stamp;
    uint8_t count[2][2];
};

static struct test_edge edges[EDGE_SLOTS];
static uint32_t touched[EDGE_SLOTS], edge_count, stamp;

static bool same_point(struct zmsh_vec3 a, struct zmsh_vec3 b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static void begin_edges(void)
{
    ++stamp;
    edge_count = 0;
}

static bool record_edge(const struct zmc_cluster *c, uint8_t from, uint8_t to, unsigned pass)
{
    unsigned direction = c->vertex_id[from] > c->vertex_id[to];
    uint8_t a = direction ? to : from, b = direction ? from : to;
    uint32_t low = c->vertex_id[a], high = c->vertex_id[b];
    uint32_t k = ((low*UINT32_C(0x73841d21)) ^ (high*UINT32_C(0x195cf1b3))) & (EDGE_SLOTS-1);
    while (edges[k].stamp == stamp && (edges[k].low != low || edges[k].high != high))
        k = (k+1) & (EDGE_SLOTS-1);
    struct test_edge *e = edges+k;
    if (e->stamp != stamp) {
        *e = (struct test_edge){.low = low, .high = high, .stamp = stamp};
        touched[edge_count++] = k;
    }
    if (e->count[pass][direction]++) {
        fprintf(stderr, "duplicate directed edge %u-%u in group %u\n", low, high, c->group);
        return false;
    }
    if (!e->count[pass][1-direction]) {
        e->point[pass][0] = c->position[a];
        e->point[pass][1] = c->position[b];
        return true;
    }
    return same_point(e->point[pass][0], c->position[a]) &&
           same_point(e->point[pass][1], c->position[b]);
}

/* Strict projected winding and identical exterior winding give a disk with
 * unit coverage in the terrain plane, including across mixed LOD seams. */
static bool record_cluster(const struct zmc_cluster *c, unsigned pass)
{
    for (uint32_t i = 0; i < c->triangle_count; ++i) {
        const uint8_t *t = c->triangle+3*i;
        struct zmsh_vec3 a = c->position[t[0]], b = c->position[t[1]], d = c->position[t[2]];
        double x = (double)b.x-a.x, y = (double)b.y-a.y;
        if (x*((double)d.y-a.y) - y*((double)d.x-a.x) <= 0) {
            fprintf(stderr, "projected fold in group %u\n", c->group);
            return false;
        }
        for (unsigned j = 0; j < 3; ++j)
            if (!record_edge(c, t[j], t[(j+1)%3], pass)) return false;
    }
    return true;
}

static bool record_group(const struct zmc_group *g, const struct zmc_cluster *geometry,
                         unsigned pass)
{
    for (uint32_t i = 0; i < g->cluster_count; ++i)
        if (!record_cluster(geometry+g->first_cluster+i, pass)) return false;
    return true;
}

static int winding(const struct test_edge *e, unsigned pass)
{
    return e->count[pass][0]-e->count[pass][1];
}

static bool compare_border(void)
{
    for (uint32_t i = 0; i < edge_count; ++i) {
        const struct test_edge *e = edges + touched[i];
        int sign = winding(e, 0);
        if (sign != winding(e, 1)) {
            fprintf(stderr, "changed exterior winding for edge %u-%u\n", e->low, e->high);
            return false;
        }
        if (sign && (!same_point(e->point[0][0], e->point[1][0]) ||
                     !same_point(e->point[0][1], e->point[1][1]))) return false;
    }
    return true;
}

static bool verify_group_borders(const struct zmc_cluster *geometry)
{
    for (uint32_t i = 0; i < mesh.group_count; ++i) {
        const struct zmc_group *g = groups+i;
        if (!g->child_count) continue;
        begin_edges();
        for (uint32_t j = 0; j < g->child_count; ++j)
            if (!record_group(groups+g->child[j], geometry, 0)) return false;
        if (!record_group(g, geometry, 1) || !compare_border()) {
            fprintf(stderr, "mismatched group border %u\n", i);
            return false;
        }
    }
    return true;
}

static bool source_border(void)
{
    for (uint32_t i = 0; i < mesh.group_count; ++i)
        if (!groups[i].child_count && !record_group(groups+i, clusters, 0)) return false;
    return true;
}

static bool verify_cut_border(const uint32_t *cut, size_t count,
                              const struct zmc_cluster *geometry)
{
    begin_edges();
    if (!source_border()) return false;
    for (size_t i = 0; i < count; ++i)
        if (!record_cluster(geometry+cut[i], 1)) return false;
    return compare_border();
}

#endif
