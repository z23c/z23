/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_internal.h"

#include <string.h>

#define KEY_DIRECTION UINT32_C(0x80000000)
#define EDGE_KEY UINT32_C(0x7fffffff)
static_assert(ZMC_MAX_VERTICES <= 32768u);

static void edges(struct zmc_build *b, const uint32_t t[3], uint32_t owner)
{
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t a = t[i], d = t[(i+1)%3];
        uint32_t key = a < d ? (a << 15) | d : ((d << 15) | a) | KEY_DIRECTION;
        b->s->edges[b->edge_count++] = (struct zmc_edge){key, owner, ZMC_NONE};
    }
}

static void group_edges(struct zmc_build *b, uint32_t index)
{
    const struct zmc_group *g = b->out->groups + b->s->active[index];
    for (uint32_t j = 0; j < g->cluster_count; ++j) {
        const struct zmc_cluster *c = b->out->clusters + g->first_cluster+j;
        for (uint32_t k = 0; k < c->triangle_count; ++k) {
            const uint8_t *i = c->triangle + 3*k;
            uint32_t t[] = {c->vertex_id[i[0]], c->vertex_id[i[1]], c->vertex_id[i[2]]};
            edges(b, t, index);
        }
    }
}

static unsigned bucket(struct zmc_edge e, unsigned shift)
{
    return ((e.key & EDGE_KEY) >> shift) & 255u;
}

static void radix_pass(const struct zmc_edge *in, struct zmc_edge *out,
                       uint32_t count, unsigned shift)
{
    uint32_t offset[256] = {0};
    for (uint32_t i = 0; i < count; ++i) ++offset[bucket(in[i], shift)];
    uint32_t sum = 0;
    for (unsigned i = 0; i < 256; ++i) {
        uint32_t n = offset[i];
        offset[i] = sum;
        sum += n;
    }
    for (uint32_t i = 0; i < count; ++i) out[offset[bucket(in[i], shift)]++] = in[i];
}

static void link_edges(struct zmc_scratch *s, uint32_t i, uint32_t j)
{
    uint32_t a = s->edges[i].owner, b = s->edges[j].owner;
    if (a == b) return;
    s->edges[i] = (struct zmc_edge){.owner = b, .next = s->edge_head[a]};
    s->edges[j] = (struct zmc_edge){.owner = a, .next = s->edge_head[b]};
    s->edge_head[a] = i;
    s->edge_head[b] = j;
}

static bool stitch_frontier(struct zmc_scratch *s, uint32_t first, uint32_t end)
{
    uint32_t border = ZMC_NONE;
    for (uint32_t i = first; i < end;) {
        uint32_t j = i+1;
        while (j < end && s->edges[i].owner == s->edges[j].owner) ++j;
        if (j-i > 2) return false;
        if (j-i == 2) {
            if (s->edges[i].key == s->edges[i+1].key) return false;
        } else if (border == ZMC_NONE) {
            border = i;
        } else {
            if (border == ZMC_NONE - 1u || s->edges[border].key == s->edges[i].key) return false;
            link_edges(s, border, i);
            border = ZMC_NONE - 1u;
        }
        i = j;
    }
    return true;
}

static bool stitch(struct zmc_build *b, bool initial)
{
    struct zmc_scratch *s = b->s;
    for (uint32_t i = 0; i < b->edge_count;) {
        uint32_t j = i + 1, key = s->edges[i].key & EDGE_KEY;
        while (j < b->edge_count && (s->edges[j].key & EDGE_KEY) == key) ++j;
        if (initial && j-i > 2) return false;
        if (!stitch_frontier(s, i, j)) return false;
        i = j;
    }
    return true;
}

bool zmc_adjacency(struct zmc_build *b, bool initial)
{
    struct zmc_scratch *s = b->s;
    b->edge_count = 0;
    if (initial) {
        for (uint32_t i = 0; i < b->mesh->triangle_count; ++i)
            edges(b, b->mesh->indices + 3*i, i);
    } else {
        for (uint32_t i = 0; i < b->active_count; ++i) group_edges(b, i);
    }
    for (unsigned shift = 0; shift < 32; shift += 16) {
        radix_pass(s->edges, s->sorted, b->edge_count, shift);
        radix_pass(s->sorted, s->edges, b->edge_count, shift + 8);
    }
    memset(s->edge_head, 0xff, (initial ? b->mesh->triangle_count : b->active_count) * sizeof *s->edge_head);
    return stitch(b, initial);
}

static uint32_t best_neighbor(const struct zmc_build *b, const struct zmc_batch *batch)
{
    struct zmc_scratch *s = b->s;
    uint32_t best = ZMC_NONE, score = 0;
    for (uint32_t j = 0; j < batch->count; ++j)
        for (uint32_t e = s->edge_head[batch->member[j]]; e != ZMC_NONE; e = s->edges[e].next)
            ++s->weight[s->edges[e].owner];
    for (uint32_t j = 0; j < batch->count; ++j) {
        for (uint32_t e = s->edge_head[batch->member[j]]; e != ZMC_NONE; e = s->edges[e].next) {
            uint32_t k = s->edges[e].owner, w = s->weight[k];
            s->weight[k] = 0;
            if (s->batch_id[k] != ZMC_NONE || w == 0 ||
                b->out->groups[s->active[k]].triangle_count > ZMC_REDUCE_TRIANGLES-batch->triangles)
                continue;
            if (w > score || (w == score && k < best)) {
                best = k;
                score = w;
            }
        }
    }
    return best;
}

static void claim_vertices(struct zmc_build *b, uint32_t frontier)
{
    struct zmc_scratch *s = b->s;
    const struct zmc_group *g = b->out->groups + s->active[frontier];
    uint32_t owner = s->batch_id[frontier];
    for (uint32_t j = 0; j < g->cluster_count; ++j) {
        const struct zmc_cluster *c = b->out->clusters + g->first_cluster+j;
        for (uint32_t k = 0; k < c->vertex_count; ++k) {
            uint32_t *v = s->owner + c->vertex_id[k];
            *v = *v == ZMC_NONE || *v == owner ? owner : SHARED_VERTEX;
        }
    }
}

void zmc_partition(struct zmc_build *b)
{
    struct zmc_scratch *s = b->s;
    b->batch_count = 0;
    memset(s->batch_id, 0xff, b->active_count * sizeof *s->batch_id);
    memset(s->weight, 0, b->active_count * sizeof *s->weight);
    for (uint32_t i = 0; i < b->active_count; ++i) {
        if (s->batch_id[i] != ZMC_NONE) continue;
        uint32_t id = b->batch_count++, k = i;
        struct zmc_batch *batch = s->batches + id;
        *batch = (struct zmc_batch){0};
        while (k != ZMC_NONE) {
            batch->member[batch->count++] = k;
            batch->triangles += b->out->groups[s->active[k]].triangle_count;
            s->batch_id[k] = id;
            k = batch->count == ZMC_MAX_CHILDREN ? ZMC_NONE : best_neighbor(b, batch);
        }
    }
    memset(s->owner, 0xff, b->mesh->vertex_count * sizeof *s->owner);
    for (uint32_t i = 0; i < b->active_count; ++i) claim_vertices(b, i);
}
