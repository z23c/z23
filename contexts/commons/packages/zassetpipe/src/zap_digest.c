/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zap_internal.h"

#include <string.h>

static void fold(uint64_t *h, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i) {
        *h ^= (uint8_t)(value >> (i * 8));
        *h *= UINT64_C(1099511628211);
    }
}

static void fold_hash(uint64_t *h, const struct zap_hash *hash)
{
    fold(h, hash->width, 1);
    for (uint8_t i = 0; i < hash->width; ++i) fold(h, hash->bytes[i], 1);
}

static int node_compare(const struct zap *p, zap_id a, zap_id b)
{
    const struct zap_node *x = &p->nodes[a], *y = &p->nodes[b];
    if (x->source.width != y->source.width) return x->source.width < y->source.width ? -1 : 1;
    int c = memcmp(x->source.bytes, y->source.bytes, x->source.width);
    if (c) return c;
    if (x->options.width != y->options.width) return x->options.width < y->options.width ? -1 : 1;
    c = memcmp(x->options.bytes, y->options.bytes, x->options.width);
    if (c) return c;
    if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
    if (x->bytes != y->bytes) return x->bytes < y->bytes ? -1 : 1;
    return (a > b) - (a < b);
}

static void canonical_order(const struct zap *p, zap_id order[ZAP_MAX_NODES])
{
    for (zap_id i = 0; i < p->node_count; ++i) order[i] = i;
    for (zap_id i = 1; i < p->node_count; ++i) {
        zap_id value = order[i];
        zap_id j = i;
        while (j && node_compare(p, value, order[j - 1]) < 0) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = value;
    }
}

static void fold_dependencies(uint64_t *h, const struct zap_node *n,
                              const zap_id rank[ZAP_MAX_NODES])
{
    zap_id deps[ZAP_MAX_DEPS];
    for (uint16_t i = 0; i < n->dep_count; ++i) deps[i] = n->deps[i];
    for (uint16_t i = 1; i < n->dep_count; ++i) {
        zap_id value = deps[i];
        uint16_t j = i;
        while (j && rank[value] < rank[deps[j - 1]]) {
            deps[j] = deps[j - 1];
            --j;
        }
        deps[j] = value;
    }
    for (uint16_t i = 0; i < n->dep_count; ++i) fold(h, rank[deps[i]], 2);
}

enum zap_status zap_digest(const struct zap *p, uint64_t *out)
{
    if (!zap_valid(p) || !out) return ZAP_ERR_ARG;
    if (zap_overlap(out, sizeof *out, p, sizeof *p) ||
        zap_overlap(out, sizeof *out, p->nodes, p->node_cap * sizeof *p->nodes))
        return ZAP_ERR_ALIAS;
    zap_id order[ZAP_MAX_NODES], rank[ZAP_MAX_NODES];
    canonical_order(p, order);
    for (zap_id i = 0; i < p->node_count; ++i) rank[order[i]] = i;
    uint64_t h = UINT64_C(14695981039346656037);
    fold(&h, p->node_count, 2);
    fold(&h, p->max_inflight_bytes, 8);
    fold(&h, p->max_inflight_jobs, 4);
    fold(&h, p->max_pending, 4);
    fold(&h, p->active_bytes, 8);
    fold(&h, p->inflight_jobs, 4);
    fold(&h, p->pending_count, 4);
    for (zap_id i = 0; i < p->node_count; ++i) {
        const struct zap_node *n = &p->nodes[order[i]];
        fold_hash(&h, &n->source);
        fold_hash(&h, &n->options);
        fold(&h, n->bytes, 8);
        fold(&h, n->kind, 4);
        fold(&h, n->state, 1);
        fold(&h, n->priority, 4);
        fold(&h, n->dep_count, 2);
        fold_dependencies(&h, n, rank);
    }
    *out = h;
    return ZAP_OK;
}
