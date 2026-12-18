/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMC_INTERNAL_H
#define ZMC_INTERNAL_H
#include "zmeshcook/zmeshcook.h"
#define SHARED_VERTEX (ZMC_NONE - 1u)

struct zmc_build {
    const struct zmc_mesh *mesh;
    struct zmc_scratch *s;
    struct zmc_hierarchy *out;
    uint32_t active_count, edge_count, batch_count;
};

bool zmc_prepare(struct zmc_build *b);
bool zmc_emit_clusters(struct zmc_build *b, uint32_t count, uint32_t local_vertices,
                       uint32_t *emitted);
bool zmc_reorder(struct zmc_scratch *s, const uint32_t *indices, uint32_t count, uint32_t vertices);
bool zmc_adjacency(struct zmc_build *b, bool initial);
void zmc_partition(struct zmc_build *b);
bool zmc_reduce_batch(struct zmc_build *b, const struct zmc_batch *batch, uint32_t *id);

#endif
