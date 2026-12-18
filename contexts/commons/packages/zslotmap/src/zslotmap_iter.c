/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap: dense iteration and content digest.
 * See include/zslotmap/zslotmap.h for the contract. */

#include "zslotmap_internal.h"

/* FNV-1a-64 parameters. */
#define FNV_BASIS UINT64_C(14695981039346656037)
#define FNV_PRIME UINT64_C(1099511628211)

const zslotmap_handle *zslotmap_dense_handles(const zslotmap *m)
{
    return m ? (const zslotmap_handle *)zslotmap_dense_at(m, 0) : NULL;
}

const void *zslotmap_dense_values(const zslotmap *m)
{
    return m ? (const void *)(m->storage + m->value_offset) : NULL;
}

uint32_t zslotmap_each(const zslotmap *m, zslotmap_visit_fn fn, void *ctx)
{
    if (!m)
        return 0;
    uint32_t position = 0;
    for (; position < m->count; position++)
        if (fn)
            fn(*zslotmap_dense_at(m, position),
               zslotmap_value_at(m, position), ctx);
    return position;
}

uint64_t zslotmap_digest(const zslotmap *m)
{
    uint64_t hash = FNV_BASIS;
    if (!m)
        return hash;
    for (uint32_t position = 0; position < m->count; position++) {
        zslotmap_handle handle = *zslotmap_dense_at(m, position);
        for (unsigned shift = 0; shift < 64; shift += 8)
            hash = (hash ^ (uint8_t)(handle >> shift)) * FNV_PRIME;
        const unsigned char *value = zslotmap_value_at(m, position);
        for (size_t i = 0; i < m->value_size; i++)
            hash = (hash ^ value[i]) * FNV_PRIME;
    }
    return hash;
}
