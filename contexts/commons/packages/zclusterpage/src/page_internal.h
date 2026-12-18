/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_PAGE_INTERNAL_H
#define ZCP_PAGE_INTERNAL_H

#include "zclusterpage/zclusterpage.h"
#include <math.h>

enum { ZCP_HEADER = ZCONTRACT_SCHEMA_BYTES + 4, ZCP_TRAILER = 8, ZCP_FRAME = 56 };

struct zcp_frame {
    float lo[3], hi[3];
    zvm_cluster bounds;
    float parent_error;
    unsigned vertices, bits;
};

static inline bool zcp_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return an != 0 && bn != 0 && (x <= y ? y - x < an : x - y < bn);
}

static inline bool zcp_finite3(struct zmsh_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline unsigned zcp_vertex_bytes(unsigned bits)
{
    return (3u * bits + 16u + 7u) / 8u;
}

static inline size_t zcp_cluster_bytes(const struct zcp_frame *f)
{
    return ZCP_FRAME + f->vertices * zcp_vertex_bytes(f->bits) + 3u * f->bounds.triangles;
}

uint64_t zcp_read_word(const uint8_t *p, unsigned n);
void zcp_write_word(uint8_t *p, unsigned n, uint64_t value);
bool zcp_valid_frame(const struct zcp_frame *f);
bool zcp_valid_indices(const uint8_t *p, unsigned tris, unsigned vertices);
bool zcp_read_frame(const uint8_t *p, struct zcp_frame *f);
void zcp_write_frame(uint8_t *p, const struct zcp_frame *f);
enum zcontract_err zcp_pack_cluster(const struct zcp_cluster *c, double max_err,
    struct zcp_frame *f, uint64_t *words);
struct zmsh_vec3 zcp_position(const struct zcp_frame *f, uint64_t word);
struct zmsh_vec3 zcp_normal(const struct zcp_frame *f, uint64_t word);
bool zcp_valid_word(const struct zcp_frame *f, uint64_t word);

#endif
