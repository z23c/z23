/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPATIALIDX_H
#define ZSPATIALIDX_H

#include <stdbool.h>
#include <stdint.h>

/* 63-bit 3D Morton spatial cell index. A cell is a triple of 21-bit unsigned
 * coordinates. The library uses caller storage only and never allocates. */

enum {
    ZSPATIALIDX_AXIS_BITS = 21,      /* bits per coordinate */
    ZSPATIALIDX_CELL_MAX = 0x1fffff, /* largest coordinate on every axis */
    ZSPATIALIDX_NEIGHBORS = 26       /* face, edge and corner neighbors of a cell */
};

struct zspatialidx_cell {
    uint32_t x, y, z;
};

/* Inclusive cell bounds. min above max on any axis is an empty box. */
struct zspatialidx_box {
    struct zspatialidx_cell min, max;
};

/* Sphere in cell units. The center may lie outside the indexed domain. */
struct zspatialidx_sphere {
    int32_t x, y, z;
    uint32_t radius;
};

struct zspatialidx_entry {
    uint64_t morton_code; /* Morton code, the sort key */
    uint32_t entity_id;   /* opaque caller handle */
};
static_assert(sizeof(struct zspatialidx_entry) == 16);

/* Caller-allocated value type over entries already sorted by code. Codes must
 * be below 2^63, as zspatialidx_encode produces. */
struct zspatialidx_index {
    const struct zspatialidx_entry *entries;
    uint32_t count;
};

bool zspatialidx_cell_valid(struct zspatialidx_cell cell);

/* Every coordinate is reduced to its low 21 bits. Bit 3i of the code holds bit i
 * of x, bit 3i + 1 of y and bit 3i + 2 of z, so codes stay below 2^63 and cells
 * sharing a Morton prefix share an octree node. Decoding ignores bit 63. */
uint64_t zspatialidx_encode(struct zspatialidx_cell cell);
struct zspatialidx_cell zspatialidx_decode(uint64_t code);

/* Stable radix sort by code: equal codes keep their input order, and entry
 * bytes, padding included, move untouched. entries and scratch are caller
 * arrays of entries_cap and scratch_cap entries; scratch receives intermediate
 * passes and must not overlap entries. Returns false and leaves both arrays
 * untouched when a capacity is short, an array is null while its capacity is
 * nonzero, or the arrays overlap. An empty sort succeeds with null arrays. */
bool zspatialidx_sort(struct zspatialidx_entry *entries, uint32_t entries_cap,
                      struct zspatialidx_entry *scratch, uint32_t scratch_cap,
                      uint32_t count);

/* Entries whose code lies in the inclusive range [lo, hi] are entries[begin, end).
 * An empty range gives begin == end. Returns false on invalid arguments. */
bool zspatialidx_range(const struct zspatialidx_index *index, uint64_t lo,
                       uint64_t hi, uint32_t *begin, uint32_t *end);

/* Exact queries in code order. Every entry whose cell lies in the box, or whose
 * squared distance to the sphere center is at most the squared radius, is a
 * match. The box is intersected with the domain. At most out_cap entity
 * identifiers are written to out, and *out_total receives the full match count.
 * Null out with zero capacity counts only. out must not overlap the entry
 * array. Returns false and writes nothing on invalid arguments. */
bool zspatialidx_query_aabb(const struct zspatialidx_index *index,
                            struct zspatialidx_box box, uint32_t *out,
                            uint32_t out_cap, uint32_t *out_total);
bool zspatialidx_query_sphere(const struct zspatialidx_index *index,
                              struct zspatialidx_sphere sphere, uint32_t *out,
                              uint32_t out_cap, uint32_t *out_total);

/* Codes of the in-domain neighbors of cell, ascending. At most out_cap codes are
 * written to out. Returns the neighbor count, from 7 at a corner to 26 inside. */
uint32_t zspatialidx_neighbors(struct zspatialidx_cell cell, uint64_t *out,
                               uint32_t out_cap);

#endif /* ZSPATIALIDX_H */
