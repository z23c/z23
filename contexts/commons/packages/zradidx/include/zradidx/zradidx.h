/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRADIDX_H
#define ZRADIDX_H

#include <stdint.h>

/* Morton code widths and their per-axis cell counts. A tree never exceeds
   ZRADIDX_MAX_DEPTH internal nodes on a root-to-leaf path. Counts above
   ZRADIDX_MAX_OBJECTS are rejected, which keeps every byte extent of a build
   within 32 bits. */
enum {
    ZRADIDX_BITS_30 = 30,
    ZRADIDX_BITS_63 = 63,
    ZRADIDX_CELLS_30 = 1024,
    ZRADIDX_CELLS_63 = 2097152,
    ZRADIDX_MAX_OBJECTS = 1u << 25,
    ZRADIDX_MAX_DEPTH = 128
};

/* Closed 3D box: valid when every coordinate is finite and lo[k] <= hi[k]. */
struct zradidx_box { double lo[3], hi[3]; };

/* Sort record: a Morton code paired with an object index. */
struct zradidx_entry { uint64_t morton; uint32_t id; };

/* A leaf has right == UINT32_MAX, left == its object index and the object
   box. An internal node has left and right child node indices and the tight
   union of the boxes of its two children. */
struct zradidx_node { double lo[3], hi[3]; uint32_t left, right; };

struct zradidx_tree {
    struct zradidx_node *nodes; /* caller storage, 2 * object_count - 1 nodes */
    uint32_t object_count;
    uint32_t node_count; /* 2 * object_count - 1, or 0 when empty */
    uint32_t root;
};

/* Caller scratch for a build: entries and temp take object_count records each. */
struct zradidx_workspace {
    struct zradidx_entry *entries, *temp;
    uint32_t capacity; /* records available in each of entries and temp */
};

/* Bit i of x, y and z lands on bits 3i, 3i+1 and 3i+2. Inputs are masked to
   the axis width; decode ignores code bits above the width. */
uint32_t zradidx_morton30_encode(uint32_t x, uint32_t y, uint32_t z);
void zradidx_morton30_decode(uint32_t code, uint32_t axis[3]);
uint64_t zradidx_morton63_encode(uint32_t x, uint32_t y, uint32_t z);
void zradidx_morton63_decode(uint64_t code, uint32_t axis[3]);

/* Cell of a point inside a domain box, 0..ZRADIDX_CELLS_63 - 1 per axis. A
   point on or beyond the border lands in the outer cell, a zero-width axis
   maps to cell 0 and bits is ZRADIDX_BITS_30 or ZRADIDX_BITS_63. False for a
   null array, a non-finite coordinate or an invalid domain. */
bool zradidx_quantize(struct zradidx_box domain, const double point[3], unsigned bits,
                      uint32_t cell[3]);

/* Least-significant-digit radix sort of records by (morton, id): eight-bit
   digits, 256-bucket prefix sums, linear in count. Only the low bits of
   morton count. Equal codes order by id; fully equal records keep their input
   order. count is at most ZRADIDX_MAX_OBJECTS; temp takes count records and
   must not overlap entries. */
bool zradidx_radix_sort(struct zradidx_entry *entries, uint32_t count, unsigned bits,
                        struct zradidx_entry *temp, uint32_t temp_capacity);

/* Builds the index: quantizes each box centre, sorts the codes, links the
   binary radix tree over the sorted records and tightens every box from the
   leaves up. nodes takes 2 * count - 1 nodes. No array may overlap another
   one passed to the build. Success leaves the sorted records in
   work->entries and the tree in nodes. Failure clears *out, except when *out
   overlaps an array the build would use, in which case nothing is written. */
bool zradidx_build(struct zradidx_tree *out, struct zradidx_node *nodes, uint32_t node_capacity,
                   const struct zradidx_workspace *work, const struct zradidx_box *boxes,
                   uint32_t count, unsigned bits, struct zradidx_box domain);

/* Recomputes every leaf box from the current object boxes, in the order the
   build saw them, and tightens the tree again. Validates every box before
   writing; the tree is unchanged on failure. */
bool zradidx_refit(struct zradidx_tree *tree, const struct zradidx_box *boxes);

/* Total objects whose closed box overlaps query, touching edges included. At
   most cap ids are written in tree order, left subtree first; out may be null
   when cap is 0. Returns UINT32_MAX for an invalid tree or query, or when out
   overlaps the node array. */
uint32_t zradidx_query_overlap(const struct zradidx_tree *tree, struct zradidx_box query,
                               uint32_t *out, uint32_t cap);

/* Up to k nearest objects by squared straight-line distance from point to
   their closed box, zero when the point is inside. Both arrays ascend by
   (distance, id) and must not overlap the node array. Returns the number
   found, or UINT32_MAX for an invalid tree, point or output array. */
uint32_t zradidx_query_knn(const struct zradidx_tree *tree, const double point[3], uint32_t k,
                           uint32_t *out_ids, double *out_dist2);

/* FNV-1a-64 digest of the tree; the recipe is in the README. */
uint64_t zradidx_digest(const struct zradidx_tree *tree);
#endif
