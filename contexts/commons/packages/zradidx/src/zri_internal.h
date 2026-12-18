/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRI_INTERNAL_H
#define ZRI_INTERNAL_H

#include "zradidx/zradidx.h"
#include <stddef.h>

/* Explicit traversal stacks never exceed this: a root-to-leaf path holds at
   most ZRADIDX_MAX_DEPTH internal nodes, and the tightening pass parks a
   marker and a pending sibling per level. ZRI_MARK flags a node whose
   children are already tight. */
enum { ZRI_STACK = 2 * ZRADIDX_MAX_DEPTH + 8, ZRI_MARK = 0x80000000u };

bool zri_box_valid(struct zradidx_box b);
bool zri_tree_ready(const struct zradidx_tree *tree);
bool zri_disjoint(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
/* Byte extent of count elements; counts are bounded, so the product stays within 32 bits. */
size_t zri_bytes(uint32_t count, size_t each);
bool zri_overlap3(const double alo[3], const double ahi[3],
                  const double blo[3], const double bhi[3]);
double zri_dist2(const double lo[3], const double hi[3], const double point[3]);
void zri_union3(const double alo[3], const double ahi[3],
                const double blo[3], const double bhi[3], double lo[3], double hi[3]);

/* Cell of the box centre, then its Morton code. False when the centre is not
   finite or bits names no width. */
bool zri_morton_of(struct zradidx_box domain, struct zradidx_box object, unsigned bits,
                   uint64_t *code);

/* Links the radix tree over count sorted records: internal nodes 0..count-2
   and leaf k at count-1+k, holding id sorted[k].id. Returns the root index. */
uint32_t zri_hierarchy(struct zradidx_node *nodes, const struct zradidx_entry *sorted,
                       uint32_t count);

/* Bottom-up tightening from the root over the 2 * count - 1 nodes of the
   hierarchy; leaf boxes must already hold their object boxes. */
bool zri_tighten(struct zradidx_node *nodes, uint32_t root);
#endif
