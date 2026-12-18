/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZINTERVAL_INTERNAL_H
#define ZINTERVAL_INTERNAL_H

#include "zinterval/zinterval.h"

#include <stddef.h>

/* A free slot at or beyond this generation is never reused. */
enum { ZI_GEN_LAST = 0xfffffffeu };

/* Explicit traversal stack. The tree has at most 33 levels and the walk
 * keeps at most one pending node per level. */
enum { ZI_STACK = 64 };

/* Number of axes a layout always reserves, and tree nodes per slot. */
enum { ZI_AXES = 3, ZI_TREE_NODES = 4 };

/* Element type of every result array, so one sort serves handles and
 * pairs: a pair is two adjacent words. */
typedef bool (*zi_less_fn)(const uint64_t *a, const uint64_t *b);

/* ---- zinterval.c: storage guards, boxes, handles, slot lifecycle ---- */
bool zi_box_ok(uint32_t dims, const struct zinterval_box *box);
bool zi_hit(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zi_area_free(const struct zinterval *ix, const void *ptr, size_t bytes);
enum zinterval_status zi_out_ok(const struct zinterval *ix, const void *out,
                                size_t out_bytes, const uint32_t *count);
uint32_t zi_resolve(const struct zinterval *ix, zinterval_handle h);
zinterval_handle zi_handle(const struct zinterval *ix, uint32_t index);

/* ---- zinterval_order.c: sorted rows, query tree, output ordering ---- */
void zi_prepare(struct zinterval *ix);
uint32_t zi_pick_axis(const struct zinterval *ix);
void zi_heapsort(uint64_t *base, uint32_t n, uint32_t width, zi_less_fn less);
bool zi_less_handle(const uint64_t *a, const uint64_t *b);
bool zi_less_pair(const uint64_t *a, const uint64_t *b);

/* ---- zinterval_query.c: augmented interval tree walk ---- */
bool zi_hits_box(const struct zinterval *ix, uint32_t index, const struct zinterval_box *q);

#endif
