/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Helpers shared by the zedit translation units.
 */
#ifndef ZEDIT_INTERNAL_H
#define ZEDIT_INTERNAL_H

#include "zedit/zedit.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    const void *base;
    size_t bytes;
} zedit_span;

/* True when n elements of this width are addressable. */
bool zedit_array_fits(uint32_t n, size_t width);
/* True when any two of the n spans share a byte. */
bool zedit_spans_overlap(const zedit_span *spans, uint32_t n);
/* Position of id, or where it would be inserted. */
uint32_t zedit_lower_bound(const zedit_entity *list, uint32_t count,
                           uint32_t id);
zedit_entity *zedit_find(zedit_entity *list, uint32_t count, uint32_t id);
/* The caller guarantees room and that the id is absent. */
void zedit_insert(zedit_entity *list, uint32_t *count,
                  const zedit_entity *entity);
void zedit_remove(zedit_entity *list, uint32_t *count, uint32_t id);
/* Merge walk over two id-ordered lists; false when no change remains.
 * A reused id with a new generation yields one delta with both images. */
typedef struct {
    const zedit_entity *old_list;
    const zedit_entity *new_list;
    uint32_t old_count, new_count, i, j;
} zedit_walk;
bool zedit_walk_next(zedit_walk *walk, zedit_delta *out);
/* Remember the bound world as it now stands. */
void zedit_history_sync(zedit_history *history, const zedit_world *world);
/* True only for the bound world, unchanged since the last sync. */
bool zedit_history_current(const zedit_history *history,
                           const zedit_world *world);
/* Forget redo, evict the oldest until n deltas fit, then record them. */
void zedit_history_record(zedit_history *history, zedit_walk walk, uint32_t n);

#endif
