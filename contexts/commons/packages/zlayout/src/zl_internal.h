/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZL_INTERNAL_H
#define ZL_INTERNAL_H

#include "zlayout/zlayout.h"

#include <stddef.h>

bool zl_storage_valid(const struct zl_tree *tree, const struct zl_node *nodes,
                      const struct zl_rect *rects, const struct zl_rect *clips,
                      uint32_t capacity);
bool zl_output_disjoint(const struct zl_tree *tree, const uint32_t *out);
bool zl_tree_validate(const struct zl_tree *tree);
bool zl_style_valid(const struct zl_style *style);
bool zl_node_visible(const struct zl_tree *tree, uint32_t id);
uint32_t zl_next_preorder(const struct zl_tree *tree, uint32_t id);
uint32_t zl_prev_preorder(const struct zl_tree *tree, uint32_t id);
uint32_t zl_last_preorder(const struct zl_tree *tree);

#endif
