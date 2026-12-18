/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbitset/zbitset.h"

#include <inttypes.h>
#include <stdio.h>

int main(void) {
  uint64_t visible[3], active[3];
  uint32_t dense[130], sparse[130];
  struct zbs_bits view, enabled;
  struct zbs_sparse entities;
  if (!zbs_init(&view, visible, 3, 130) || !zbs_init(&enabled, active, 3, 130) ||
      !zbs_sparse_init(&entities, dense, sparse, 130) ||
      !zbs_set_range(&view, 63, 67) || !zbs_set_range(&enabled, 62, 4) ||
      !zbs_set(&enabled, 129) || !zbs_op_and(&view, &view, &enabled)) return 1;

  uint32_t id = 0;
  for (;;) {
    bool found;
    if (!zbs_next_set(&view, id, &id, &found)) return 1;
    if (!found) break;
    if (!zbs_sparse_insert(&entities, id)) return 1;
    ++id;
  }
  if (!zbs_sparse_remove(&entities, 64)) return 1;
  printf("Active visible entities after removing 64:");
  for (uint32_t i = 0; i < entities.count; ++i) printf(" %" PRIu32, dense[i]);
  puts("");
  return 0;
}
