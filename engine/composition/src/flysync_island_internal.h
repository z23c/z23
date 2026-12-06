/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared types, state, and helpers across the FlySync island window
 * and phase/boot translation units. */

#ifndef ZCL_FLYSYNC_ISLAND_INTERNAL_H
#define ZCL_FLYSYNC_ISLAND_INTERNAL_H

#include "config/flysync_island.h"

#include "chain/checkpoints.h"
#include "core/arith_uint256.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct block_index;
struct disk_block_index;

#define FSI_SUBSYS "flysync"

/* Shared FlySync process state owned by flysync_island.c. */
extern _Atomic bool g_fsi_recovering;
extern _Atomic uint64_t g_fsi_window_headers_seeded;

#ifdef ZCL_TESTING
extern _Atomic(flysync_frozen_verify_fn) g_fsi_test_verify;
extern struct rom_state_rung g_fsi_test_rung;
extern _Atomic bool g_fsi_test_rung_set;
#endif

const char *fsi_datadir(void);
bool fsi_recovery_lease_and_marker(const char *datadir);
bool fsi_fall_back_at(struct main_state *ms, const char *why, bool respawn);

/* Window verification, seeding, detach, reconcile, and projection helpers. */
const struct rom_state_rung *fsi_rung_at(int32_t height);
bool fsi_anchor_equal(const struct island_anchor *a,
                      const struct island_anchor *b);
bool fsi_detach_no_oom(struct main_state *ms, const struct island_anchor *a);
bool fsi_boot_detach_fallen_back(struct main_state *ms);
bool fsi_boot_reconcile_checked(struct main_state *ms);
bool fsi_disk_to_header(const struct disk_block_index *row,
                        struct block_header *header);
bool fsi_rebuild_window_projection(const struct block_header *boot_window,
                                   const struct island_anchor *anchor);
bool fsi_materialize_boot_window(struct main_state *ms,
                                 const struct island_anchor *anchor,
                                 const struct block_header *boot_window,
                                 const char **why);

#endif /* ZCL_FLYSYNC_ISLAND_INTERNAL_H */
