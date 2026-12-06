/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Public contract for verified pointer-free block-index snapshots. */

#ifndef ZCL_SERVICES_BLOCK_INDEX_SNAPSHOT_H
#define ZCL_SERVICES_BLOCK_INDEX_SNAPSHOT_H

#include <stddef.h>
#include <stdint.h>

#include "util/result.h"

#define BLOCK_INDEX_SNAPSHOT_HEADER_SIZE 192u
#define BLOCK_INDEX_SNAPSHOT_RECORD_SIZE 272u
#define BLOCK_INDEX_SNAPSHOT_STAMP_SIZE 128u
#define BLOCK_INDEX_SNAPSHOT_MAX_ENTRIES 10000000u

struct block_index;
struct chain_params;
struct main_state;

struct block_index_snapshot_expectation {
    uint32_t entry_count;
    int32_t tip_height;
    uint8_t tip_hash[32];
};

/* The tip must be the active-chain entry owned by the state's block map. */
struct zcl_result block_index_snapshot_save(
    const char *datadir, struct main_state *state,
    const struct chain_params *params, const struct block_index *tip);

/* Success keeps the contiguous rows alive for the process lifetime. Any
 * refusal restores the empty block map and releases all attempt-owned rows. */
struct zcl_result block_index_snapshot_load(
    const char *datadir, struct main_state *state,
    const struct chain_params *params,
    const struct block_index_snapshot_expectation *expected);

#ifdef ZCL_TESTING
void block_index_snapshot_test_free_rows(struct block_index *rows,
                                         size_t count);
#endif

#endif
