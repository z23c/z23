/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord-style model: MMB Leaf Store
 *
 * Persists MMB leaf hashes to a flat file for FlyClient proof building.
 * Memory-mapped for O(1) access to any leaf hash.
 *
 * File format: leaf_hash[32] × num_leaves (append-only)
 * ~96 MB for 3M blocks. mmap'd read-only after initial build.
 *
 * validates :num_leaves matches MMB num_leaves
 * validates :file_size == num_leaves * 32
 */

#ifndef ZCL_DB_MODEL_MMB_LEAF_STORE_H
#define ZCL_DB_MODEL_MMB_LEAF_STORE_H

#include "chain/mmb.h"
#include "models/activerecord.h"
#include "platform/read_mapping.h"
#include <stdint.h>
#include <stdbool.h>

struct mmb_leaf_store {
    char     path[256];    /* UTF-8; overlong paths are rejected, not cut */
    int      fd;
    const uint8_t *map;    /* read-only mapped leaf hashes, 32 bytes each */
    struct platform_read_mapping mapping;
    uint64_t num_leaves;
    uint64_t capacity;     /* file size / 32 */
    bool     dirty;        /* descriptor writes await a durability sync */
    bool     open;
};

/* Validate the store record — path must be present and file size
 * (if any) must be a clean multiple of 32 bytes. Used at open time
 * and exposed so the AR-style model contract is satisfied. */
bool mmb_leaf_store_validate(struct mmb_leaf_store *store,
                             struct ar_errors *errors);

/* Open or create the leaf store at the given path.
 * If file exists, it must be a regular file holding a whole number of
 * leaves, and it is validated and mmap'd. A torn or non-regular file, one
 * that cannot be opened, or whose leaves cannot be mapped, is refused:
 * returns false and the store stays closed. */
bool mmb_leaf_store_open(struct mmb_leaf_store *store, const char *path);

/* Close and unmap the store. A NULL or already-closed store is ignored. */
void mmb_leaf_store_close(struct mmb_leaf_store *store);

/* Append a leaf hash. Extends the file by 32 bytes.
 * Must be called in order (leaf 0, 1, 2, ...). False, with the file as it
 * was, when the leaf cannot be written whole; the file's torn tail is taken
 * back, or the store closed when that is refused. A backing file that is no
 * longer a whole number of leaves closes the store. */
bool mmb_leaf_store_append(struct mmb_leaf_store *store,
                           const uint8_t hash[32]);

/* Repair one existing leaf in place without changing the descriptor cursor.
 * The index must already exist; callers remap after a repair batch. A repair
 * that cannot write the whole leaf puts the committed bytes back, or closes
 * the store when it cannot. */
bool mmb_leaf_store_write_at(struct mmb_leaf_store *store, uint64_t index,
                             const uint8_t hash[32]);

/* Refresh mmap after appends have extended the backing file. */
bool mmb_leaf_store_remap(struct mmb_leaf_store *store);

/* Get pointer to leaf hash at index (O(1) via mmap). */
const uint8_t *mmb_leaf_store_get(const struct mmb_leaf_store *store,
                                  uint64_t index);

/* Get the full leaf hash array for mmb_prove().
 * Returns pointer to contiguous 32-byte hashes. */
const uint8_t (*mmb_leaf_store_all(const struct mmb_leaf_store *store))[32];

/* Drop the resident pages of the leaf map once a full scan is done (boot
 * validation, the snapshot-offer replay). Pure residency: the mapping stays
 * valid and the next reader of a dropped page faults the same bytes back in
 * from the file, so nothing is written. Returns the page-aligned boundary the
 * whole pages below it were released from (zero first); 0 where the platform
 * has no drop primitive. A partial tail page stays resident. */
size_t mmb_leaf_store_release_residency(struct mmb_leaf_store *store);

/* Rebuild from block index: iterate all blocks, compute leaf hashes,
 * write to file. Called at startup if file is missing or short.
 * Returns number of leaves written. A rebuild that cannot truncate the file
 * leaves the store showing what was committed, or closes it when even that
 * is impossible. */
uint64_t mmb_leaf_store_rebuild(struct mmb_leaf_store *store,
                                const void *chain_active);

/* Leaf hash for one active-chain height, the single construction shared by
 * rebuild and extend. False when the height has no block index or hash, and
 * when a boundary utxo_root that may exist cannot be read back: the leaf is
 * then never built from an unknown root. Nothing is written to out on false. */
bool mmb_leaf_store_hash_at(const void *chain_active, int height,
                            uint8_t out[32]);

/* Hash 4 rich MMB leaves simultaneously via sha3_256_x4. Produces byte-identical
 * digests to calling mmb_hash_leaf() four times. */
void mmb_hash_leaves_x4(const struct mmb_leaf leaves[4], uint8_t out[4][32]);

/* Append leaves for heights [from_height, tip] to a store whose existing
 * content is a valid prefix. Returns the number of leaves appended. Heights
 * without a leaf are skipped; the run stops at the first leaf that cannot be
 * built or written and keeps every whole leaf before it. */
uint64_t mmb_leaf_store_extend(struct mmb_leaf_store *store,
                               const void *chain_active, int from_height);

#ifdef ZCL_TESTING
void mmb_leaf_store_test_set_parallel_min(int min_leaves);
#endif

#endif
