/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Isolated tests for the Phase 3 chain_restore_planner extraction. */

#include "test/test_core.h"
#include "services/chain_restore_planner.h"
#include "services/chain_restore_integrity.h"
#include "services/chain_restore_repair.h"
#include "services/chain_restore_disk_repair.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "platform/private_directory.h"
#include "primitives/block.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <limits.h>
#include <sqlite3.h>
#include <string.h>

static int g_cases;

#define PLANNER_TEST(name) \
    do { \
        ++g_cases; \
        printf("chain_restore_planner: %s... ", (name)); \
    } while (0)

static int test_null_coins_best_hash(void)
{
    int failures = 0;
    PLANNER_TEST("null coins_best_hash fails and skips activate");
    struct chain_restore_input in = {0};
    struct chain_restore_plan plan;

    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_FAILED);
    ASSERT(plan.should_skip_activate == true);
    ASSERT(strstr(plan.reason, "no UTXO state") != NULL);
    PASS();
_test_next:
    return failures;
}

static int test_hash_found_in_index(void)
{
    int failures = 0;
    PLANNER_TEST("hash found in index sets tip/header");
    struct chain_restore_input in = {0};
    uint256_set_hex(&in.coins_best_hash, "0000abcd");
    in.hash_found_in_map = true;
    in.found_height = 500000;
    in.source = CHAIN_RESTORE_SRC_LDB_IMPORT;
    struct chain_restore_plan plan;

    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_FOUND_IN_INDEX);
    ASSERT(plan.should_set_chain_tip == true);
    ASSERT(plan.should_set_best_header == true);
    ASSERT(plan.should_create_anchor == false);
    ASSERT(plan.should_skip_activate == true);
    ASSERT(plan.anchor_height == 500000);
    ASSERT(uint256_eq(&plan.anchor_hash, &in.coins_best_hash));
    PASS();
_test_next:
    return failures;
}

static int test_indexed_genesis(void)
{
    int failures = 0;
    PLANNER_TEST("indexed genesis takes precedence over anchor creation");
    struct chain_restore_input in = {
        .hash_found_in_map = true,
        .utxo_max_height = 10,
    };
    uint256_set_hex(&in.coins_best_hash, "01");
    struct chain_restore_plan plan;
    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_FOUND_IN_INDEX);
    ASSERT(plan.anchor_height == 0);
    ASSERT(plan.should_set_chain_tip);
    ASSERT(!plan.should_create_anchor);
    PASS();
_test_next:
    return failures;
}

static int test_validate_tip_identity(void)
{
    int failures = 0;
    PLANNER_TEST("restore validation checks both height and hash");
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 tip_hash, fork_hash;
    uint256_set_hex(&tip_hash, "01");
    uint256_set_hex(&fork_hash, "02");
    struct block_index *tip = chainstate_insert_block_index(
        (struct chainstate *)&ms, &tip_hash);
    ASSERT(tip != NULL);
    ASSERT(chainstate_insert_block_index((struct chainstate *)&ms, &fork_hash));
    tip->nHeight = 1;
    ASSERT(active_chain_move_window_tip(&ms.chain_active, tip));

    struct chain_restore_validation val;
    chain_restore_validate(&val, &ms, &fork_hash, 1);
    ASSERT(val.anchor_in_map);
    ASSERT(val.tip_matches_expected);
    ASSERT(!val.all_ok);
    chain_restore_validate(&val, &ms, &tip_hash, 1);
    ASSERT(val.all_ok);

    tip->nHeight = 0;
    ASSERT(active_chain_move_window_tip(&ms.chain_active, tip));
    chain_restore_validate(&val, &ms, &tip_hash, 0);
    ASSERT(val.all_ok);
    PASS();
_test_next:
    main_state_free(&ms);
    return failures;
}

static int test_unbacked_ancestor_cycle(void)
{
    int failures = 0;
    PLANNER_TEST("unbacked ancestor search terminates on corrupt links");
    struct block_index tip = {0}, parent = {0};
    ASSERT(chain_restore_nearest_consensus_backed_ancestor(&tip) == NULL);
    tip.pprev = &tip;
    ASSERT(chain_restore_nearest_consensus_backed_ancestor(&tip) == NULL);
    tip.pprev = &parent;
    parent.pprev = &tip;
    ASSERT(chain_restore_nearest_consensus_backed_ancestor(&tip) == NULL);
    PASS();
_test_next:
    return failures;
}

static int test_disk_rebuild_long_path(struct main_state *ms,
                                       struct block_index *tip, const char *dir)
{
    int failures = 0;
    PLANNER_TEST("block paths cannot alias a file after truncation");
    char alias[577];
    static const char suffix[] = "/blocks/blk00000.dat";
    const size_t truncated_len = sizeof(alias) - 2;
    memset(alias, '/', truncated_len);
    memcpy(alias, dir, strlen(dir));
    memcpy(alias + truncated_len - (sizeof(suffix) - 1), suffix,
           sizeof(suffix) - 1);
    alias[truncated_len] = 'x';
    alias[truncated_len + 1] = '\0';
    ASSERT(chain_restore_rebuild_active_chain_from_disk(ms, tip, alias) == 0);
    ASSERT(chain_restore_rebuild_active_chain_from_block_files(ms, tip, alias) == 0);
    PASS();
_test_next:
    return failures;
}

static int test_disk_rebuild_header_allocation(struct main_state *ms,
                                               struct block_index *tip,
                                               const char *dir)
{
    int failures = 0;
    PLANNER_TEST("header allocation failure leaves the block index intact");
    tip->nVersion = 0;
    tip->nFile = 7;
    tip->nStatus = 0;
    zcl_alloc_fault_fail_nth("block_index_hdrext", 1);
    int populated = chain_restore_rebuild_active_chain_from_block_files(ms, tip, dir);
    zcl_alloc_fault_clear();
    ASSERT(populated == 0);
    ASSERT(tip->nVersion == 0);
    ASSERT(tip->nFile == 7);
    ASSERT(tip->nStatus == 0);
    ASSERT(chain_restore_rebuild_active_chain_from_block_files(ms, tip, dir) == 1);
    ASSERT(tip->nVersion == 4);
    ASSERT(tip->nFile == 0);
    ASSERT(tip->nStatus & BLOCK_HAVE_DATA);
    PASS();
_test_next:
    return failures;
}

static int test_backfill_header_allocation(struct main_state *ms,
                                           struct block_index *tip,
                                           const char *dir)
{
    int failures = 0;
    PLANNER_TEST("backfill leaves nBits unset when header allocation fails");
    tip->nHeight = 1;
    zcl_alloc_fault_fail_nth("block_index_hdrext", 1);
    int fixed = chain_restore_backfill_nbits_from_disk(ms, dir);
    zcl_alloc_fault_clear();
    tip->nHeight = 0;
    ASSERT(fixed == 0);
    ASSERT(tip->nVersion == 0);
    ASSERT(tip->nBits == 0);
    PASS();
_test_next:
    return failures;
}

static int test_disk_scan_io_error(struct main_state *ms,
                                   struct block_index *tip, const char *dir)
{
    int failures = 0;
    PLANNER_TEST("disk scan discards its index after a file access error");
    char path[320];
    snprintf(path, sizeof(path), "%s/blocks/blk00001.dat", dir);
    ASSERT(platform_private_directory_create(path));
    ASSERT(chain_restore_rebuild_active_chain_from_block_files(ms, tip, dir) == 0);
    PASS();
_test_next:
    test_rm_rf(path);
    return failures;
}

static int test_disk_scan_torn_frame(struct main_state *ms,
                                     struct block_index *tip, const char *dir)
{
    int failures = 0;
    PLANNER_TEST("disk scan rejects a complete header in a torn frame");
    char path[320];
    snprintf(path, sizeof(path), "%s/blocks/blk00000.dat", dir);
    FILE *file = fopen(path, "r+b");
    ASSERT(file != NULL);
    const unsigned char size[4] = {0, 16, 0, 0};
    bool wrote = fseek(file, 4, SEEK_SET) == 0 &&
                 fwrite(size, 1, sizeof(size), file) == sizeof(size);
    int closed = fclose(file);
    ASSERT(wrote);
    ASSERT(closed == 0);
    ASSERT(chain_restore_rebuild_active_chain_from_block_files(ms, tip, dir) == 0);
    PASS();
_test_next:
    return failures;
}

static int test_disk_rebuild_without_projection(void)
{
    int failures = 0;
    PLANNER_TEST("disk walks require allocated projection slots");
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "restore_planner", "disk_bounds");
    struct main_state ms;
    main_state_init(&ms);
    struct block block;
    block_init(&block);
    block.header.nVersion = 4;
    block.header.hashMerkleRoot.data[0] = 1;
    block.header.nBits = 0x1f07ffff;
    struct disk_block_pos pos = {0};
    const struct chain_params *params = chain_params_get();
    ASSERT(write_block_to_disk(&block, &pos, dir, params->pchMessageStart));
    struct uint256 hash;
    block_get_hash(&block, &hash);
    struct block_index *tip = chainstate_insert_block_index(
        (struct chainstate *)&ms, &hash);
    ASSERT(tip != NULL);
    tip->nHeight = 0;
    tip->nStatus = BLOCK_HAVE_DATA;
    tip->nFile = pos.nFile;
    tip->nDataPos = pos.nPos;
    ASSERT(chain_restore_rebuild_active_chain_from_disk(&ms, tip, dir) == 0);
    ASSERT(chain_restore_rebuild_active_chain_from_block_files(&ms, tip, dir) == 0);

    ASSERT(active_chain_install_tip_slot(&ms.chain_active, tip));
    ASSERT(chain_restore_rebuild_active_chain_from_disk(&ms, tip, dir) == 1);
    PASS();
    failures += test_disk_rebuild_long_path(&ms, tip, dir);
    failures += test_backfill_header_allocation(&ms, tip, dir);
    failures += test_disk_rebuild_header_allocation(&ms, tip, dir);
    failures += test_disk_scan_io_error(&ms, tip, dir);
    failures += test_disk_scan_torn_frame(&ms, tip, dir);
_test_next:
    block_free(&block);
    main_state_free(&ms);
    test_rm_rf(dir);
    return failures;
}

static int test_rebuild_unrepresentable_slot_count(void)
{
    int failures = 0;
    PLANNER_TEST("restore rejects an unrepresentable slot count");
    struct main_state ms;
    main_state_init(&ms);
    struct block_index tip = { .nHeight = INT_MAX };
    ASSERT(chain_restore_rebuild_active_chain(&ms, &tip, NULL) == 0);
    tip.nHeight = INT_MAX - 1023;
    ASSERT(chain_restore_rebuild_active_chain(&ms, &tip, NULL) == 0);
    ASSERT(active_chain_cached_height(&ms.chain_active) == -1);
    PASS();
_test_next:
    main_state_free(&ms);
    return failures;
}

static int test_wide_served_floor(void)
{
    int failures = 0;
    PLANNER_TEST("quarantine honors the full SQLite finalized height");
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "restore_planner", "wide_floor");
    struct main_state ms;
    main_state_init(&ms);
    progress_store_close();
    ASSERT(progress_store_open(dir));
    ASSERT(sqlite3_exec(progress_store_db(),
        "CREATE TABLE tip_finalize_log(height INTEGER PRIMARY KEY, ok INTEGER);"
        "INSERT INTO tip_finalize_log VALUES(4294967296,1);",
        NULL, NULL, NULL) == SQLITE_OK);

    struct uint256 hash;
    uint256_set_hex(&hash, "01");
    struct block_index *genesis = chainstate_insert_block_index(
        (struct chainstate *)&ms, &hash);
    ASSERT(genesis != NULL);
    genesis->nHeight = 0;
    genesis->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    genesis->nTx = 1;
    genesis->nChainTx = 1;
    genesis->nBits = 0x1f07ffff;
    ASSERT(block_index_set_merkle_nonce(genesis, &hash, &hash));
    ASSERT(chain_restore_block_is_consensus_backed(genesis));

    uint256_set_hex(&hash, "02");
    struct block_index *tip = chainstate_insert_block_index(
        (struct chainstate *)&ms, &hash);
    ASSERT(tip != NULL);
    tip->nHeight = 1;
    tip->pprev = genesis;
    ASSERT(active_chain_move_window_tip(&ms.chain_active, tip));
    struct zcl_result result = chain_restore_finalize(&ms, NULL);
    ASSERT(!result.ok);
    ASSERT(active_chain_cached_tip(&ms.chain_active) == tip);
    PASS();
_test_next:
    progress_store_close();
    main_state_free(&ms);
    test_rm_rf(dir);
    return failures;
}

static int test_hash_missing_with_utxo_height(void)
{
    int failures = 0;
    PLANNER_TEST("missing hash with utxo height creates anchor");
    struct chain_restore_input in = {0};
    uint256_set_hex(&in.coins_best_hash, "0000abcd");
    in.hash_found_in_map = false;
    in.utxo_max_height = 3072280;
    in.source = CHAIN_RESTORE_SRC_NORMAL_BOOT;
    struct chain_restore_plan plan;

    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_ANCHOR_CREATED);
    ASSERT(plan.should_create_anchor == true);
    ASSERT(plan.should_set_snapshot_anchor == true);
    ASSERT(plan.should_set_chain_tip == false);
    ASSERT(plan.should_set_best_header == false);
    ASSERT(plan.should_skip_activate == true);
    ASSERT(plan.anchor_height == 3072280);
    ASSERT(uint256_eq(&plan.anchor_hash, &in.coins_best_hash));
    PASS();
_test_next:
    return failures;
}

static int test_hash_missing_without_height(void)
{
    int failures = 0;
    PLANNER_TEST("missing hash without height awaits p2p");
    struct chain_restore_input in = {0};
    uint256_set_hex(&in.coins_best_hash, "0000abcd");
    in.hash_found_in_map = false;
    in.utxo_max_height = 0;
    struct chain_restore_plan plan;

    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_FAILED);
    ASSERT(plan.should_skip_activate == true);
    ASSERT(strstr(plan.reason, "awaiting P2P") != NULL);
    PASS();
_test_next:
    return failures;
}

static int test_source_in_reason(void)
{
    int failures = 0;
    PLANNER_TEST("source influences anchor reason");
    struct chain_restore_input in = {0};
    uint256_set_hex(&in.coins_best_hash, "0000abcd");
    in.hash_found_in_map = false;
    in.utxo_max_height = 100000;
    in.source = CHAIN_RESTORE_SRC_SNAPSHOT;
    struct chain_restore_plan plan;

    chain_restore_plan(&plan, &in);

    ASSERT(plan.next_state == CHAIN_RESTORE_ANCHOR_CREATED);
    ASSERT(strstr(plan.reason, "snapshot") != NULL);
    PASS();
_test_next:
    return failures;
}

int test_chain_restore_planner(void)
{
    int failures = 0;
    g_cases = 0;
    printf("\n=== chain_restore_planner tests ===\n");
    failures += test_null_coins_best_hash();
    failures += test_hash_found_in_index();
    failures += test_indexed_genesis();
    failures += test_validate_tip_identity();
    failures += test_unbacked_ancestor_cycle();
    failures += test_disk_rebuild_without_projection();
    failures += test_rebuild_unrepresentable_slot_count();
    failures += test_wide_served_floor();
    failures += test_hash_missing_with_utxo_height();
    failures += test_hash_missing_without_height();
    failures += test_source_in_reason();
    printf("chain_restore_planner: %d/%d passed, %d failed\n",
           g_cases - failures, g_cases, failures);
    return failures;
}
