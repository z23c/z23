/* purpose: Exercise fold publication and displaced-segment reconciliation. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef CRA_RECONCILE_INCLUDED
typedef int cra_reconcile_separate_translation_unit;
#else

#include "jobs/mint_fold_ceiling.h"
#include "services/header_admit_inbox.h"
#include "storage/disk_block_io.h"

static bool cra_read_hstar(int32_t *height)
{
    int32_t floor = -1;
    progress_store_tx_lock();
    bool ok = reducer_frontier_compute_hstar(progress_store_db(), height, &floor);
    progress_store_tx_unlock();
    return ok;
}

static int cra_test_fold_log(bool with_record)
{
    int failures = 0;
    struct cra_env e = {0};
    struct block p = {0};
    struct uint256 ph;
    struct cra_hook_capture cap = {.fail = true};
    FILE *capture = NULL;
    int saved_stderr = -1;
    int32_t before = -1, after = -1;
    bool pending = false;
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(cra_open(&e));
    ASSERT(sqlite3_exec(progress_store_db(),
        "INSERT OR REPLACE INTO utxo_apply_log "
        "(height,status,ok,spent_count,added_count,total_value_delta,applied_at) "
        "VALUES(0,'verified',1,0,0,0,1)", NULL, NULL, NULL) == SQLITE_OK);
    ASSERT(tip_finalize_stage_seed_anchor(0, e.cp->consensus.hashGenesisBlock.data, false));
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    struct header_admit_msg msg = {.hash = ph, .has_header = true,
                                   .header = p.header, .height = -1};
    ASSERT(mailbox_header_admit_push(&msg));
    (void)header_admit_stage_drain(100);
    struct block_index *bi = block_map_find(&e.ms.map_block_index, &ph);
    ASSERT(bi != NULL);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    ASSERT(write_block_to_disk(&p, &pos, e.netdir, e.cp->pchMessageStart));
    ASSERT(block_index_set_have_data_verified(bi, &pos, e.netdir));
    mint_fold_ceiling_set(1);
    ASSERT(reducer_kick_unbudgeted(e.ctl) > 0);
    ASSERT(reducer_kick_unbudgeted(e.ctl) == 0);
    ASSERT(cra_read_hstar(&before));
    printf("chain_reorg_adoption: fold fixture H*=%d\n", before);
    ASSERT(before == 0);
    struct tip_finalize_row_probe prev, own;
    ASSERT(tip_finalize_stage_row_probe(progress_store_db(), 0, &prev));
    ASSERT(prev.found && prev.ok && prev.is_finalized && prev.has_hash);
    ASSERT(memcmp(prev.hash, ph.data, 32) == 0);
    ASSERT(tip_finalize_stage_row_probe(progress_store_db(), 1, &own) && !own.found);
    struct utxo_reorg_record record = {.fork_height = 0, .first_height = 1,
                                       .last_height = 1};
    memcpy(record.first_hash, ph.data, 32);
    memcpy(record.last_hash, ph.data, 32);
    if (with_record) {
        ASSERT(cra_put_record(progress_store_db(), &record));
        utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
        ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    }
    capture = tmpfile();
    ASSERT(capture != NULL);
    fflush(stderr);
    saved_stderr = dup(STDERR_FILENO);
    ASSERT(saved_stderr >= 0);
    ASSERT(dup2(fileno(capture), STDERR_FILENO) >= 0);
    bool result = boot_full_fold_drain_trailing(e.ctl, progress_store_db(), 1, ph.data);
    fflush(stderr);
    ASSERT(dup2(saved_stderr, STDERR_FILENO) >= 0);
    close(saved_stderr);
    saved_stderr = -1;
    ASSERT(result == !with_record);
    ASSERT(cra_read_hstar(&after) && after == (with_record ? before : 1));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending == with_record);
    rewind(capture);
    char output[8192] = {0};
    size_t n = fread(output, 1, sizeof(output) - 1, capture);
    ASSERT(!ferror(capture) && n < sizeof(output) - 1);
    if (with_record) {
        ASSERT(strstr(output, "tip was NOT published") != NULL);
        ASSERT(strstr(output, "pending reconcile record") != NULL);
        ASSERT(strstr(output, "published the fold target") == NULL);
    } else {
        ASSERT(strstr(output, "published the fold target") != NULL);
    }
_test_next:
    if (saved_stderr >= 0) {
        fflush(stderr);
        if (dup2(saved_stderr, STDERR_FILENO) < 0)
            fprintf(stdout, "chain_reorg_adoption: failed to restore stderr\n");
        close(saved_stderr);
    }
    if (capture) fclose(capture);
    mint_fold_ceiling_set(MINT_FOLD_NO_CEILING);
    utxo_reorg_reconcile_bind(NULL, NULL);
    block_free(&p);
    cra_close(&e);
    return failures;
}

static int cra_test_fold_pending_log(void)
{
    printf("\n=== chain_reorg_adoption: pending reconcile refuses fold publication ===\n");
    return cra_test_fold_log(true);
}

static int cra_test_fold_published_log(void)
{
    printf("\n=== chain_reorg_adoption: trailing drain publishes when nothing is pending ===\n");
    return cra_test_fold_log(false);
}
#endif
