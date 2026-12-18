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

static int cra_test_failed_segment(bool descendant)
{
    int failures = 0;
    struct cra_env e = {0};
    struct block p = {0}, x[2] = {0}, y[3] = {0};
    struct uint256 ph, xh[2], yh[3];
    struct cra_hook_capture cap = {0};
    struct node_db db = {0};
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    coins_view_kv_init(&backing);
    coins_view_cache_init(&coins, &backing.view);
    int nx = descendant ? 2 : 1;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_open(&e));
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    ASSERT(cra_ingest(&e, &p, "P"));
    ASSERT(cra_make_branch(&e, x, xh, nx, &ph, 0));
    ASSERT(cra_ingest_branch(&e, x, nx));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh[nx - 1], nx + 1));
    ASSERT(cra_make_branch(&e, y, yh, nx + 1, &ph, 1));
    ASSERT(cra_headers_branch(&e, y, nx + 1));
    ASSERT(cra_ingest_branch(&e, y, nx));
    struct block_index *old = block_map_find(&e.ms.map_block_index, &xh[nx - 1]);
    ASSERT(old != NULL);
    old->nStatus |= descendant ? BLOCK_FAILED_CHILD : BLOCK_FAILED_VALID;
    uint64_t before = utxo_apply_stage_reorg_unwound_total();
    ASSERT(cra_ingest(&e, &y[nx], "branch"));
    cra_drain(&e);
    ASSERT(utxo_apply_stage_reorg_unwound_total() > before);
    ASSERT(cap.calls == 1);
    ASSERT(cap.first == 2 && cap.last == nx + 1 && cap.fork == 1);
    ASSERT(memcmp(cap.first_hash, xh[0].data, 32) == 0);
    ASSERT(memcmp(cap.last_hash, xh[nx - 1].data, 32) == 0);
    bool pending = true;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(node_db_open(&db, ":memory:"));
    struct boot_svc_ctx svc = {.state = &e.ms, .node_db = &db, .mempool = &pool,
        .coins_tip = &coins, .params = e.cp, .datadir = e.dir};
    struct utxo_reorg_record r = {.fork_height = 1, .first_height = 2,
                                  .last_height = nx + 1};
    memcpy(r.first_hash, xh[0].data, 32);
    memcpy(r.last_hash, xh[nx - 1].data, 32);
    ASSERT(cra_put_record(progress_store_db(), &r));
    boot_register_process_block_hooks(&svc);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), false));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (db.open) node_db_close(&db);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    block_free(&p);
    for (int i = 0; i < 2; i++) block_free(&x[i]);
    for (int i = 0; i < 3; i++) block_free(&y[i]);
    cra_close(&e);
    return failures;
}

static int cra_test_failed_tip_reconciled(void)
{
    printf("\n=== chain_reorg_adoption: failed displaced tip is reconciled ===\n");
    return cra_test_failed_segment(false);
}

static int cra_test_failed_descendant_reconciled(void)
{
    printf("\n=== chain_reorg_adoption: failed descendant in the displaced segment is reconciled ===\n");
    return cra_test_failed_segment(true);
}

static int cra_test_invalidation_repeat(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: reconcile after the invalidation restore changes nothing ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x = {0}, y1 = {0};
    struct uint256 ph, xh, y1h, input;
    struct node_db db = {0};
    struct wallet *wallet = NULL;
    struct wallet_tx first = {0}, second = {0};
    stage_t *probe = NULL;
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    coins_view_kv_init(&backing);
    coins_view_cache_init(&coins, &backing.view);
    bool opened = false;
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(cra_open(&e)); opened = true;
    ASSERT(node_db_open(&db, ":memory:"));
    wallet = calloc(1, sizeof(*wallet));
    ASSERT(wallet != NULL);
    wallet_init_zeroed(wallet);
    struct privkey key;
    struct pubkey pub = {0};
    privkey_make_new(&key, true);
    ASSERT(privkey_get_pubkey(&key, &pub));
    ASSERT(keystore_add_key(&wallet->keystore, &key));
    struct key_id owner = pubkey_get_id(&pub);
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    ASSERT(cra_ingest(&e, &p, "P"));
    memset(input.data, 0x71, 32);
    const uint8_t script[] = {0x51};
    ASSERT(coins_kv_add(progress_store_db(), input.data, 0, 1000000, 1, false,
                        script, sizeof(script)));
    ASSERT(cra_build_spending_x(&e, &x, &ph, &input, &owner));
    block_get_hash(&x, &xh);
    ASSERT(cra_ingest(&e, &x, "X"));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh, 2));
    wallet->best_block_height = 2;
    ASSERT(cra_record_real_wallet(&db, wallet, &x.vtx[1], &xh, &owner));
    ASSERT(cra_build(&y1, 2, &ph, e.cp, 1));
    block_get_hash(&y1, &y1h);
    ASSERT(cra_header(&e, &y1, "Y1"));
    ASSERT(cra_ingest(&e, &y1, "Y1"));
    struct block_index *alternate = block_map_find(&e.ms.map_block_index, &y1h);
    ASSERT(alternate != NULL);
    ASSERT(active_chain_move_window_tip(&e.ms.chain_active, alternate));
    probe = stage_create("cra_repeat_unwind", cra_noop_step, NULL);
    ASSERT(probe != NULL);
    _Atomic uint64_t unwound = 0;
    _Atomic int64_t last = 0;
    progress_store_tx_lock();
    bool unwind_ok = utxo_apply_reorg_unwind_if_needed(
        progress_store_db(), probe, &e.ms, &unwound, &last);
    progress_store_tx_unlock();
    ASSERT(unwind_ok && atomic_load(&unwound) == 1);
    ASSERT(coins_kv_exists_checked(progress_store_db(), input.data, 0) == 1);
    struct block_index *old = block_map_find(&e.ms.map_block_index, &xh);
    ASSERT(old != NULL);
    ASSERT(active_chain_move_window_tip(&e.ms.chain_active, old));
    struct boot_svc_ctx svc = {.state = &e.ms, .node_db = &db,
        .wallet = wallet, .mempool = &pool, .coins_tip = &coins,
        .params = e.cp, .datadir = e.dir};
    boot_register_process_block_hooks(&svc);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_activation_controller(boot_activation_controller);
    ASSERT(process_block_invalidate(&e.ms, &xh, NULL) == INVALIDATE_OK);
    ASSERT(wallet_get_tx_copy(wallet, &x.vtx[1].hash, &first));
    ASSERT(first.confirms == 0 && uint256_is_null(&first.hash_block));
    ASSERT(tx_mempool_exists(&pool, &x.vtx[1].hash));
    ASSERT(tx_mempool_size(&pool) == 1);
    ASSERT(sqlite3_exec(db.db,
        "CREATE TEMP TABLE cra_before_tx AS SELECT * FROM wallet_transactions;"
        "CREATE TEMP TABLE cra_before_utxo AS SELECT * FROM wallet_utxos;",
        NULL, NULL, NULL) == SQLITE_OK);
    struct utxo_reorg_record r = {.fork_height = 1, .first_height = 2,
                                  .last_height = 2};
    memcpy(r.first_hash, xh.data, 32);
    memcpy(r.last_hash, xh.data, 32);
    ASSERT(cra_put_record(progress_store_db(), &r));
    boot_register_process_block_hooks(&svc);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), false));
    bool pending = true;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(wallet_get_tx_copy(wallet, &x.vtx[1].hash, &second));
    ASSERT(second.confirms == first.confirms &&
           uint256_eq(&second.hash_block, &first.hash_block));
    ASSERT(cra_sql_scalar(db.db,
        "SELECT count(*) FROM (SELECT * FROM wallet_transactions EXCEPT SELECT * FROM cra_before_tx)") == 0);
    ASSERT(cra_sql_scalar(db.db,
        "SELECT count(*) FROM (SELECT * FROM cra_before_tx EXCEPT SELECT * FROM wallet_transactions)") == 0);
    ASSERT(cra_sql_scalar(db.db,
        "SELECT count(*) FROM (SELECT * FROM wallet_utxos EXCEPT SELECT * FROM cra_before_utxo)") == 0);
    ASSERT(cra_sql_scalar(db.db,
        "SELECT count(*) FROM (SELECT * FROM cra_before_utxo EXCEPT SELECT * FROM wallet_utxos)") == 0);
    ASSERT(tx_mempool_exists(&pool, &x.vtx[1].hash));
    ASSERT(tx_mempool_size(&pool) == 1);
_test_next:
    process_block_set_activation_controller(NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    transaction_free(&first.tx);
    transaction_free(&second.tx);
    if (wallet) { wallet_free(wallet); free(wallet); }
    if (db.open) node_db_close(&db);
    if (probe) stage_destroy(probe);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    block_free(&p); block_free(&x); block_free(&y1);
    if (opened) cra_close(&e);
    return failures;
}
#endif
