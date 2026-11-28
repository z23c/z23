/* purpose: Prove displaced wallet guards, longer adoption, and tick retry. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef CRA_GUARD_INCLUDED
typedef int cra_guard_separate_translation_unit;
#endif
#if defined(CRA_GUARD_INCLUDED) && defined(ZCL_TESTING)
#include "models/tx_index.h"
#include "storage/event_log.h"
#include "storage/wallet_projection.h"

extern void boot_reorg_trace_reset_for_test(void);
extern void boot_reorg_trace_read_for_test(size_t *, size_t *, size_t *);

static int cra_guard_live_other(void)
{
    int failures = 0;
    printf("\n=== G-T1: live replacement entry and all marks survive ===\n");
    struct wallet *w = calloc(1, sizeof(*w));
    struct transaction tx = {0};
    struct wallet_tx snapshot = {0};
    uint8_t old[32]; memset(old, 0x33, 32);
    ASSERT(w != NULL);
    wallet_init_zeroed(w);
    transaction_init(&tx);
    ASSERT(transaction_alloc(&tx, 1, 1));
    memset(tx.hash.data, 0x11, 32);
    memset(tx.vin[0].prevout.hash.data, 0x22, 32);
    tx.v_shielded_spend = calloc(1, sizeof(*tx.v_shielded_spend));
    ASSERT(tx.v_shielded_spend != NULL);
    tx.num_shielded_spend = 1;
    memset(tx.v_shielded_spend[0].nullifier.data, 0x44, 32);
    struct wallet_tx live = {.tx = tx, .used = true, .confirms = 7};
    memset(live.hash_block.data, 0x55, 32);
    ASSERT(wallet_add_to_wallet(w, &live));
    w->sapling_notes = calloc(2, sizeof(*w->sapling_notes));
    ASSERT(w->sapling_notes != NULL);
    w->num_sapling_notes = w->sapling_notes_cap = 2;
    w->sapling_notes[0].used = true;
    w->sapling_notes[0].txid = tx.hash;
    w->sapling_notes[1].used = true;
    memset(w->sapling_notes[1].nf, 0x44, 32);
    wallet_mark_sapling_nullifiers_spent(w, &tx);
    ASSERT(wallet_sapling_nullifier_is_spent(w, tx.v_shielded_spend[0].nullifier.data));
    wallet_mark_outpoint_spent(w, &tx.vin[0].prevout.hash, tx.vin[0].prevout.n);
    struct sapling_received_note before[2];
    memcpy(before, w->sapling_notes, sizeof(before));
    ASSERT(wallet_disconnect_transaction(w, &tx, true, old));
    ASSERT(wallet_sapling_nullifier_is_spent(w, tx.v_shielded_spend[0].nullifier.data));
    ASSERT(wallet_disconnect_transaction(w, &tx, false, old));
    ASSERT(wallet_sapling_nullifier_is_spent(w, tx.v_shielded_spend[0].nullifier.data));
    ASSERT(wallet_get_tx_copy(w, &tx.hash, &snapshot));
    ASSERT(snapshot.confirms == 7 && uint256_eq(&snapshot.hash_block, &live.hash_block));
    ASSERT(w->num_sapling_notes == 2 && memcmp(before, w->sapling_notes, sizeof(before)) == 0);
    ASSERT(wallet_is_outpoint_spent(w, &tx.vin[0].prevout.hash, tx.vin[0].prevout.n));
_test_next:
    transaction_free(&snapshot.tx);
    transaction_free(&tx);
    if (w) { wallet_free(w); free(w); }
    return failures;
}

static int cra_guard_live_eligible(bool confirmed)
{
    int failures = 0;
    struct wallet *w = calloc(1, sizeof(*w));
    struct transaction tx = {0};
    struct wallet_tx snapshot = {0};
    uint8_t old[32]; memset(old, 0x33, 32);
    ASSERT(w != NULL);
    wallet_init_zeroed(w);
    transaction_init(&tx);
    ASSERT(transaction_alloc(&tx, 1, 1));
    memset(tx.hash.data, 0x11, 32);
    memset(tx.vin[0].prevout.hash.data, 0x22, 32);
    struct wallet_tx live = {.tx = tx, .used = true, .confirms = confirmed ? 2 : 0};
    if (confirmed) memcpy(live.hash_block.data, old, 32);
    ASSERT(wallet_add_to_wallet(w, &live));
    ASSERT(wallet_disconnect_transaction(w, &tx, true, old));
    ASSERT(wallet_get_tx_copy(w, &tx.hash, &snapshot));
    ASSERT(snapshot.confirms == 0 && uint256_is_null(&snapshot.hash_block));
    ASSERT(wallet_disconnect_transaction(w, &tx, false, old));
    transaction_free(&snapshot.tx);
    memset(&snapshot, 0, sizeof(snapshot));
    ASSERT(!wallet_get_tx_copy(w, &tx.hash, &snapshot));
_test_next:
    transaction_free(&snapshot.tx);
    transaction_free(&tx);
    if (w) { wallet_free(w); free(w); }
    return failures;
}

static bool cra_guard_projection(struct node_db *db, const uint8_t txid[32],
                                 const uint8_t block_hash[32])
{
    struct db_tx_index row = {.block_height = 2};
    memcpy(row.txid, txid, 32);
    memcpy(row.block_hash, block_hash, 32);
    return db_tx_save(db, &row);
}

static bool cra_guard_snapshot(struct node_db *db)
{
    return sqlite3_exec(db->db,
        "CREATE TEMP TABLE guard_utxo AS SELECT * FROM wallet_utxos;"
        "CREATE TEMP TABLE guard_note AS SELECT * FROM wallet_sapling_notes;"
        "CREATE TEMP TABLE guard_tx AS SELECT * FROM wallet_transactions;",
        NULL, NULL, NULL) == SQLITE_OK;
}

static bool cra_guard_unchanged(struct node_db *db)
{
    return cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM wallet_utxos EXCEPT SELECT * FROM guard_utxo)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM guard_utxo EXCEPT SELECT * FROM wallet_utxos)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM wallet_sapling_notes EXCEPT SELECT * FROM guard_note)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM guard_note EXCEPT SELECT * FROM wallet_sapling_notes)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM wallet_transactions EXCEPT SELECT * FROM guard_tx)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM guard_tx EXCEPT SELECT * FROM wallet_transactions)") == 0;
}

static int cra_guard_projection_other(void)
{
    int failures = 0;
    printf("\n=== G-T3: same-height replacement projection preserves output and note bytes ===\n");
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    struct block winning = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {true};
    struct uint256 old, winner;
    winning.header.nTime = 1;
    block_get_hash(&block, &old); block_get_hash(&winning, &winner);
    memset(tx.hash.data, 0x11, 32);
    ASSERT(!uint256_eq(&old, &winner));
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(db_wallet_tx_delete(&db, tx.hash.data));
    ASSERT(cra_guard_projection(&db, tx.hash.data, winner.data));
    ASSERT(cra_guard_snapshot(&db));
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, old.data));
    ASSERT(cra_guard_unchanged(&db));
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int cra_guard_projection_absent_or_old(bool with_projection)
{
    int failures = 0;
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {true};
    uint8_t old[32]; memset(old, 0x33, 32); memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(db_wallet_tx_delete(&db, tx.hash.data));
    if (with_projection) ASSERT(cra_guard_projection(&db, tx.hash.data, old));
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, old));
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX) == 0);
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int cra_guard_deny_projection(void *ctx, int op, const char *table,
                                     const char *column, const char *db, const char *source)
{
    (void)ctx; (void)column; (void)db; (void)source;
    return op == SQLITE_READ && table && strcmp(table, "transactions") == 0
        ? SQLITE_DENY : SQLITE_OK;
}

static int cra_guard_projection_error(void)
{
    int failures = 0;
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {true};
    uint8_t old[32]; memset(old, 0x33, 32); memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(db_wallet_tx_delete(&db, tx.hash.data));
    ASSERT(cra_guard_snapshot(&db));
    ASSERT(sqlite3_set_authorizer(db.db, cra_guard_deny_projection, NULL) == SQLITE_OK);
    ASSERT(!node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, old));
    ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
    ASSERT(cra_guard_unchanged(&db));
_test_next:
    if (db.open) {
        sqlite3_set_authorizer(db.db, NULL, NULL);
        node_db_close(&db);
    }
    return failures;
}

static int cra_guard_stale_read(void)
{
    int failures = 0;
    printf("\n=== G-T5: in-transaction placement beats stale caller read ===\n");
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {false};
    uint8_t old[32], winner[32], raw[] = {1};
    memset(old, 0x33, 32); memset(winner, 0x44, 32); memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(db_wallet_tx_place_at_block(&db, tx.hash.data, old) == DB_WALLET_TX_PLACE_THIS_BLOCK);
    struct db_wallet_tx row = {.raw_tx = raw, .raw_tx_len = 1,
        .has_block = true, .block_height = 2, .time_received = 1};
    memcpy(row.txid, tx.hash.data, 32); memcpy(row.block_hash, winner, 32);
    ASSERT(db_wallet_tx_save(&db, &row));
    ASSERT(cra_guard_snapshot(&db));
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, old));
    ASSERT(db_wallet_tx_place_at_block(&db, tx.hash.data, old) == DB_WALLET_TX_PLACE_OTHER_BLOCK);
    ASSERT(cra_guard_unchanged(&db));
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

/* Synthetic extra transactions exercise the consumer, not block validity. */
static bool cra_guard_segment_body(struct cra_env *e, struct block *b,
                                   const struct uint256 *hash, int number)
{
    struct transaction *v = realloc(b->vtx, 2 * sizeof(*v));
    if (!v) return false;
    b->vtx = v;
    b->num_vtx = 2;
    transaction_init(&v[1]);
    if (!transaction_alloc(&v[1], 1, 1)) return false;
    v[1].version = 1;
    memset(v[1].vin[0].prevout.hash.data, 0x80 + number, 32);
    v[1].vout[0].value = 1;
    const uint8_t script[] = {0x51};
    script_set(&v[1].vout[0].script_pub_key, script, sizeof(script));
    transaction_compute_hash(&v[1]);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(b, &pos, e->netdir, e->cp->pchMessageStart))
        return false;
    struct block_index *bi = block_map_find(&e->ms.map_block_index, hash);
    if (!bi) return false;
    bi->nFile = pos.nFile;
    bi->nDataPos = pos.nPos;
    return true;
}

static bool cra_guard_segment_seed(struct node_db *db, const struct block *b,
                                   const struct uint256 *hash, int height)
{
    const struct transaction *tx = &b->vtx[1];
    uint8_t raw[] = {1};
    struct db_wallet_tx row = {.raw_tx = raw, .raw_tx_len = 1, .has_block = true,
        .block_height = height, .time_received = 1};
    memcpy(row.txid, tx->hash.data, 32);
    memcpy(row.block_hash, hash->data, 32);
    char parent[68], spender[68], sql[1024];
    cra_hex32(parent, tx->vin[0].prevout.hash.data);
    cra_hex32(spender, tx->hash.data);
    snprintf(sql, sizeof(sql),
        "INSERT INTO wallet_utxos(txid,vout,value,address_hash,script,height,spent_txid)"
        " VALUES(%s,0,1,zeroblob(20),x'01',1,%s);"
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,"
        "diversifier,pk_d,cm,nullifier,block_height,spent_txid) VALUES"
        "(%s,0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),"
        "zeroblob(32),%s,1,%s)", parent, spender, parent, parent, spender);
    return db_wallet_tx_save(db, &row) &&
           sqlite3_exec(db->db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static bool cra_guard_segment_pending(struct node_db *db, const struct block *b,
                                      const uint8_t old[32])
{
    const struct transaction *tx = &b->vtx[1];
    char spender[68], sql[256];
    cra_hex32(spender, tx->hash.data);
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM wallet_utxos WHERE spent_txid=%s", spender);
    if (cra_sql_scalar(db->db, sql) != 1) return false;
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM wallet_sapling_notes WHERE spent_txid=%s", spender);
    return cra_sql_scalar(db->db, sql) == 1 &&
        db_wallet_tx_place_at_block(db, tx->hash.data, old) == DB_WALLET_TX_PLACE_UNCONFIRMED;
}

static int cra_guard_segment(void)
{
    int failures = 0;
    printf("\n=== G-T6: three displaced blocks reconcile against four-block fork ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x[3] = {0}, y[4] = {0};
    struct uint256 ph, xh[3], yh[4];
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_OK};
    struct node_db db = {0};
    struct tx_mempool pool;
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    tx_mempool_init(&pool, 0);
    coins_view_kv_init(&backing);
    coins_view_cache_init(&coins, &backing.view);
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_open(&e));
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    ASSERT(cra_ingest(&e, &p, "P"));
    ASSERT(cra_make_branch(&e, x, xh, 3, &ph, 0));
    ASSERT(cra_ingest_branch(&e, x, 3));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh[2], 4));
    ASSERT(node_db_open(&db, ":memory:"));
    for (int i = 0; i < 3; i++) {
        ASSERT(cra_guard_segment_body(&e, &x[i], &xh[i], i));
        ASSERT(cra_guard_segment_seed(&db, &x[i], &xh[i], i + 2));
    }
    ASSERT(cra_make_branch(&e, y, yh, 4, &ph, 1));
    ASSERT(cra_headers_branch(&e, y, 4));
    ASSERT(cra_ingest_branch(&e, y, 4));
    cra_drain(&e);
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cap.first == 2 && cap.last == 4 && cap.fork == 1);
    struct boot_svc_ctx svc = {.state = &e.ms, .node_db = &db, .mempool = &pool,
        .coins_tip = &coins, .params = e.cp, .datadir = e.dir};
    boot_register_process_block_hooks(&svc);
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 3);
    for (int i = 0; i < 3; i++)
        ASSERT(cra_guard_segment_pending(&db, &x[i], xh[i].data));
    (void)tip_finalize_stage_drain(16);
    cra_drain(&e);
    printf("chain_reorg_adoption: segment finalizer=%llu blocked=%s\n",
           (unsigned long long)tip_finalize_stage_cursor(),
           tip_finalize_stage_last_blocked_reason());
    ASSERT(cra_tip_is(&e, &yh[3], 5));
    /* Both cursors represent the next height to admit/apply on the winner. */
    ASSERT(stage_cursor_persisted(progress_store_db(), "header_admit", "header_admit") == 6);
    ASSERT(stage_cursor_persisted(progress_store_db(), "utxo_apply", "utxo_apply") == 6);
_test_next:
    boot_restore_admit_set_for_test(NULL, NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (db.open) node_db_close(&db);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    block_free(&p);
    for (int i = 0; i < 3; i++) block_free(&x[i]);
    for (int i = 0; i < 4; i++) block_free(&y[i]);
    cra_close(&e);
    return failures;
}

static void *cra_guard_try_progress_lock(void *opaque)
{
    bool *unlocked = opaque;
    *unlocked = progress_store_tx_trylock();
    if (*unlocked) progress_store_tx_unlock();
    return NULL;
}

static int cra_guard_tick_retry(void)
{
    int failures = 0;
    printf("\n=== G-T7: boot pending admission is consumed by tick retry ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_UNVERIFIABLE};
    struct cra_reserve r = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    struct boot_svc_ctx svc = {.state = &r.c.e.ms, .node_db = &r.db,
        .wallet = r.wallet, .mempool = &r.pool, .coins_tip = &r.coins,
        .params = r.c.e.cp, .datadir = r.c.e.dir};
    struct app_context app = {.datadir = r.c.e.dir};
    boot_register_process_block_hooks(&svc);
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    (void)boot_wallet_restore_for_test(&svc, &app, 0, true);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(script.calls == 1);
    ASSERT(cra_reserve_inputs(&r) == 0 && cra_reserve_notes_reserved(&r) == 1);
    ASSERT(utxo_apply_stage_drain(1) == 0);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(script.calls == 2);
    bool unlocked = false;
    pthread_t probe;
    ASSERT(pthread_create(&probe, NULL, cra_guard_try_progress_lock, &unlocked) == 0);
    ASSERT(pthread_join(probe, NULL) == 0 && unlocked);
    script.verdict = MEMPOOL_ACCEPT_OK;
    (void)utxo_apply_stage_drain(1);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 3);
    ASSERT(cra_reserve_inputs(&r) == 0 && cra_reserve_notes_reserved(&r) == 1);
_test_next:
    cra_reserve_close(&r);
    return failures;
}

extern void boot_full_fold_log_unpublished_for_test(sqlite3 *, int32_t, int32_t);
extern bool boot_restore_mempool_for_test(void *, struct block_index *,
    struct block_index *, struct process_block_mempool_restore_result *);

static int cra_guard_unbound_fold_reason(void)
{
    int failures = 0;
    struct cra_env e = {0};
    FILE *capture = NULL;
    int saved = -1;
    struct utxo_reorg_record record = {.fork_height = 0, .first_height = 1, .last_height = 1};
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(cra_open(&e));
    ASSERT(cra_put_record(progress_store_db(), &record));
    capture = tmpfile();
    ASSERT(capture != NULL);
    fflush(stderr);
    saved = dup(STDERR_FILENO);
    ASSERT(saved >= 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
    boot_full_fold_log_unpublished_for_test(progress_store_db(), 1, 0);
    fflush(stderr);
    ASSERT(dup2(saved, STDERR_FILENO) >= 0);
    close(saved); saved = -1;
    rewind(capture);
    char output[512] = {0};
    ASSERT(fread(output, 1, sizeof(output) - 1, capture) > 0);
    ASSERT(strstr(output, "tip authority refused publication") != NULL);
    ASSERT(strstr(output, "pending reconcile record") == NULL);
_test_next:
    if (saved >= 0) { fflush(stderr); (void)dup2(saved, STDERR_FILENO); close(saved); }
    if (capture) fclose(capture);
    cra_close(&e);
    return failures;
}

static int cra_guard_unreadable_body(void)
{
    int failures = 0;
    printf("\n=== F4-A: unreadable displaced body leaves record and wallet untouched ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_OK};
    struct cra_reserve r = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    struct block_index *bi = block_map_find(&r.c.e.ms.map_block_index, &r.c.xh);
    ASSERT(bi != NULL);
    bi->nDataPos = UINT32_MAX;
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(cra_guard_snapshot(&r.db));
    ASSERT(!cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_reserve_rows_named(&r) == 1 && cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1 && cra_guard_unchanged(&r.db));
    ASSERT(script.calls == 0);
_test_next:
    cra_reserve_close(&r);
    return failures;
}

static int cra_guard_invalidate_unverifiable(void)
{
    int failures = 0;
    printf("\n=== F2-A: indeterminate invalidate retains pending reservations ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_UNVERIFIABLE};
    struct cra_reserve r = {0};
    struct wallet_tx snapshot = {0};
    struct db_wallet_tx row = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(!cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_reset_to_x(&r.c));
    boot_reorg_trace_reset_for_test();
    process_block_set_activation_controller(boot_activation_controller);
    ASSERT(process_block_invalidate(&r.c.e.ms, &r.c.xh, NULL) == INVALIDATE_OK);
    ASSERT(script.calls >= 2);
    size_t live_calls, release_calls, unguarded_calls;
    boot_reorg_trace_read_for_test(&live_calls, &release_calls, &unguarded_calls);
    ASSERT(unguarded_calls == 1);
    struct block_index *lost = block_map_find(&r.c.e.ms.map_block_index, &r.c.xh);
    struct process_block_mempool_restore_result result = {0};
    ASSERT(lost != NULL);
    struct boot_svc_ctx svc = {.state = &r.c.e.ms, .node_db = &r.db,
        .wallet = r.wallet, .mempool = &r.pool, .coins_tip = &r.coins,
        .params = r.c.e.cp, .datadir = r.c.e.dir};
    ASSERT(!boot_restore_mempool_for_test(&svc, lost, lost, &result));
    ASSERT(result.txs_attempted == 1 && result.txs_rejected == 0);
    ASSERT(wallet_get_tx_copy(r.wallet, &r.c.x.vtx[1].hash, &snapshot));
    ASSERT(snapshot.confirms == 0 && uint256_is_null(&snapshot.hash_block));
    ASSERT(db_wallet_tx_find(&r.db, r.c.x.vtx[1].hash.data, &row) && !row.has_block);
    ASSERT(cra_reserve_inputs(&r) == 0 && cra_reserve_notes_reserved(&r) == 1);
_test_next:
    process_block_set_activation_controller(NULL);
    transaction_free(&snapshot.tx);
    db_wallet_tx_free(&row);
    cra_reserve_close(&r);
    return failures;
}

struct cra_guard_multi {
    struct cra_env e;
    struct block p, x[2], y[3];
    struct uint256 ph, xh[2], yh[3];
    struct cra_hook_capture cap;
    struct node_db db;
    struct wallet *wallet;
    struct tx_mempool pool;
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    struct boot_svc_ctx svc;
    bool opened;
};

struct cra_guard_answers {
    struct uint256 ids[3];
    enum mempool_accept_result answers[3];
    int count, calls;
};

static enum mempool_accept_result cra_guard_answer(const struct transaction *tx, void *ctx)
{
    struct cra_guard_answers *a = ctx;
    a->calls++;
    for (int i = 0; i < a->count; i++)
        if (uint256_eq(&tx->hash, &a->ids[i])) return a->answers[i];
    return MEMPOOL_ACCEPT_INTERNAL_ERROR;
}

static bool cra_guard_multi_seed(struct cra_guard_multi *m, struct block *block,
                                 int tx_index, const struct uint256 *hash, int height)
{
    struct block view = {.vtx = &block->vtx[tx_index - 1], .num_vtx = 2};
    struct wallet_tx live = {.tx = block->vtx[tx_index], .hash_block = *hash,
        .used = true, .confirms = 1};
    return cra_guard_segment_seed(&m->db, &view, hash, height) &&
           wallet_add_to_wallet(m->wallet, &live);
}

static bool cra_guard_add_second(struct cra_guard_multi *m)
{
    struct block *b = &m->x[0];
    struct transaction *v = realloc(b->vtx, 3 * sizeof(*v));
    if (!v) return false;
    b->vtx = v; b->num_vtx = 3;
    transaction_init(&v[2]);
    if (!transaction_alloc(&v[2], 1, 1)) return false;
    v[2].version = 1;
    memset(v[2].vin[0].prevout.hash.data, 0x93, 32);
    v[2].vout[0].value = 1;
    const uint8_t script[] = {0x51};
    script_set(&v[2].vout[0].script_pub_key, script, sizeof(script));
    transaction_compute_hash(&v[2]);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(b, &pos, m->e.netdir, m->e.cp->pchMessageStart))
        return false;
    struct block_index *bi = block_map_find(&m->e.ms.map_block_index, &m->xh[0]);
    if (!bi) return false;
    bi->nFile = pos.nFile; bi->nDataPos = pos.nPos;
    return cra_guard_multi_seed(m, b, 2, &m->xh[0], 2);
}

static bool cra_guard_multi_chain(struct cra_guard_multi *m)
{
    if (!cra_open(&m->e)) return false;
    m->opened = true;
    if (!cra_build(&m->p, 1, &m->e.cp->consensus.hashGenesisBlock, m->e.cp, 0))
        return false;
    block_get_hash(&m->p, &m->ph);
    if (!cra_ingest(&m->e, &m->p, "P") ||
        !cra_make_branch(&m->e, m->x, m->xh, 2, &m->ph, 0) ||
        !cra_ingest_branch(&m->e, m->x, 2))
        return false;
    cra_drain(&m->e);
    return cra_tip_is(&m->e, &m->xh[1], 3);
}

static bool cra_guard_multi_open(struct cra_guard_multi *m, bool extra)
{
    tx_mempool_init(&m->pool, 0);
    coins_view_kv_init(&m->backing);
    coins_view_cache_init(&m->coins, &m->backing.view);
    m->cap.fail = true;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &m->cap);
    if (!cra_guard_multi_chain(m) || !node_db_open(&m->db, ":memory:")) return false;
    m->wallet = calloc(1, sizeof(*m->wallet));
    if (!m->wallet) return false;
    wallet_init_zeroed(m->wallet);
    for (int i = 0; i < 2; i++)
        if (!cra_guard_segment_body(&m->e, &m->x[i], &m->xh[i], i) ||
            !cra_guard_multi_seed(m, &m->x[i], 1, &m->xh[i], i + 2))
            return false;
    if (extra && !cra_guard_add_second(m)) return false;
    if (!cra_make_branch(&m->e, m->y, m->yh, 3, &m->ph, 1) ||
        !cra_headers_branch(&m->e, m->y, 3) ||
        !cra_ingest_branch(&m->e, m->y, 3))
        return false;
    cra_drain(&m->e);
    m->svc = (struct boot_svc_ctx){.state = &m->e.ms, .node_db = &m->db,
        .wallet = m->wallet, .mempool = &m->pool, .coins_tip = &m->coins,
        .params = m->e.cp, .datadir = m->e.dir};
    boot_register_process_block_hooks(&m->svc);
    return true;
}

static void cra_guard_multi_close(struct cra_guard_multi *m)
{
    boot_restore_admit_set_for_test(NULL, NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (m->wallet) { wallet_free(m->wallet); free(m->wallet); }
    if (m->db.open) node_db_close(&m->db);
    coins_view_cache_free(&m->coins);
    tx_mempool_free(&m->pool);
    block_free(&m->p);
    for (int i = 0; i < 2; i++) block_free(&m->x[i]);
    for (int i = 0; i < 3; i++) block_free(&m->y[i]);
    if (m->opened) cra_close(&m->e);
}

static bool cra_guard_multi_pending(struct cra_guard_multi *m, int block, int tx_index)
{
    struct block view = {.vtx = &m->x[block].vtx[tx_index - 1], .num_vtx = 2};
    struct wallet_tx live = {0};
    bool present = wallet_get_tx_copy(m->wallet, &view.vtx[1].hash, &live);
    bool ok = present && live.confirms == 0 && uint256_is_null(&live.hash_block) &&
              cra_guard_segment_pending(&m->db, &view, m->xh[block].data);
    transaction_free(&live.tx);
    return ok;
}

static bool cra_guard_multi_ended(struct cra_guard_multi *m, int block, int tx_index)
{
    struct transaction *tx = &m->x[block].vtx[tx_index];
    struct wallet_tx live = {0};
    char hex[68], sql[256];
    bool present = wallet_get_tx_copy(m->wallet, &tx->hash, &live);
    transaction_free(&live.tx);
    cra_hex32(hex, tx->hash.data);
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM wallet_transactions WHERE txid=%s", hex);
    if (present || cra_sql_scalar(m->db.db, sql) != 0) return false;
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM wallet_utxos WHERE spent_txid=%s", hex);
    if (cra_sql_scalar(m->db.db, sql) != 0) return false;
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM wallet_sapling_notes WHERE spent_txid=%s", hex);
    return cra_sql_scalar(m->db.db, sql) == 0;
}

static void cra_guard_answers_init(struct cra_guard_multi *m, struct cra_guard_answers *a,
                                   enum mempool_accept_result first,
                                   enum mempool_accept_result second)
{
    a->count = 2;
    a->ids[0] = m->x[0].vtx[1].hash;
    a->ids[1] = m->x[1].vtx[1].hash;
    a->answers[0] = first; a->answers[1] = second;
}

static int cra_guard_unreadable_last(void)
{
    int failures = 0;
    printf("\n=== F4-A2: unreadable last body prevents whole-segment effects ===\n");
    struct cra_guard_multi m = {0};
    struct cra_guard_answers answers = {0};
    struct wallet_tx before = {0}, after = {0};
    bool pending = false;
    size_t live = 0, release = 0, unguarded = 0;
    ASSERT(cra_guard_multi_open(&m, false));
    cra_guard_answers_init(&m, &answers, MEMPOOL_ACCEPT_OK, MEMPOOL_ACCEPT_OK);
    boot_restore_admit_set_for_test(cra_guard_answer, &answers);
    struct block_index *last = block_map_find(&m.e.ms.map_block_index, &m.xh[1]);
    ASSERT(last != NULL);
    unsigned int saved_pos = last->nDataPos;
    ASSERT(wallet_get_tx_copy(m.wallet, &m.x[0].vtx[1].hash, &before));
    ASSERT(cra_guard_snapshot(&m.db));
    last->nDataPos = UINT32_MAX;
    boot_reorg_trace_reset_for_test();
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    boot_reorg_trace_read_for_test(&live, &release, &unguarded);
    printf("F4-A2 counters live_retract=%zu node_db_release=%zu admission=%d\n",
           live, release, answers.calls);
    ASSERT(live == 0 && release == 0 && answers.calls == 0);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_guard_unchanged(&m.db));
    ASSERT(wallet_get_tx_copy(m.wallet, &m.x[0].vtx[1].hash, &after));
    ASSERT(after.confirms == before.confirms && uint256_eq(&after.hash_block, &before.hash_block));
    last->nDataPos = saved_pos;
    (void)utxo_apply_stage_drain(1);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(cra_guard_multi_pending(&m, 0, 1) && cra_guard_multi_pending(&m, 1, 1));
_test_next:
    transaction_free(&before.tx);
    transaction_free(&after.tx);
    cra_guard_multi_close(&m);
    return failures;
}

static int cra_guard_legacy_no_preflight(void)
{
    int failures = 0;
    printf("\n=== legacy restore processes readable blocks before an unreadable successor ===\n");
    struct cra_guard_multi m = {0};
    struct cra_guard_answers answers = {0};
    struct process_block_mempool_restore_result result = {0};
    size_t live = 0, release = 0, unguarded = 0;
    ASSERT(cra_guard_multi_open(&m, false));
    cra_guard_answers_init(&m, &answers, MEMPOOL_ACCEPT_OK, MEMPOOL_ACCEPT_OK);
    boot_restore_admit_set_for_test(cra_guard_answer, &answers);
    struct block_index *first = block_map_find(&m.e.ms.map_block_index, &m.xh[0]);
    struct block_index *last = block_map_find(&m.e.ms.map_block_index, &m.xh[1]);
    ASSERT(first != NULL && last != NULL);
    unsigned int saved_pos = last->nDataPos;
    last->nDataPos = UINT32_MAX;
    boot_reorg_trace_reset_for_test();
    bool complete = boot_restore_mempool_for_test(&m.svc, first, last, &result);
    last->nDataPos = saved_pos;
    boot_reorg_trace_read_for_test(&live, &release, &unguarded);
    printf("legacy restore blocks=%zu admissions=%d live=%zu unguarded=%zu\n",
           result.blocks_read, answers.calls, live, unguarded);
    ASSERT(!complete);
    ASSERT(result.blocks_read == 1 && answers.calls == 1 && live > 0);
    ASSERT(unguarded == 1 && release == 0);
    ASSERT(cra_guard_multi_pending(&m, 0, 1));
    ASSERT(db_wallet_tx_place_at_block(&m.db, m.x[1].vtx[1].hash.data,
                                        m.xh[1].data) == DB_WALLET_TX_PLACE_THIS_BLOCK);
_test_next:
    cra_guard_multi_close(&m);
    return failures;
}

struct cra_guard_event_counts { int tx, utxo; };
static bool cra_guard_multi_ended(struct cra_guard_multi *, int, int);
static bool cra_guard_count_events(uint64_t offset, enum event_log_type type,
    const void *payload, size_t len, void *opaque)
{
    (void)offset; (void)payload; (void)len;
    struct cra_guard_event_counts *counts = opaque;
    if (type == EV_WALLET_TX_SEEN) counts->tx++;
    if (type == EV_WALLET_UTXO_SEEN) counts->utxo++;
    return true;
}

struct cra_guard_event_script {
    struct cra_guard_multi *m;
    event_log_t *log;
    bool injected, ok;
};

static enum mempool_accept_result cra_guard_event_answer(
    const struct transaction *tx, void *opaque)
{
    struct cra_guard_event_script *s = opaque;
    if (!s->injected && uint256_eq(&tx->hash, &s->m->x[1].vtx[1].hash)) {
        char txid[68], sql[512];
        cra_hex32(txid, tx->hash.data);
        snprintf(sql, sizeof(sql),
            "INSERT INTO transactions(txid,block_hash,block_height,tx_index,file_num,file_pos,is_coinbase)"
            " VALUES(%s,x'01',3,0,0,0,0)", txid);
        s->ok = db_wallet_tx_delete(&s->m->db, tx->hash.data) &&
                sqlite3_exec(s->m->db.db, sql, NULL, NULL, NULL) == SQLITE_OK &&
                cra_guard_snapshot(&s->m->db);
        wallet_projection_set_event_log(s->log);
        s->injected = true;
    }
    return s->ok || !s->injected ? MEMPOOL_ACCEPT_CONFLICT : MEMPOOL_ACCEPT_INTERNAL_ERROR;
}

static int cra_guard_release_preflight_events(void)
{
    int failures = 0;
    printf("\n=== F-E1: later unreadable projection emits no earlier seen events ===\n");
    struct cra_guard_multi m = {0};
    event_log_t *log = NULL, *previous = wallet_projection_event_log();
    struct cra_guard_event_counts events = {0};
    struct cra_guard_event_script script = {.m = &m};
    bool pending = false;
    ASSERT(cra_guard_multi_open(&m, false));
    char txid[68], hash[68], sql[512], path[512];
    snprintf(path, sizeof(path), "%s/f-e1.events", m.e.dir);
    log = event_log_open(path);
    ASSERT(log != NULL);
    script.log = log;
    boot_restore_admit_set_for_test(cra_guard_event_answer, &script);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(script.injected && script.ok);
    ASSERT(cra_guard_unchanged(&m.db));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(event_log_stream(log, 0, cra_guard_count_events, &events) == 0);
    printf("F-E1 event_log_stream tx_seen=%d utxo_seen=%d\n", events.tx, events.utxo);
    ASSERT(events.tx == 0 && events.utxo == 0);
    cra_hex32(txid, m.x[1].vtx[1].hash.data);
    cra_hex32(hash, m.xh[1].data);
    snprintf(sql, sizeof(sql), "UPDATE transactions SET block_hash=%s WHERE txid=%s", hash, txid);
    ASSERT(sqlite3_exec(m.db.db, sql, NULL, NULL, NULL) == SQLITE_OK);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(cra_guard_multi_ended(&m, 0, 1) && cra_guard_multi_ended(&m, 1, 1));
    ASSERT(event_log_stream(log, 0, cra_guard_count_events, &events) == 0);
    printf("F-E1 retry event_log_stream tx_seen=%d utxo_seen=%d\n", events.tx, events.utxo);
    ASSERT(events.tx == 1 && events.utxo == 2);
_test_next:
    wallet_projection_set_event_log(previous);
    if (log) event_log_close(log);
    cra_guard_multi_close(&m);
    return failures;
}

static int cra_guard_release_atomic(void)
{
    int failures = 0;
    printf("\n=== F1-A: second-block release denial rolls back the whole segment ===\n");
    struct cra_guard_multi m = {0};
    struct cra_guard_answers answers = {0};
    bool pending = false;
    ASSERT(cra_guard_multi_open(&m, false));
    cra_guard_answers_init(&m, &answers, MEMPOOL_ACCEPT_CONFLICT, MEMPOOL_ACCEPT_CONFLICT);
    boot_restore_admit_set_for_test(cra_guard_answer, &answers);
    char txid[68], sql[512];
    cra_hex32(txid, m.x[1].vtx[1].hash.data);
    snprintf(sql, sizeof(sql),
        "CREATE TRIGGER cra_guard_deny_second BEFORE DELETE ON wallet_transactions "
        "WHEN OLD.txid=%s BEGIN SELECT RAISE(ABORT,'second release denied'); END", txid);
    ASSERT(sqlite3_exec(m.db.db, sql, NULL, NULL, NULL) == SQLITE_OK);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_guard_multi_pending(&m, 0, 1) && cra_guard_multi_pending(&m, 1, 1));
    ASSERT(sqlite3_exec(m.db.db, "DROP TRIGGER cra_guard_deny_second", NULL, NULL, NULL) == SQLITE_OK);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(cra_guard_multi_ended(&m, 0, 1) && cra_guard_multi_ended(&m, 1, 1));
_test_next:
    cra_guard_multi_close(&m);
    return failures;
}

static int cra_guard_release_mixed(void)
{
    int failures = 0;
    printf("\n=== F1-B: refused ends while same-block admitted stays reserved ===\n");
    struct cra_guard_multi m = {0};
    struct cra_guard_answers answers = {0};
    bool pending = false;
    ASSERT(cra_guard_multi_open(&m, true));
    cra_guard_answers_init(&m, &answers, MEMPOOL_ACCEPT_CONFLICT, MEMPOOL_ACCEPT_OK);
    answers.ids[2] = m.x[0].vtx[2].hash;
    answers.answers[2] = MEMPOOL_ACCEPT_OK; answers.count = 3;
    boot_restore_admit_set_for_test(cra_guard_answer, &answers);
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(cra_guard_multi_ended(&m, 0, 1));
    ASSERT(cra_guard_multi_pending(&m, 0, 2));
    ASSERT(cra_guard_multi_pending(&m, 1, 1));
_test_next:
    cra_guard_multi_close(&m);
    return failures;
}

static int cra_guard_release_indeterminate(void)
{
    int failures = 0;
    printf("\n=== F1-C: indeterminate answer holds every final refusal ===\n");
    struct cra_guard_multi m = {0};
    struct cra_guard_answers answers = {0};
    bool pending = false;
    ASSERT(cra_guard_multi_open(&m, false));
    cra_guard_answers_init(&m, &answers, MEMPOOL_ACCEPT_CONFLICT, MEMPOOL_ACCEPT_UNVERIFIABLE);
    boot_restore_admit_set_for_test(cra_guard_answer, &answers);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_guard_multi_pending(&m, 0, 1) && cra_guard_multi_pending(&m, 1, 1));
    answers.answers[1] = MEMPOOL_ACCEPT_OK;
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(cra_guard_multi_ended(&m, 0, 1) && cra_guard_multi_pending(&m, 1, 1));
_test_next:
    cra_guard_multi_close(&m);
    return failures;
}

static int cra_test_guards(void)
{
    int failures = cra_guard_live_other();
    printf("\n=== G-T2: displaced and unconfirmed entries become pending then release ===\n");
    failures += cra_guard_live_eligible(true);
    failures += cra_guard_live_eligible(false);
    failures += cra_guard_projection_other();
    printf("\n=== G-T4: absent or displaced projection permits height-scoped deletion ===\n");
    failures += cra_guard_projection_absent_or_old(false);
    failures += cra_guard_projection_absent_or_old(true);
    failures += cra_guard_projection_error();
    failures += cra_guard_stale_read();
    failures += cra_guard_segment();
    failures += cra_guard_tick_retry();
    failures += cra_guard_unbound_fold_reason();
    failures += cra_guard_unreadable_body();
    failures += cra_guard_invalidate_unverifiable();
    failures += cra_guard_unreadable_last();
    failures += cra_guard_legacy_no_preflight();
    failures += cra_guard_release_preflight_events();
    failures += cra_guard_release_atomic();
    failures += cra_guard_release_mixed();
    failures += cra_guard_release_indeterminate();
    return failures;
}
#endif
