/* purpose: Prove displaced wallet guards, longer adoption, and tick retry. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef CRA_GUARD_INCLUDED
typedef int cra_guard_separate_translation_unit;
#endif
#if defined(CRA_GUARD_INCLUDED) && defined(ZCL_TESTING)
#include "models/tx_index.h"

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
        "CREATE TEMP TABLE guard_note AS SELECT * FROM wallet_sapling_notes;",
        NULL, NULL, NULL) == SQLITE_OK;
}

static bool cra_guard_unchanged(struct node_db *db)
{
    return cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM wallet_utxos EXCEPT SELECT * FROM guard_utxo)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM guard_utxo EXCEPT SELECT * FROM wallet_utxos)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM wallet_sapling_notes EXCEPT SELECT * FROM guard_note)") == 0 &&
           cra_sql_scalar(db->db, "SELECT count(*) FROM (SELECT * FROM guard_note EXCEPT SELECT * FROM wallet_sapling_notes)") == 0;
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
    script.verdict = MEMPOOL_ACCEPT_OK;
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 2);
    ASSERT(cra_reserve_inputs(&r) == 0 && cra_reserve_notes_reserved(&r) == 1);
_test_next:
    cra_reserve_close(&r);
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
    return failures;
}
#endif
