/* purpose: Prove a displaced wallet transaction keeps its reservations until the mempool refuses it for good. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef CRA_RESERVATION_INCLUDED
typedef int cra_reservation_separate_translation_unit;
#endif
#if defined(CRA_RESERVATION_INCLUDED) && defined(ZCL_TESTING)

/* The synthetic JoinSplit body is the existing fixture seam.  Without a
 * scripted verdict admission is UNVERIFIABLE, the state a node holds while
 * its verifying keys are absent.  The scripted verdicts reach the admitted
 * and the refused end states; they do not insert into the mempool and the
 * fixture does not claim consensus-valid block contents. */
extern void boot_restore_admit_set_for_test(
    enum mempool_accept_result (*fn)(const struct transaction *, void *),
    void *ctx);

struct cra_admit_script {
    enum mempool_accept_result verdict;
    int calls;
};

static enum mempool_accept_result cra_admit_verdict(
    const struct transaction *tx, void *ctx)
{
    struct cra_admit_script *s = ctx;
    (void)tx;
    s->calls++;
    return s->verdict;
}

static void cra_hex32(char out[68], const uint8_t hash[32])
{
    static const char digits[] = "0123456789abcdef";
    out[0] = 'x';
    out[1] = '\'';
    for (int i = 0; i < 32; i++) {
        out[2 + 2 * i] = digits[hash[i] >> 4];
        out[3 + 2 * i] = digits[hash[i] & 15];
    }
    out[66] = '\'';
    out[67] = 0;
}

struct cra_reserve {
    struct cra_case c;
    struct node_db db;
    struct wallet *wallet;
    struct tx_mempool pool;
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    struct key_id owner;
    struct boot_svc_ctx svc;
};

/* Wallet-owned transparent input and note, both reserved by the transaction
 * in the displaced block X, and the transaction's row naming row_block. */
static bool cra_reserve_rows(struct cra_reserve *r,
                             const struct uint256 *row_block)
{
    struct transaction *tx = &r->c.x.vtx[1];
    struct script owned_script = {0};
    struct db_wallet_utxo input = {0};
    struct pubkey pub = {0};
    struct privkey key;
    uint8_t raw[] = {1};
    char parent[68], spender[68], sql[768];

    privkey_make_new(&key, true);
    if (!privkey_get_pubkey(&key, &pub) ||
        !keystore_add_key(&r->wallet->keystore, &key))
        return false;
    r->owner = pubkey_get_id(&pub);
    script_for_p2pkh(&owned_script, &r->owner);
    input.vout = 0;
    input.value = 1000000;
    input.script = owned_script.data;
    input.script_len = owned_script.size;
    input.height = 1;
    memcpy(input.txid, tx->vin[0].prevout.hash.data, 32);
    memcpy(input.address_hash, r->owner.id.data, 20);
    struct db_wallet_tx row = {.raw_tx = raw, .raw_tx_len = 1,
        .has_block = true, .block_height = 2, .time_received = 1,
        .from_me = true};
    memcpy(row.txid, tx->hash.data, 32);
    memcpy(row.block_hash, row_block->data, 32);
    struct wallet_tx live = {.tx = *tx, .hash_block = *row_block,
        .confirms = 1, .time_received = 1, .used = true, .from_me = true};
    cra_hex32(parent, tx->vin[0].prevout.hash.data);
    cra_hex32(spender, tx->hash.data);
    snprintf(sql, sizeof(sql),
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,"
        "diversifier,pk_d,cm,nullifier,block_height,spent_txid) VALUES"
        "(%s,0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),"
        "zeroblob(32),x'02',1,%s)", parent, spender);
    return db_wallet_utxo_save(&r->db, &input) &&
           db_wallet_utxo_mark_spent(&r->db, input.txid, 0, tx->hash.data, 0) &&
           db_wallet_tx_save(&r->db, &row) &&
           sqlite3_exec(r->db.db, sql, NULL, NULL, NULL) == SQLITE_OK &&
           wallet_add_to_wallet(r->wallet, &live);
}

static bool cra_reserve_open(struct cra_reserve *r, bool other_block)
{
    tx_mempool_init(&r->pool, 0);
    coins_view_kv_init(&r->backing);
    coins_view_cache_init(&r->coins, &r->backing.view);
    if (!cra_case_open(&r->c) || !cra_unverifiable_body(&r->c) ||
        !node_db_open(&r->db, ":memory:"))
        return false;
    r->wallet = calloc(1, sizeof(*r->wallet));
    if (!r->wallet) return false; /* raw-return-ok:allocation tested below */
    wallet_init_zeroed(r->wallet);
    return cra_reserve_rows(r, other_block ? &r->c.y2h : &r->c.xh);
}

static void cra_reserve_close(struct cra_reserve *r)
{
    boot_restore_admit_set_for_test(NULL, NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (r->wallet) { wallet_free(r->wallet); free(r->wallet); }
    if (r->db.open) node_db_close(&r->db);
    coins_view_cache_free(&r->coins);
    tx_mempool_free(&r->pool);
    cra_case_close(&r->c);
}

/* The input selector the send path uses; one result means the input is
 * spendable again. */
static int cra_reserve_inputs(struct cra_reserve *r)
{
    struct db_wallet_utxo selected[1] = {0};
    int count = db_wallet_utxo_select_coins_for_address_above(
        &r->db, 1, 2, r->owner.id.data, -1, selected, 1);
    db_wallet_utxo_free(&selected[0]);
    return count;
}

/* The count of rows in table where column names the displaced transaction. */
static int cra_reserve_count(struct cra_reserve *r, const char *table,
                             const char *column)
{
    char spender[68], sql[256];
    cra_hex32(spender, r->c.x.vtx[1].hash.data);
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM %s WHERE %s=%s",
             table, column, spender);
    return cra_sql_scalar(r->db.db, sql);
}

static int cra_reserve_notes_reserved(struct cra_reserve *r)
{
    return cra_reserve_count(r, "wallet_sapling_notes", "spent_txid");
}

static int cra_reserve_rows_named(struct cra_reserve *r)
{
    return cra_reserve_count(r, "wallet_transactions", "txid");
}

static int cra_reserve_consume(struct cra_reserve *r)
{
    r->svc = (struct boot_svc_ctx){.state = &r->c.e.ms, .node_db = &r->db,
        .wallet = r->wallet, .mempool = &r->pool, .coins_tip = &r->coins,
        .params = r->c.e.cp, .datadir = r->c.e.dir};
    boot_register_process_block_hooks(&r->svc);
    return utxo_reorg_reconcile_consume(progress_store_db(), false);
}

static int cra_test_reservation_pending(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending reconcile keeps wallet input and note reservations ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_reserve r = {0};
    struct db_wallet_tx found = {0};
    struct wallet_tx snapshot = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    ASSERT(cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1);
    ASSERT(!cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(db_wallet_tx_find(&r.db, r.c.x.vtx[1].hash.data, &found));
    ASSERT(!found.has_block);
    ASSERT(wallet_get_tx_copy(r.wallet, &r.c.x.vtx[1].hash, &snapshot));
    ASSERT(snapshot.confirms == 0 && uint256_is_null(&snapshot.hash_block));
    ASSERT(tx_mempool_size(&r.pool) == 0);
    printf("chain_reorg_adoption: pending wallet input selection count=%d note reservations=%d\n",
           cra_reserve_inputs(&r), cra_reserve_notes_reserved(&r));
    ASSERT(cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1);
_test_next:
    db_wallet_tx_free(&found);
    transaction_free(&snapshot.tx);
    cra_reserve_close(&r);
    return failures;
}

static int cra_test_reservation_admitted(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: transaction admitted on retry keeps its reservations ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_UNVERIFIABLE};
    struct cra_reserve r = {0};
    struct db_wallet_tx found = {0};
    struct wallet_tx snapshot = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(!cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1);
    script.verdict = MEMPOOL_ACCEPT_OK;
    ASSERT(cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 2);
    /* Pending in the mempool: both reservations held, the row has no block
     * and the live entry is unconfirmed. */
    printf("chain_reorg_adoption: admitted wallet input selection count=%d note reservations=%d\n",
           cra_reserve_inputs(&r), cra_reserve_notes_reserved(&r));
    ASSERT(cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1);
    ASSERT(db_wallet_tx_find(&r.db, r.c.x.vtx[1].hash.data, &found));
    ASSERT(!found.has_block);
    ASSERT(wallet_get_tx_copy(r.wallet, &r.c.x.vtx[1].hash, &snapshot));
    ASSERT(snapshot.confirms == 0 && uint256_is_null(&snapshot.hash_block));
_test_next:
    db_wallet_tx_free(&found);
    transaction_free(&snapshot.tx);
    cra_reserve_close(&r);
    return failures;
}

static int cra_test_reservation_refused(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: transaction refused for good releases its reservations ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_CONFLICT};
    struct cra_reserve r = {0};
    struct wallet_tx snapshot = {0};
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, false));
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 1);
    /* The end state the operator invalidate path gives a refused
     * transaction: input and note spendable again, row and entry gone. */
    printf("chain_reorg_adoption: refused wallet input selection count=%d note reservations=%d rows=%d\n",
           cra_reserve_inputs(&r), cra_reserve_notes_reserved(&r),
           cra_reserve_rows_named(&r));
    ASSERT(cra_reserve_inputs(&r) == 1);
    ASSERT(cra_reserve_notes_reserved(&r) == 0);
    ASSERT(cra_reserve_rows_named(&r) == 0);
    ASSERT(!wallet_get_tx_copy(r.wallet, &r.c.x.vtx[1].hash, &snapshot));
_test_next:
    transaction_free(&snapshot.tx);
    cra_reserve_close(&r);
    return failures;
}

static int cra_test_reservation_other_block(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: refusal does not touch a transaction recorded at another block ===\n");
    struct cra_hook_capture cap = {.fail = true};
    struct cra_admit_script script = {.verdict = MEMPOOL_ACCEPT_CONFLICT};
    struct cra_reserve r = {0};
    struct db_wallet_tx found = {0};
    struct wallet_tx snapshot = {0};
    char spender[68], other[68], sql[256];
    bool pending = false;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_reserve_open(&r, true));
    boot_restore_admit_set_for_test(cra_admit_verdict, &script);
    ASSERT(cra_reserve_consume(&r));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && !pending);
    ASSERT(script.calls == 1);
    cra_hex32(spender, r.c.x.vtx[1].hash.data);
    cra_hex32(other, r.c.y2h.data);
    snprintf(sql, sizeof(sql),
             "SELECT count(*) FROM wallet_transactions WHERE txid=%s AND block_hash=%s",
             spender, other);
    ASSERT(cra_sql_scalar(r.db.db, sql) == 1);
    ASSERT(cra_reserve_inputs(&r) == 0);
    ASSERT(cra_reserve_notes_reserved(&r) == 1);
    ASSERT(db_wallet_tx_find(&r.db, r.c.x.vtx[1].hash.data, &found));
    ASSERT(found.has_block && memcmp(found.block_hash, r.c.y2h.data, 32) == 0);
    ASSERT(wallet_get_tx_copy(r.wallet, &r.c.x.vtx[1].hash, &snapshot));
    ASSERT(snapshot.confirms == 1 && uint256_eq(&snapshot.hash_block, &r.c.y2h));
_test_next:
    db_wallet_tx_free(&found);
    transaction_free(&snapshot.tx);
    cra_reserve_close(&r);
    return failures;
}

/* The durable rule on its own: the retract of a transaction that stays
 * pending keeps both reservations; the release pass ends a refused one and
 * touches neither a kept transaction, another transaction's witness, nor a
 * transaction recorded at another block. */
static int cra_test_release_block_model(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: retract keeps reservations and the release pass ends refused transactions ===\n");
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool pending[] = {true}, kept[] = {false}, refused[] = {true};
    uint8_t old[32], other[32];
    const uint8_t witness[] = {1};
    enum db_wallet_tx_place place;
    memset(old, 0x33, sizeof(old));
    memset(other, 0x55, sizeof(other));
    memset(tx.hash.data, 0x11, 32);
    struct wallet_reorg_release_ref ref = {.height = 2};
    memcpy(ref.txid, tx.hash.data, 32);
    memcpy(ref.displaced_hash, old, 32);
    bool ended = false;
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(sqlite3_exec(db.db,
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,nullifier,block_height)"
        " VALUES(" CRA_OTHER ",0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'03',1)",
        NULL, NULL, NULL) == SQLITE_OK);
    place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_THIS_BLOCK);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, pending, 2, old));
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(db_sapling_note_save_witness(&db, other, 0, witness, sizeof(witness), 2));
    place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_UNCONFIRMED);
    ASSERT(node_db_sync_wallet_release_segment(&db, &ref, kept[0] ? 1 : 0, &ended));
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(node_db_sync_wallet_release_segment(&db, &ref, refused[0] ? 1 : 0, &ended));
    ASSERT(ended);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX " OR spent_txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " OR spent_txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_OTHER " AND witness_height=2 AND witness_data=x'01'") == 1);
    ASSERT(cra_wallet_seed(&db, CRA_NEW));
    place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_OTHER_BLOCK);
    ASSERT(node_db_sync_wallet_release_segment(&db, &ref, refused[0] ? 1 : 0, &ended));
    ASSERT(!ended);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE block_hash=" CRA_NEW) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE spent_txid=" CRA_TX) == 1);
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int cra_test_reservations(void)
{
    int failures = cra_test_reservation_pending();
    failures += cra_test_reservation_admitted();
    failures += cra_test_reservation_refused();
    failures += cra_test_reservation_other_block();
    failures += cra_test_release_block_model();
    return failures;
}
#endif
