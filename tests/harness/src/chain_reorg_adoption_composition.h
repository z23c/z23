/* purpose: Exercise real wallet and mempool composition on a local fork. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

static bool cra_build_spending_x(struct cra_env *e, struct block *x,
    const struct uint256 *parent, const struct uint256 *input,
    const struct key_id *owner)
{
    if (!cra_build(x, 2, parent, e->cp, 0)) return false;
    struct transaction *v = realloc(x->vtx, 2 * sizeof(*v));
    if (!v) return false;
    x->vtx = v;
    transaction_init(&v[1]);
    x->num_vtx = 2;
    if (!transaction_alloc(&v[1], 1, 1)) return false;
    v[1].version = 1;
    v[1].vin[0].prevout.hash = *input;
    v[1].vin[0].prevout.n = 0;
    v[1].vout[0].value = 999000;
    script_for_p2pkh(&v[1].vout[0].script_pub_key, owner);
    transaction_compute_hash(&v[1]);
    struct uint256 leaves[] = {v[0].hash, v[1].hash};
    x->header.hashMerkleRoot = compute_merkle_root(leaves, 2);
    return mine_block_pow(x, 2, e->cp, 100000);
}

static bool cra_record_real_wallet(struct node_db *db, struct wallet *wallet,
    const struct transaction *tx, const struct uint256 *block_hash,
    const struct key_id *owner)
{
    struct wallet_tx live = {.tx = *tx, .hash_block = *block_hash,
                             .confirms = 1, .time_received = 1, .used = true};
    if (!wallet_add_to_wallet(wallet, &live)) return false;
    uint8_t raw[] = {1};
    struct db_wallet_tx row = {.raw_tx = raw, .raw_tx_len = 1,
        .has_block = true, .block_height = 2, .time_received = 1};
    memcpy(row.txid, tx->hash.data, 32);
    memcpy(row.block_hash, block_hash->data, 32);
    struct db_wallet_utxo output = {.vout = 0, .value = tx->vout[0].value,
        .script = (uint8_t *)tx->vout[0].script_pub_key.data,
        .script_len = tx->vout[0].script_pub_key.size, .height = 2};
    memcpy(output.txid, tx->hash.data, 32);
    memcpy(output.address_hash, owner->id.data, 20);
    return db_wallet_tx_save(db, &row) && db_wallet_utxo_save(db, &output);
}

static int cra_test_real_consumer(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: real consumer reconciles a wallet spend on adoption ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x = {0}, y1 = {0}, y2 = {0};
    struct uint256 ph, xh, y1h, y2h, input;
    struct node_db db = {0};
    struct wallet *wallet = NULL;
    struct wallet_tx snapshot = {0};
    struct wallet_tx before = {0};
    struct db_wallet_tx row = {0};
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
    ASSERT(e.initial_accepted);
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh, 2));
    wallet->best_block_height = 2;
    ASSERT(cra_record_real_wallet(&db, wallet, &x.vtx[1], &xh, &owner));
    ASSERT(wallet_get_tx_copy(wallet, &x.vtx[1].hash, &before));
    ASSERT(before.confirms == 1 && uint256_eq(&before.hash_block, &xh));
    ASSERT(db_wallet_utxo_count_for_tx(&db, x.vtx[1].hash.data) == 1);
    struct boot_svc_ctx svc = {.state = &e.ms, .node_db = &db,
        .wallet = wallet, .mempool = &pool, .coins_tip = &coins,
        .params = e.cp, .datadir = e.dir};
    boot_register_process_block_hooks(&svc);
    ASSERT(cra_fork(&e, &y1, &y2, &ph, &xh, &y1h, &y2h));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &y2h, 3));
    ASSERT(wallet_get_tx_copy(wallet, &x.vtx[1].hash, &snapshot));
    ASSERT(snapshot.confirms == 0 && uint256_is_null(&snapshot.hash_block));
    ASSERT(tx_mempool_exists(&pool, &x.vtx[1].hash));
    ASSERT(db_wallet_utxo_count_for_tx(&db, x.vtx[1].hash.data) == 0);
    ASSERT(db_wallet_tx_find(&db, x.vtx[1].hash.data, &row));
    ASSERT(!row.has_block);
_test_next:
    db_wallet_tx_free(&row);
    transaction_free(&snapshot.tx);
    transaction_free(&before.tx);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (wallet) { wallet_free(wallet); free(wallet); }
    if (db.open) node_db_close(&db);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    block_free(&p); block_free(&x); block_free(&y1); block_free(&y2);
    if (opened) cra_close(&e);
    return failures;
}

static int cra_test_pending_ingest(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending reconcile refuses active-tip ingest fallback ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    ASSERT(cra_tip_is(&c.e, &c.xh, 2));
    ASSERT(utxo_apply_stage_succeeded_at(2));
    ASSERT(sqlite3_exec(progress_store_db(),
        "DELETE FROM tip_finalize_log WHERE height IN (1,2)",
        NULL, NULL, NULL) == SQLITE_OK);
    struct validation_state state;
    validation_state_init(&state);
    ASSERT(!reducer_ingest_block(c.e.ctl, &c.x, REDUCER_SRC_P2P, false, &state));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}
