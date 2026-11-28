/* purpose: Prove guarded projection ordering and comparator sensitivity. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef PGI_INCLUDED
typedef int pgi_separate_translation_unit;
#endif
#if defined(PGI_INCLUDED) && defined(ZCL_TESTING)

/* Snapshot while the worker is at its held, committed batch yield. */
static bool pgi_live_snapshot(struct pu_fixture *f, struct node_db *ref,
                              char *path, size_t size)
{
    if (snprintf(path, size, "%s/active-reference.db", f->dir) >= (int)size)
        return false;
    return node_db_open(ref, path) && pu_clone_db(ref, &f->ndb);
}

static bool pgi_live_unchanged(struct pu_fixture *f, struct node_db *ref,
                               const char *path)
{
    if (!pu_base_pair_equal(f, ref, path) ||
        !pu_attach_reference(&f->ndb, path))
        return false;
    bool same = pu_table_equal(&f->ndb, "node_state");
    (void)sqlite3_exec(f->ndb.db, "DETACH DATABASE ref", NULL, NULL, NULL);
    return same;
}

/* A changed, retained block row must be noticed by the very comparator used
 * in base/hook parity; the preceding check proves the copies begin equal. */
static int pgi_test_block_comparator(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    struct node_db ref = {0};
    char path[640];
    bool opened = pu_open(&f, "block-comparator");
    PU_CHECK("block comparator fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    snprintf(path, sizeof(path), "%s/reference.db", f.dir);
    bool ready = pu_pair_seed(&f, &ref, path);
    PU_CHECK("block comparator copies initially equal", ready &&
             pu_base_pair_equal(&f, &ref, path));
    bool changed = ready && sqlite3_exec(ref.db,
        "UPDATE blocks SET time=time+1 WHERE height=2", NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_changes(ref.db) == 1;
    PU_CHECK("block comparator detects changed historical row", changed &&
             !pu_base_pair_equal(&f, &ref, path));
    if (ref.open) node_db_close(&ref);
    pu_close(&f);
    return failures;
}
#endif
#if defined(PGI_INCLUDED) && defined(ZCL_TESTING)
#include "wallet/wallet.h"
#include "validation/accept_to_mempool.h"
#include "script/script.h"
#include "storage/event_log.h"
#include "storage/wallet_projection.h"

extern void boot_reorg_trace_reset_for_test(void);
extern void boot_reorg_trace_read_for_test(size_t *, size_t *, size_t *);
extern void boot_restore_admit_set_for_test(
    enum mempool_accept_result (*)(const struct transaction *, void *), void *);

struct pgi_case {
    struct pu_fixture f;
    struct node_db ref;
    struct wallet *wallet;
    event_log_t *log, *previous_log;
    char refpath[640];
    int admissions;
};

struct pgi_events { int tx, utxo; };

static bool pgi_count_event(uint64_t offset, enum event_log_type type,
                            const void *data, size_t len, void *opaque)
{
    (void)offset; (void)data; (void)len;
    struct pgi_events *count = opaque;
    if (type == EV_WALLET_TX_SEEN) count->tx++;
    if (type == EV_WALLET_UTXO_SEEN) count->utxo++;
    return true;
}

static bool pgi_events_read(struct pgi_case *c, struct pgi_events *out)
{
    memset(out, 0, sizeof(*out));
    return event_log_stream(c->log, 0, pgi_count_event, out) == 0;
}

static enum mempool_accept_result pgi_refuse(const struct transaction *tx, void *opaque)
{
    (void)tx;
    struct pgi_case *c = opaque;
    c->admissions++;
    return MEMPOOL_ACCEPT_CONFLICT;
}

static bool pgi_append_loser(struct pu_fixture *f)
{
    struct block *b = &f->blocks[PU_LOSER1];
    struct transaction *v = realloc(b->vtx, 2 * sizeof(*v));
    if (!v) return false;
    b->vtx = v;
    b->num_vtx = 2;
    transaction_init(&v[1]);
    if (!transaction_alloc(&v[1], 1, 1)) return false;
    v[1].version = 1;
    memset(v[1].vin[0].prevout.hash.data, 0x64, 32);
    v[1].vin[0].prevout.n = 0;
    v[1].vout[0].value = 1;
    const uint8_t script[] = {0x6a, 1, 0x61};
    script_set(&v[1].vout[0].script_pub_key, script, sizeof(script));
    transaction_compute_hash(&v[1]);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(b, &pos, f->netdir,
                             chain_params_get()->pchMessageStart)) return false;
    f->index[PU_LOSER1]->nFile = pos.nFile;
    f->index[PU_LOSER1]->nDataPos = pos.nPos;
    return true;
}

static bool pgi_seed_wallet(struct pgi_case *c)
{
    struct transaction *tx = &c->f.blocks[PU_LOSER1].vtx[1];
    const uint8_t raw[] = {1}, script[] = {0x51};
    struct db_wallet_tx row = {.raw_tx = (uint8_t *)raw, .raw_tx_len = sizeof(raw),
        .has_block = true, .block_height = 2, .time_received = 1};
    memcpy(row.txid, tx->hash.data, 32);
    memcpy(row.block_hash, c->f.index[PU_LOSER1]->phashBlock->data, 32);
    struct db_wallet_utxo input = {.value = 1, .script = (uint8_t *)script,
                                   .script_len = sizeof(script), .height = 1};
    memcpy(input.txid, tx->vin[0].prevout.hash.data, 32);
    memset(input.address_hash, 1, sizeof(input.address_hash));
    struct wallet_tx live = {.tx = *tx, .used = true, .confirms = 1,
                             .hash_block = *c->f.index[PU_LOSER1]->phashBlock};
    return db_wallet_tx_save(&c->f.ndb, &row) &&
           db_wallet_utxo_save(&c->f.ndb, &input) &&
           db_wallet_utxo_mark_spent(&c->f.ndb, input.txid, 0, tx->hash.data, 0) &&
           wallet_add_to_wallet(c->wallet, &live);
}

static bool pgi_seed(struct pgi_case *c, const char *tag)
{
    if (!pu_open(&c->f, tag) || !pgi_append_loser(&c->f)) return false;
    c->wallet = calloc(1, sizeof(*c->wallet));
    if (!c->wallet) return false;
    wallet_init_zeroed(c->wallet);
    c->f.svc.wallet = c->wallet;
    if (!pu_catalog_init(&c->f.ndb) ||
        !pu_index_and_fold(&c->f.ndb, &c->f, PU_COMMON) ||
        !pu_index_and_fold(&c->f.ndb, &c->f, PU_LOSER1) ||
        !pu_index_and_fold(&c->f.ndb, &c->f, PU_LOSER2) ||
        !node_db_sync_set_tip(&c->f.ndb, c->f.index[PU_LOSER2]->phashBlock->data, 3) ||
        !pgi_seed_wallet(c) || !pu_put_record(&c->f)) return false;
    char path[640];
    snprintf(path, sizeof(path), "%s/pgi.events", c->f.dir);
    c->log = event_log_open(path);
    if (!c->log) return false;
    c->previous_log = wallet_projection_event_log();
    wallet_projection_set_event_log(c->log);
    boot_restore_admit_set_for_test(pgi_refuse, c);
    boot_reorg_trace_reset_for_test();
    return true;
}

static void pgi_close(struct pgi_case *c)
{
    boot_restore_admit_set_for_test(NULL, NULL);
    if (c->log) {
        wallet_projection_set_event_log(c->previous_log);
        event_log_close(c->log);
    }
    if (c->ref.open) node_db_close(&c->ref);
    if (c->wallet) { wallet_free(c->wallet); free(c->wallet); }
    pu_close(&c->f);
}

static bool pgi_wallet_unchanged(struct pgi_case *c)
{
    struct transaction *tx = &c->f.blocks[PU_LOSER1].vtx[1];
    struct db_wallet_tx row = {0};
    struct db_wallet_utxo input = {0};
    struct wallet_tx live = {0};
    bool ok = db_wallet_tx_find(&c->f.ndb, tx->hash.data, &row) && row.has_block &&
        memcmp(row.block_hash, c->f.index[PU_LOSER1]->phashBlock->data, 32) == 0 &&
        db_wallet_utxo_find(&c->f.ndb, tx->vin[0].prevout.hash.data, 0, &input) &&
        input.is_spent && memcmp(input.spent_txid, tx->hash.data, 32) == 0 &&
        wallet_get_tx_copy(c->wallet, &tx->hash, &live) && live.confirms == 1 &&
        uint256_eq(&live.hash_block, c->f.index[PU_LOSER1]->phashBlock);
    transaction_free(&live.tx);
    db_wallet_tx_free(&row);
    db_wallet_utxo_free(&input);
    return ok;
}

static bool pgi_missing_projection_clean(struct pgi_case *c)
{
    struct pu_fixture *f = &c->f;
    const uint8_t *id = f->blocks[PU_LOSER1].vtx[1].hash.data;
    struct op_return_index_cursor cursor;
    int32_t zh;
    uint8_t digest[32];
    return pu_no_losers(f) && pu_row_count(&f->ndb, "transactions", id) == 0 &&
           pu_row_count(&f->ndb, "op_returns", id) == 0 &&
           node_db_sync_get_tip_height(&f->ndb) == 1 &&
           op_return_index_get_cursor(&f->ndb, &cursor) && cursor.height == 1 &&
           zslp_ledger_get_cursor(&f->ndb, &zh, digest) && zh <= -1;
}

static int pgi_check_missing(struct pgi_case *c, bool blocked)
{
    int failures = 0;
    bool pending = false;
    struct pgi_events events = {0};
    size_t live = 0, release = 0, unguarded = 0;
    boot_reorg_trace_read_for_test(&live, &release, &unguarded);
    PU_CHECK("integrated missing-body hook holds custody and record", blocked &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && pending &&
             live == 0 && release == 0 && c->admissions == 0 &&
             pgi_wallet_unchanged(c) && pgi_events_read(c, &events) &&
             events.tx == 0 && events.utxo == 0 &&
             !tx_mempool_exists(&c->f.pool, &c->f.blocks[PU_LOSER1].vtx[1].hash));
    PU_CHECK("integrated missing-body projection already unwound", blocked &&
             pgi_missing_projection_clean(c));
    return failures;
}

static int pgi_check_final_projection(struct pgi_case *c, bool consumed)
{
    int failures = 0;
    bool walked = consumed && active_chain_move_window_tip(&c->f.ms.chain_active,
                                                            c->f.index[PU_WINNER2]) &&
                  pu_pair_winner_walk(&c->f, &c->ref);
    PU_CHECK("integrated retry matches one clean unwind and winner walk", walked &&
             pu_base_pair_equal(&c->f, &c->ref, c->refpath));
    return failures;
}

static int pgi_check_retry(struct pgi_case *c, bool consumed)
{
    int failures = 0;
    bool pending = false;
    struct pgi_events events = {0};
    size_t live = 0, release = 0, unguarded = 0;
    boot_reorg_trace_read_for_test(&live, &release, &unguarded);
    struct db_wallet_tx row = {0};
    struct transaction *tx = &c->f.blocks[PU_LOSER1].vtx[1];
    PU_CHECK("integrated retry releases once and clears the record", consumed &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && !pending &&
             release == 1 && live == 3 && c->admissions == 1 &&
             !db_wallet_tx_find(&c->f.ndb, tx->hash.data, &row) &&
             pgi_events_read(c, &events) && events.tx == 2 && events.utxo == 1);
    db_wallet_tx_free(&row);
    failures += pgi_check_final_projection(c, consumed);
    return failures;
}

static int pgi_missing_and_retry(void)
{
    int failures = 0;
    struct pgi_case c = {0};
    bool ready = pgi_seed(&c, "integrated-missing");
    PU_CHECK("integrated missing-body fixture seeded", ready);
    if (!ready) { pgi_close(&c); return failures; }
    snprintf(c.refpath, sizeof(c.refpath), "%s/reference.db", c.f.dir);
    bool copied = node_db_open(&c.ref, c.refpath) && pu_clone_db(&c.ref, &c.f.ndb);
    unsigned int saved_pos = c.f.index[PU_LOSER2]->nDataPos;
    c.f.index[PU_LOSER2]->nDataPos = UINT32_MAX;
    bool blocked = copied && !utxo_reorg_reconcile_consume(progress_store_db(), true);
    failures += pgi_check_missing(&c, blocked);
    c.f.index[PU_LOSER2]->nDataPos = saved_pos;
    struct block_index *path[] = {c.f.index[PU_LOSER1], c.f.index[PU_LOSER2]};
    bool deferred = false;
    bool reference = copied && node_db_catchup_unwind_known_fork(
        &c.ref, c.f.netdir, c.f.index[PU_COMMON], path, 2, &deferred) && !deferred;
    bool consumed = reference && utxo_reorg_reconcile_consume(progress_store_db(), true);
    failures += pgi_check_retry(&c, consumed);
    pgi_close(&c);
    return failures;
}

static int pgi_check_deferred(struct pgi_case *c, bool blocked)
{
    int failures = 0;
    bool pending = false;
    size_t live = 0, release = 0, unguarded = 0;
    struct pgi_events events = {0};
    boot_reorg_trace_read_for_test(&live, &release, &unguarded);
    PU_CHECK("integrated in-flight deferral leaves projection and custody unchanged", blocked &&
             node_db_catchup_service_active() &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && pending &&
             pu_base_pair_equal(&c->f, &c->ref, c->refpath) &&
             live == 0 && release == 0 && c->admissions == 0 &&
             pgi_wallet_unchanged(c) && pgi_events_read(c, &events) &&
             events.tx == 0 && events.utxo == 0);
    return failures;
}

static int pgi_deferred_live(void)
{
    int failures = 0;
    struct pgi_case c = {0};
    struct db_service service;
    bool ready = pgi_seed(&c, "integrated-active");
    PU_CHECK("integrated active fixture seeded", ready);
    if (!ready) { pgi_close(&c); return failures; }
    db_service_init(&service);
    bool started = db_service_attach(&service, &c.f.ndb) &&
                   db_service_start_test_worker(&service);
    c.f.svc.runtime.db_service = started ? &service : NULL;
    bool prepared = started && node_db_sync_set_tip(&c.f.ndb,
        c.f.index[PU_COMMON]->phashBlock->data, 1) &&
        active_chain_move_window_tip(&c.f.ms.chain_active, c.f.index[PU_LOSER2]);
    app_runtime_set_current(prepared ? &c.f.svc.runtime : NULL);
    node_db_catchup_lock_guard_test_reset();
    node_db_catchup_lock_guard_test_set_batch_size(1);
    node_db_catchup_lock_guard_test_hold_walk(true);
    struct pu_live_walk walk = {.service = &service, .job = {.f = &c.f, .indexed = -1}};
    pthread_t thread;
    bool launched = prepared && pthread_create(&thread, NULL, pu_live_walk_thread, &walk) == 0;
    bool held = launched && pu_wait_live_batch(&walk);
    snprintf(c.refpath, sizeof(c.refpath), "%s/reference.db", c.f.dir);
    bool copied = held && node_db_open(&c.ref, c.refpath) && pu_clone_db(&c.ref, &c.f.ndb);
    bool blocked = copied && !utxo_reorg_reconcile_consume(progress_store_db(), true);
    failures += pgi_check_deferred(&c, blocked);
    node_db_catchup_lock_guard_test_hold_walk(false);
    if (launched) (void)pthread_join(thread, NULL);
    node_db_catchup_lock_guard_test_reset();
    app_runtime_set_current(NULL);
    c.f.svc.runtime.db_service = NULL;
    if (started) db_service_stop(&service);
    pgi_close(&c);
    return failures;
}

static int pgi_test_integration(void)
{
    return pgi_missing_and_retry() + pgi_deferred_live();
}
#endif
