/* purpose: Prove projection unwind at durable fork reconciliation. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/chainparamsbase.h"
#include "config/boot_internal.h"
#include "config/db_service.h"
#include "controllers/sync_controller.h"
#include "jobs/header_admit_adopt.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "models/block.h"
#include "models/database.h"
#include "models/explorer_index.h"
#include "models/op_return_index.h"
#include "models/tx_index.h"
#include "models/wallet_tx.h"
#include "models/zslp_ledger.h"
#include "services/explorer_unwind_service.h"
#include "services/node_db_catchup_service.h"
#include "services/state_auditor.h"
#include "storage/coins_view_kv.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "util/util.h"
#include "util/stage.h"
#include "validation/main_state.h"
#include "validation/process_block.h"
#include "validation/process_block_invalidate.h"
#include "znam/znam.h"
#include <sqlite3.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* This entry is introduced by the implementation under test. */
extern bool node_db_catchup_unwind_known_fork(
    struct node_db *, const char *, const struct block_index *,
    struct block_index *const *, int, bool *);

#define PU_CHECK(title, expr) do { \
    printf("chain_reorg_projection_unwind: %s... ", title); \
    if (expr) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

enum { PU_COMMON, PU_LOSER1, PU_LOSER2, PU_WINNER1, PU_WINNER2,
       PU_WINNER3, PU_COUNT };

struct pu_fixture {
    char dir[256], netdir[512], dbpath[640];
    struct main_state ms;
    struct node_db ndb;
    struct block blocks[PU_COUNT];
    struct block_index *index[PU_COUNT];
    struct tx_mempool pool;
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    struct boot_svc_ctx svc;
    bool ms_ready, pool_ready, coins_ready, progress_ready;
};

static bool pu_body(struct pu_fixture *f, int slot, int height, int salt,
                    struct block_index *parent)
{
    struct block *b = &f->blocks[slot];
    block_init(b);
    b->header.nVersion = 4;
    b->header.nTime = 1700000000u + (uint32_t)(height * 10 + salt);
    b->header.nBits = 0x2000ffffu;
    b->header.hashMerkleRoot.data[0] = (uint8_t)(height * 10 + salt);
    if (parent && parent->phashBlock)
        b->header.hashPrevBlock = *parent->phashBlock;
    else
        b->header.hashPrevBlock.data[0] = 1;
    b->vtx = calloc(1, sizeof(*b->vtx));
    if (!b->vtx) return false;
    b->num_vtx = 1;
    transaction_init(b->vtx);
    if (!transaction_alloc(b->vtx, 1, 1)) return false;
    memset(b->vtx[0].vin[0].prevout.hash.data, 0, 32);
    b->vtx[0].vin[0].prevout.n = UINT32_MAX;
    b->vtx[0].vout[0].value = 0;
    b->vtx[0].vout[0].script_pub_key.data[0] = 0x6a;
    b->vtx[0].vout[0].script_pub_key.data[1] = 1;
    b->vtx[0].vout[0].script_pub_key.data[2] = (uint8_t)(height * 10 + salt);
    b->vtx[0].vout[0].script_pub_key.size = 3;
    transaction_compute_hash(b->vtx);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(b, &pos, f->netdir,
                             chain_params_get()->pchMessageStart)) return false;
    struct uint256 hash;
    block_get_hash(b, &hash);
    struct block_index *bi = chainstate_insert_block_index(
        (struct chainstate *)&f->ms, &hash);
    if (!bi) return false;
    bi->pprev = parent;
    bi->nHeight = height;
    bi->nStatus = BLOCK_HAVE_DATA | BLOCK_VALID_SCRIPTS;
    bi->nFile = pos.nFile;
    bi->nDataPos = pos.nPos;
    bi->nTime = b->header.nTime;
    f->index[slot] = bi;
    return true;
}

static bool pu_make_bodies(struct pu_fixture *f)
{
    return pu_body(f, PU_COMMON, 1, 0, NULL) &&
           pu_body(f, PU_LOSER1, 2, 1, f->index[PU_COMMON]) &&
           pu_body(f, PU_LOSER2, 3, 1, f->index[PU_LOSER1]) &&
           pu_body(f, PU_WINNER1, 2, 2, f->index[PU_COMMON]) &&
           pu_body(f, PU_WINNER2, 3, 2, f->index[PU_WINNER1]) &&
           pu_body(f, PU_WINNER3, 4, 2, f->index[PU_WINNER2]);
}

static bool pu_open(struct pu_fixture *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    test_make_tmpdir(f->dir, sizeof(f->dir), "chain_reorg_projection_unwind", tag);
    chain_params_select(CHAIN_REGTEST);
    SetDataDir(f->dir);
    GetDataDir(true, f->netdir, sizeof(f->netdir));
    char blocks[640];
    snprintf(blocks, sizeof(blocks), "%s/blocks", f->netdir);
    if ((mkdir(f->netdir, 0700) && errno != EEXIST) ||
        (mkdir(blocks, 0700) && errno != EEXIST) ||
        !progress_store_open(f->dir)) return false;
    f->progress_ready = true;
    main_state_init(&f->ms);
    f->ms_ready = true;
    tx_mempool_init(&f->pool, 0);
    f->pool_ready = true;
    coins_view_kv_init(&f->backing);
    coins_view_cache_init(&f->coins, &f->backing.view);
    f->coins_ready = true;
    snprintf(f->dbpath, sizeof(f->dbpath), "%s/node.db", f->dir);
    if (!node_db_open(&f->ndb, f->dbpath) || !pu_make_bodies(f) ||
        !active_chain_move_window_tip(&f->ms.chain_active, f->index[PU_COMMON]))
        return false;
    f->svc = (struct boot_svc_ctx){
        .state = &f->ms, .node_db = &f->ndb, .mempool = &f->pool,
        .coins_tip = &f->coins, .params = chain_params_get(), .datadir = f->dir
    };
    boot_register_process_block_hooks(&f->svc);
    return true;
}

static void pu_close(struct pu_fixture *f)
{
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (f->ndb.open) node_db_close(&f->ndb);
    if (f->coins_ready) coins_view_cache_free(&f->coins);
    if (f->pool_ready) tx_mempool_free(&f->pool);
    if (f->ms_ready) main_state_free(&f->ms);
    if (f->progress_ready) progress_store_close();
    for (int i = 0; i < PU_COUNT; i++) block_free(&f->blocks[i]);
    SetDataDir("");
    ClearDataDirCache();
    chain_params_select(CHAIN_MAIN);
    if (f->dir[0] && test_rm_rf_recursive(f->dir) != 0)
        fprintf(stderr, "projection unwind: fixture cleanup failed: %s\n", f->dir);
}

static bool pu_save_tx(struct node_db *ndb, const struct block *b,
                       const struct block_index *bi)
{
    struct db_tx_index tx = {0};
    memcpy(tx.txid, b->vtx[0].hash.data, 32);
    memcpy(tx.block_hash, bi->phashBlock->data, 32);
    tx.block_height = bi->nHeight;
    tx.file_num = bi->nFile;
    tx.file_pos = (int)bi->nDataPos;
    tx.is_coinbase = true;
    return db_tx_save(ndb, &tx);
}

static bool pu_index(struct node_db *ndb, const struct block *b,
                     const struct block_index *bi)
{
    uint8_t previous[32] = {0}, receipt[32];
    if (bi->nHeight > 0)
        (void)db_view_integrity_get(ndb, bi->nHeight - 1, previous);
    uint8_t solution = 1;
    struct db_block row = {0};
    memcpy(row.hash, bi->phashBlock->data, 32);
    memcpy(row.prev_hash, b->header.hashPrevBlock.data, 32);
    memcpy(row.merkle_root, b->header.hashMerkleRoot.data, 32);
    row.height = bi->nHeight;
    row.version = b->header.nVersion;
    row.time = b->header.nTime;
    row.bits = b->header.nBits;
    row.solution = &solution;
    row.solution_len = 1;
    row.status = bi->nStatus;
    row.file_num = bi->nFile;
    row.data_pos = (int)bi->nDataPos;
    row.num_tx = (int)b->num_vtx;
    return db_block_save_canonical(ndb, &row) && pu_save_tx(ndb, b, bi) &&
           explorer_index_block(ndb, b, bi, previous, receipt, NULL, NULL);
}

static bool pu_put_record(struct pu_fixture *f)
{
    struct utxo_reorg_record record = {
        .fork_height = 1, .first_height = 2, .last_height = 3
    };
    memcpy(record.first_hash, f->index[PU_LOSER1]->phashBlock->data, 32);
    memcpy(record.last_hash, f->index[PU_LOSER2]->phashBlock->data, 32);
    sqlite3 *db = progress_store_db();
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    if (!utxo_reorg_record_write(db, &record)) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    return sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
}

static bool pu_seed(struct pu_fixture *f)
{
    return pu_index(&f->ndb, &f->blocks[PU_COMMON], f->index[PU_COMMON]) &&
           pu_index(&f->ndb, &f->blocks[PU_LOSER1], f->index[PU_LOSER1]) &&
           pu_index(&f->ndb, &f->blocks[PU_LOSER2], f->index[PU_LOSER2]) &&
           node_db_sync_set_tip(&f->ndb, f->index[PU_LOSER2]->phashBlock->data, 3);
}

static int pu_row_count(struct node_db *ndb, const char *table,
                        const uint8_t txid[32])
{
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM %s WHERE txid=?", table);
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &s, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(s, 1, txid, 32, SQLITE_TRANSIENT);
    int n = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int(s, 0) : -1;
    sqlite3_finalize(s);
    return n;
}

static bool pu_has_loser(struct pu_fixture *f)
{
    return pu_row_count(&f->ndb, "op_returns", f->blocks[PU_LOSER1].vtx[0].hash.data) == 1 &&
           pu_row_count(&f->ndb, "op_return_index", f->blocks[PU_LOSER1].vtx[0].hash.data) == 1 &&
           pu_row_count(&f->ndb, "transactions", f->blocks[PU_LOSER1].vtx[0].hash.data) == 1;
}

static bool pu_no_losers(struct pu_fixture *f)
{
    for (int i = PU_LOSER1; i <= PU_LOSER2; i++) {
        const uint8_t *id = f->blocks[i].vtx[0].hash.data;
        if (pu_row_count(&f->ndb, "op_returns", id) != 0 ||
            pu_row_count(&f->ndb, "op_return_index", id) != 0 ||
            pu_row_count(&f->ndb, "transactions", id) != 0)
            return false;
    }
    return true;
}

static bool pu_adopt_heavier(struct pu_fixture *f)
{
    sqlite3 *db = progress_store_db();
    arith_uint256_set_u64(&f->index[PU_LOSER2]->nChainWork, 3);
    arith_uint256_set_u64(&f->index[PU_WINNER3]->nChainWork, 4);
    f->ms.pindex_best_header = f->index[PU_WINNER3];
    uint64_t before = header_admit_adoption_count();
    return stage_table_ensure(db) && stage_set_named_cursor(db, "utxo_apply", 4) &&
           active_chain_move_window_tip(&f->ms.chain_active, f->index[PU_LOSER2]) &&
           header_admit_adopt_heavier_fork(&f->ms, db, 10) &&
           header_admit_adoption_count() == before + 1 &&
           active_chain_cached_tip(&f->ms.chain_active) == f->index[PU_COMMON];
}

static int pu_test_known_fork_and_import(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "import");
    PU_CHECK("fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool seeded = pu_seed(&f) &&
        pu_save_tx(&f.ndb, &f.blocks[PU_WINNER1], f.index[PU_WINNER1]) &&
        pu_adopt_heavier(&f) &&
        pu_put_record(&f);
    struct db_tx_index before = {0}, after = {0};
    bool saved = seeded && db_tx_find(&f.ndb, f.blocks[PU_WINNER1].vtx[0].hash.data, &before);
    PU_CHECK("incomplete window and loser rows", saved && pu_has_loser(&f) &&
             active_chain_cached_height(&f.ms.chain_active) == 1);
    bool consumed = saved && utxo_reorg_reconcile_consume(progress_store_db(), false);
    bool pending = true;
    PU_CHECK("known fork removes loser-only rows", consumed && pu_no_losers(&f));
    PU_CHECK("imported winner transaction survives incomplete window",
             consumed && db_tx_find(&f.ndb, before.txid, &after) &&
             memcmp(&before, &after, sizeof(before)) == 0);
    PU_CHECK("record consumed and cursor not above fork", consumed &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && !pending &&
             node_db_sync_get_tip_height(&f.ndb) <= 1);
    pu_close(&f);
    return failures;
}

static bool pu_seed_wallet_tx(struct pu_fixture *f)
{
    uint8_t raw[] = {1};
    struct db_wallet_tx tx = {.raw_tx = raw, .raw_tx_len = sizeof(raw),
                              .has_block = true, .block_height = 2,
                              .time_received = 1};
    memcpy(tx.txid, f->blocks[PU_LOSER1].vtx[0].hash.data, 32);
    memcpy(tx.block_hash, f->index[PU_LOSER1]->phashBlock->data, 32);
    return db_wallet_tx_save(&f->ndb, &tx);
}

static bool pu_wallet_tx_still_confirmed(struct pu_fixture *f)
{
    struct db_wallet_tx tx = {0};
    bool found = db_wallet_tx_find(&f->ndb, f->blocks[PU_LOSER1].vtx[0].hash.data, &tx);
    bool confirmed = found && tx.has_block && tx.block_height == 2;
    db_wallet_tx_free(&tx);
    return confirmed;
}

static int pu_test_busy_retry(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "busy");
    PU_CHECK("busy fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) && pu_seed_wallet_tx(&f) && pu_put_record(&f);
    explorer_unwind_test_set_guard_wait_ms(20);
    bool held = zslp_ledger_fold_try_begin();
    bool deferred = ready && held && !utxo_reorg_reconcile_consume(progress_store_db(), false);
    bool pending = false;
    PU_CHECK("busy preserves rows cursor and pending record", deferred &&
             pu_has_loser(&f) && node_db_sync_get_tip_height(&f.ndb) == 3 &&
             pu_wallet_tx_still_confirmed(&f) &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    if (held) zslp_ledger_fold_end();
    explorer_unwind_test_set_guard_wait_ms(-1);
    PU_CHECK("busy retry removes loser", ready &&
             utxo_reorg_reconcile_consume(progress_store_db(), false) &&
             pu_no_losers(&f));
    pu_close(&f);
    return failures;
}

static int pu_test_active_catchup(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "active");
    PU_CHECK("active catchup fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) && pu_put_record(&f);
    node_db_catchup_test_set_active(true);
    bool blocked = ready && !utxo_reorg_reconcile_consume(progress_store_db(), false);
    bool pending = false;
    PU_CHECK("active catchup defers without consuming record", blocked &&
             pu_has_loser(&f) && node_db_sync_get_tip_height(&f.ndb) == 3 &&
             utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    node_db_catchup_test_set_active(false);
    PU_CHECK("active catchup retry succeeds", ready &&
             utxo_reorg_reconcile_consume(progress_store_db(), false) &&
             pu_no_losers(&f));
    pu_close(&f);
    return failures;
}

struct pu_queued_write {
    struct pu_fixture *f;
    _Atomic bool ran;
};

static bool pu_queued_loser(struct node_db *db, void *opaque)
{
    struct pu_queued_write *w = opaque;
    bool ok = pu_index(db, &w->f->blocks[PU_LOSER1], w->f->index[PU_LOSER1]);
    atomic_store(&w->ran, ok);
    return ok;
}

static int pu_test_queued_projection(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    struct db_service service;
    bool started = false;
    bool opened = pu_open(&f, "queued");
    PU_CHECK("queued fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    db_service_init(&service);
    started = db_service_attach(&service, &f.ndb) && db_service_start_test_worker(&service);
    f.svc.runtime.db_service = started ? &service : NULL;
    struct pu_queued_write write = {.f = &f};
    bool ready = started && pu_index(&f.ndb, &f.blocks[PU_COMMON], f.index[PU_COMMON]) &&
        node_db_sync_set_tip(&f.ndb, f.index[PU_COMMON]->phashBlock->data, 1) &&
        pu_put_record(&f) && db_service_enqueue_write(&service, pu_queued_loser,
                                                       &write, NULL);
    bool consumed = ready && utxo_reorg_reconcile_consume(progress_store_db(), false);
    PU_CHECK("queued losing projection completes before known-fork unwind",
             consumed && atomic_load(&write.ran) && pu_no_losers(&f));
    f.svc.runtime.db_service = NULL;
    if (started) db_service_stop(&service);
    pu_close(&f);
    return failures;
}

static int pu_test_discovery_then_hook(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "discovery");
    PU_CHECK("discovery fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) &&
        pu_index(&f.ndb, &f.blocks[PU_WINNER1], f.index[PU_WINNER1]) &&
        active_chain_move_window_tip(&f.ms.chain_active, f.index[PU_WINNER2]);
    bool healed = ready && node_db_catchup_service_rewind_stale_fork(
        &f.ndb, &f.ms.chain_active, f.netdir);
    PU_CHECK("discovery misses loser at agreeing winner height",
             healed && pu_has_loser(&f) && node_db_sync_get_tip_height(&f.ndb) == 2);
    bool consumed = healed && pu_put_record(&f) &&
        utxo_reorg_reconcile_consume(progress_store_db(), false);
    PU_CHECK("known fork removes loser after discovery",
             consumed && pu_no_losers(&f) && node_db_sync_get_tip_height(&f.ndb) <= 1);
    pu_close(&f);
    return failures;
}

static int pu_test_discovery_then_known_same_fork(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "repeat-discovery");
    PU_CHECK("repeat discovery fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) &&
        active_chain_move_window_tip(&f.ms.chain_active, f.index[PU_WINNER2]);
    bool healed = ready && node_db_catchup_service_rewind_stale_fork(
        &f.ndb, &f.ms.chain_active, f.netdir);
    PU_CHECK("discovery already unwound to real fork",
             healed && pu_no_losers(&f) && node_db_sync_get_tip_height(&f.ndb) == 1);
    bool consumed = healed && pu_put_record(&f) &&
        utxo_reorg_reconcile_consume(progress_store_db(), false);
    PU_CHECK("known-fork hook after discovery remains harmless",
             consumed && pu_no_losers(&f) && node_db_sync_get_tip_height(&f.ndb) == 1);
    pu_close(&f);
    return failures;
}

static int pu_test_window_free_replay(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "replay");
    PU_CHECK("window-free replay fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    uint8_t common_script[256], loser_script[256], zero[32] = {0};
    size_t common_len = znam_build_register(common_script, sizeof(common_script),
                                              "pucommon", ZNAM_TYPE_TADDR, "t1target");
    size_t loser_len = znam_build_register(loser_script, sizeof(loser_script),
                                             "pulosing", ZNAM_TYPE_TADDR, "t1target");
    bool ready = common_len && loser_len && pu_seed(&f) &&
        db_view_integrity_save(&f.ndb, 0, zero) &&
        db_op_return_save(&f.ndb, f.blocks[PU_COMMON].vtx[0].hash.data, 1,
                          common_script, common_len, false) &&
        db_op_return_save(&f.ndb, f.blocks[PU_LOSER1].vtx[0].hash.data, 2,
                          loser_script, loser_len, false) &&
        active_chain_move_window_tip(&f.ms.chain_active, NULL) &&
        pu_put_record(&f);
    PU_CHECK("replay begins with common ancestor outside window",
             ready && active_chain_cached_height(&f.ms.chain_active) == -1);
    bool consumed = ready && utxo_reorg_reconcile_consume(progress_store_db(), false);
    PU_CHECK("parent-linked common-prefix replay removes loser without window",
             consumed && pu_no_losers(&f));
    pu_close(&f);
    return failures;
}

static bool pu_catalog_init(struct node_db *db)
{
    struct op_return_index_cursor cur = {.base_height = 1, .height = 0};
    return op_return_index_set_cursor(db, &cur);
}

static bool pu_catalog_fold(struct node_db *db, const struct block *b,
                            const struct block_index *bi)
{
    struct op_return_index_cursor prev, next;
    struct op_return_index_row rows[4];
    size_t count = 0;
    if (!op_return_index_get_cursor(db, &prev) ||
        !op_return_index_apply_block_rows(db, b, bi->nHeight, rows, 4, &count) ||
        count > 4) return false;
    next = prev;
    next.height = bi->nHeight;
    op_return_index_fold_block_digest(prev.base_height, prev.base_digest,
        prev.digest, bi->nHeight, bi->phashBlock->data, rows, count, next.digest);
    return op_return_index_commit_fold(db, &prev, &next);
}

static bool pu_index_and_fold(struct node_db *db, struct pu_fixture *f, int i)
{
    return pu_index(db, &f->blocks[i], f->index[i]) &&
           pu_catalog_fold(db, &f->blocks[i], f->index[i]);
}

static bool pu_attach_reference(struct node_db *db, const char *path)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db->db, "ATTACH DATABASE ? AS ref", -1, &s, NULL)
        != SQLITE_OK) return false;
    sqlite3_bind_text(s, 1, path, -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    return ok;
}

static bool pu_table_equal(struct node_db *db, const char *table)
{
    char sql[512];
    snprintf(sql, sizeof(sql),
        "SELECT (SELECT count(*) FROM (SELECT * FROM main.%s EXCEPT SELECT * FROM ref.%s))"
        "+(SELECT count(*) FROM (SELECT * FROM ref.%s EXCEPT SELECT * FROM main.%s))",
        table, table, table, table);
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db->db, sql, -1, &s, NULL) != SQLITE_OK) return false;
    bool same = sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int64(s, 0) == 0;
    sqlite3_finalize(s);
    return same;
}

static bool pu_projection_equal(struct node_db *db)
{
    static const char *const tables[] = {
        "transactions", "tx_outputs", "tx_inputs", "op_returns",
        "sapling_spends", "sapling_outputs", "joinsplits", "sprout_nullifiers",
        "view_integrity", "znam_names", "znam_text_records", "znam_addr_records",
        "zslp_tokens", "zslp_transfers", "zslp_validity", "zslp_ledger",
        "zanc_anchors", "zid_identities", "onion_directory", "op_return_index",
        "catalog_digest_history"
    };
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++)
        if (!pu_table_equal(db, tables[i])) return false;
    return true;
}

static bool pu_same_cursor(struct node_db *a, struct node_db *b)
{
    struct op_return_index_cursor x, y;
    return op_return_index_get_cursor(a, &x) && op_return_index_get_cursor(b, &y) &&
           x.height == y.height && x.base_height == y.base_height &&
           memcmp(x.base_digest, y.base_digest, 32) == 0 &&
           memcmp(x.digest, y.digest, 32) == 0;
}

static bool pu_auditor_clean(struct pu_fixture *f)
{
    state_auditor_reset_for_test();
    g_state_auditor_test_ndb = &f->ndb;
    g_state_auditor_test_ms = &f->ms;
    g_state_auditor_test_pdb = progress_store_db();
    g_state_auditor_test_datadir = f->netdir;
    state_auditor_force_latch_for_test(STATE_AUDITOR_LEG_OP_RETURN_INDEX, 1, 3,
                                        "fixture mismatch");
    state_auditor_tick_once();
    struct state_auditor_mismatch_info info;
    bool ok = state_auditor_get_mismatch(STATE_AUDITOR_LEG_OP_RETURN_INDEX, &info) &&
              !info.latched;
    g_state_auditor_test_ndb = NULL;
    g_state_auditor_test_ms = NULL;
    g_state_auditor_test_pdb = NULL;
    g_state_auditor_test_datadir = NULL;
    state_auditor_reset_for_test();
    return ok;
}

static int pu_test_parity_after_winner(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    struct node_db ref = {0};
    char refpath[640];
    bool opened = pu_open(&f, "parity");
    PU_CHECK("parity fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    snprintf(refpath, sizeof(refpath), "%s/reference.db", f.dir);
    bool ready = node_db_open(&ref, refpath) &&
        pu_catalog_init(&f.ndb) && pu_catalog_init(&ref) &&
        pu_index_and_fold(&f.ndb, &f, PU_COMMON) &&
        pu_index_and_fold(&f.ndb, &f, PU_LOSER1) &&
        pu_index_and_fold(&f.ndb, &f, PU_LOSER2) &&
        pu_index_and_fold(&ref, &f, PU_COMMON) &&
        pu_index_and_fold(&ref, &f, PU_WINNER1) &&
        pu_index_and_fold(&ref, &f, PU_WINNER2) &&
        node_db_sync_set_tip(&f.ndb, f.index[PU_LOSER2]->phashBlock->data, 3) &&
        pu_index(&f.ndb, &f.blocks[PU_WINNER1], f.index[PU_WINNER1]) &&
        pu_put_record(&f);
    PU_CHECK("winner indexed before hook exposes loser", ready && pu_has_loser(&f));
    bool healed = ready && utxo_reorg_reconcile_consume(progress_store_db(), false);
    bool settled = healed && pu_index_and_fold(&f.ndb, &f, PU_WINNER1) &&
        pu_index_and_fold(&f.ndb, &f, PU_WINNER2) &&
        active_chain_move_window_tip(&f.ms.chain_active, f.index[PU_WINNER2]);
    PU_CHECK("winner replay equals fresh explorer tables and catalog",
             settled && pu_attach_reference(&f.ndb, refpath) &&
             pu_projection_equal(&f.ndb) && pu_same_cursor(&f.ndb, &ref));
    PU_CHECK("auditor clears repaired OP_RETURN window", settled && pu_auditor_clean(&f));
    (void)sqlite3_exec(f.ndb.db, "DETACH DATABASE ref", NULL, NULL, NULL);
    if (ref.open) node_db_close(&ref);
    if (f.ndb.open) node_db_close(&f.ndb);
    bool reopened = node_db_open(&f.ndb, f.dbpath) && node_db_open(&ref, refpath);
    PU_CHECK("reopened projection equals fresh reference",
             settled && reopened && pu_attach_reference(&f.ndb, refpath) &&
             pu_projection_equal(&f.ndb) && pu_same_cursor(&f.ndb, &ref));
    if (f.ndb.open) (void)sqlite3_exec(f.ndb.db, "DETACH DATABASE ref", NULL, NULL, NULL);
    if (ref.open) node_db_close(&ref);
    pu_close(&f);
    return failures;
}

static int pu_test_nonbusy_failure(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "failure");
    PU_CHECK("failure fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) && pu_put_record(&f) &&
        sqlite3_exec(f.ndb.db, "DROP TABLE op_returns", NULL, NULL, NULL) == SQLITE_OK;
    bool consumed = ready && utxo_reorg_reconcile_consume(progress_store_db(), false);
    bool pending = true;
    PU_CHECK("nonbusy unwind failure leaves custody policy and consumes record",
             consumed && utxo_reorg_record_pending(progress_store_db(), &pending) &&
             !pending && node_db_sync_get_tip_height(&f.ndb) <= 1 &&
             pu_row_count(&f.ndb, "transactions", f.blocks[PU_LOSER1].vtx[0].hash.data) == 1);
    pu_close(&f);
    return failures;
}

static int pu_test_direct_contract(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "direct");
    PU_CHECK("direct fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool seeded = pu_seed(&f);
    struct block_index *bad[] = {f.index[PU_LOSER2], f.index[PU_LOSER1]};
    bool deferred = true;
    bool refused = seeded && !node_db_catchup_unwind_known_fork(
        &f.ndb, f.netdir, f.index[PU_COMMON], bad, 2, &deferred);
    PU_CHECK("noncontiguous displaced path refused without mutation",
             refused && !deferred && pu_has_loser(&f) &&
             node_db_sync_get_tip_height(&f.ndb) == 3);
    struct block_index *path[] = {f.index[PU_LOSER1], f.index[PU_LOSER2]};
    bool success = seeded && node_db_sync_reset_tip(&f.ndb) &&
        node_db_catchup_unwind_known_fork(&f.ndb, f.netdir, f.index[PU_COMMON],
                                           path, 2, &deferred);
    PU_CHECK("cursor below fork stays below fork", success &&
             node_db_sync_get_tip_height(&f.ndb) < 1 && pu_no_losers(&f));
    PU_CHECK("second known-fork unwind is idempotent",
             success && node_db_catchup_unwind_known_fork(
                 &f.ndb, f.netdir, f.index[PU_COMMON], path, 2, &deferred) &&
             pu_no_losers(&f) && node_db_sync_get_tip_height(&f.ndb) < 1);
    pu_close(&f);
    return failures;
}

static bool g_pu_reset_ok;
static void pu_reset_during_discovery(struct node_db *db)
{
    g_pu_reset_ok = node_db_sync_reset_tip(db);
}

static int pu_test_discovery_cursor_race(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    bool opened = pu_open(&f, "cursor-race");
    PU_CHECK("discovery cursor fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    bool ready = pu_seed(&f) &&
        active_chain_move_window_tip(&f.ms.chain_active, f.index[PU_WINNER2]);
    g_pu_reset_ok = false;
    node_db_catchup_test_before_fork_unwind(pu_reset_during_discovery);
    bool healed = ready && node_db_catchup_service_rewind_stale_fork(
        &f.ndb, &f.ms.chain_active, f.netdir);
    node_db_catchup_test_before_fork_unwind(NULL);
    PU_CHECK("discovery does not advance cursor moved below fork",
             healed && g_pu_reset_ok && node_db_sync_get_tip_height(&f.ndb) < 1);
    pu_close(&f);
    return failures;
}

int test_chain_reorg_projection_unwind(void);
int test_chain_reorg_projection_unwind(void)
{
    return pu_test_known_fork_and_import() + pu_test_busy_retry() +
           pu_test_active_catchup() + pu_test_queued_projection() +
           pu_test_discovery_then_hook() + pu_test_discovery_then_known_same_fork() +
           pu_test_window_free_replay() +
           pu_test_parity_after_winner() +
           pu_test_nonbusy_failure() + pu_test_direct_contract() +
           pu_test_discovery_cursor_race();
}
