/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "core/serialize.h"
#include "json/json.h"
#include "primitives/transaction.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "storage/mempool_projection.h"
#include "models/database.h"
#include "models/mempool_entry.h"
#include "models/block.h"
#include "models/chain_snapshot.h"
#include "models/header_admit_log.h"
#include "platform/directory_compat.h"
#include "util/file_tree_ops.h"
#include <limits.h>
#include <sqlite3.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MP_CHECK(label, cond) do { \
    bool _ok = (cond); \
    printf("mempool_projection: %s... %s\n", (label), _ok ? "OK" : "FAIL"); \
    if (!_ok) failures++; \
} while (0)


static void fill_txid(uint8_t txid[32], uint8_t seed)
{
    for (size_t i = 0; i < 32; i++)
        txid[i] = (uint8_t)(seed + i);
}

static bool append_admit(event_log_t *log, const uint8_t txid[32],
                         int64_t fee, uint32_t size, uint32_t weight)
{
    static const uint8_t raw[] = {0x01, 0x02, 0x03, 0x04};
    struct ev_tx_admit_mempool ev;
    uint8_t payload[EV_TX_ADMIT_MEMPOOL_FIXED_LEN + sizeof(raw)];
    size_t len = 0;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.txid, txid, 32);
    ev.fee = fee;
    ev.size_bytes = size;
    ev.weight = weight;
    ev.admitted_unix = 1700000000u;
    ev.raw_tx = raw;
    ev.raw_tx_len = sizeof(raw);
    if (!ev_tx_admit_mempool_serialize(&ev, payload, sizeof(payload), &len))
        return false;
    return event_log_append(log, EV_TX_ADMIT_MEMPOOL, payload, len) != UINT64_MAX;
}

static bool append_remove(event_log_t *log, const uint8_t txid[32])
{
    struct ev_tx_remove_mempool ev;
    uint8_t payload[EV_TX_REMOVE_MEMPOOL_LEN];
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.txid, txid, 32);
    ev.reason = 3;
    if (!ev_tx_remove_mempool_serialize(&ev, payload))
        return false;
    return event_log_append(log, EV_TX_REMOVE_MEMPOOL,
                            payload, sizeof(payload)) != UINT64_MAX;
}

static int t_payload_roundtrip(void)
{
    int failures = 0;
    uint8_t raw[] = {0xaa, 0xbb, 0xcc};
    uint8_t payload[EV_TX_ADMIT_MEMPOOL_FIXED_LEN + sizeof(raw)];
    struct ev_tx_admit_mempool in, out;
    size_t len = 0;
    memset(&in, 0, sizeof(in));
    fill_txid(in.txid, 7);
    in.fee = 12345;
    in.size_bytes = sizeof(raw);
    in.weight = 99;
    in.admitted_unix = 1700000001u;
    in.priority_class = 2;
    in.raw_tx = raw;
    in.raw_tx_len = sizeof(raw);
    MP_CHECK("admit serialize",
             ev_tx_admit_mempool_serialize(&in, payload, sizeof(payload),
                                           &len));
    MP_CHECK("admit parse",
             ev_tx_admit_mempool_parse(payload, len, &out));
    MP_CHECK("admit roundtrip",
             memcmp(in.txid, out.txid, 32) == 0 &&
             out.fee == in.fee &&
             out.size_bytes == in.size_bytes &&
             out.weight == in.weight &&
             out.admitted_unix == in.admitted_unix &&
             out.priority_class == in.priority_class &&
             out.raw_tx_len == sizeof(raw) &&
             memcmp(out.raw_tx, raw, sizeof(raw)) == 0);

    struct ev_tx_remove_mempool rin, rout;
    uint8_t removed[EV_TX_REMOVE_MEMPOOL_LEN];
    memset(&rin, 0, sizeof(rin));
    fill_txid(rin.txid, 22);
    rin.reason = 4;
    MP_CHECK("remove serialize",
             ev_tx_remove_mempool_serialize(&rin, removed));
    MP_CHECK("remove parse",
             ev_tx_remove_mempool_parse(removed, sizeof(removed), &rout));
    MP_CHECK("remove roundtrip",
             memcmp(rin.txid, rout.txid, 32) == 0 &&
             rout.reason == rin.reason);
    return failures;
}

static int t_add_remove_replay(void)
{
    int failures = 0;
    char dir[256], elog_path[300], proj_path[300];
    uint8_t txid[32];
    int64_t fee = 0;
    uint32_t size = 0, weight = 0;
    test_make_tmpdir(dir, sizeof(dir), "mempool_projection", "addremove");
    test_projection_paths(dir, "mempool", elog_path, sizeof(elog_path),
                          proj_path, sizeof(proj_path));
    fill_txid(txid, 42);
    event_log_t *log = event_log_open(elog_path);
    mempool_projection_t *p = mempool_projection_open(proj_path, log);
    MP_CHECK("open handles", log && p);
    MP_CHECK("append admit", append_admit(log, txid, 5000, 4, 16));
    MP_CHECK("catch up admit", mempool_projection_catch_up(p) != UINT64_MAX);
    MP_CHECK("count after admit", mempool_projection_count(p) == 1);
    MP_CHECK("get admitted",
             mempool_projection_get(p, txid, &fee, &size, &weight) &&
             fee == 5000 && size == 4 && weight == 16);
    MP_CHECK("totals after admit",
             mempool_projection_total_fee(p) == 5000 &&
             mempool_projection_total_weight(p) == 16);
    MP_CHECK("idempotent catch up", mempool_projection_catch_up(p) != UINT64_MAX);
    MP_CHECK("append remove", append_remove(log, txid));
    MP_CHECK("catch up remove", mempool_projection_catch_up(p) != UINT64_MAX);
    MP_CHECK("count after remove", mempool_projection_count(p) == 0);
    MP_CHECK("get absent",
             !mempool_projection_get(p, txid, NULL, NULL, NULL));
    mempool_projection_close(p);
    event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

struct iter_ctx {
    uint8_t first_bytes[8];
    int count;
};

static bool iter_cb(const uint8_t txid[32], int64_t fee,
                    uint32_t size_bytes, uint32_t weight, void *user)
{
    (void)fee;
    (void)size_bytes;
    (void)weight;
    struct iter_ctx *ctx = user;
    if (!ctx || ctx->count >= (int)(sizeof(ctx->first_bytes) /
                                    sizeof(ctx->first_bytes[0])))
        return false;
    ctx->first_bytes[ctx->count++] = txid[0];
    return true;
}

static int t_iterate_sorted(void)
{
    int failures = 0;
    char dir[256], elog_path[300], proj_path[300];
    uint8_t txid1[32], txid2[32], txid3[32];
    struct iter_ctx ctx = {0};
    test_make_tmpdir(dir, sizeof(dir), "mempool_projection", "iter");
    test_projection_paths(dir, "mempool", elog_path, sizeof(elog_path),
                          proj_path, sizeof(proj_path));
    fill_txid(txid1, 3);
    fill_txid(txid2, 1);
    fill_txid(txid3, 2);
    event_log_t *log = event_log_open(elog_path);
    mempool_projection_t *p = mempool_projection_open(proj_path, log);
    MP_CHECK("append iter 3", append_admit(log, txid1, 300, 4, 12));
    MP_CHECK("append iter 1", append_admit(log, txid2, 100, 4, 4));
    MP_CHECK("append iter 2", append_admit(log, txid3, 200, 4, 8));
    MP_CHECK("catch up iterate", mempool_projection_catch_up(p) != UINT64_MAX);
    MP_CHECK("iterate count",
             mempool_projection_each(p, iter_cb, &ctx) == 3);
    MP_CHECK("iterate sorted",
             ctx.count == 3 && ctx.first_bytes[0] == 1 &&
             ctx.first_bytes[1] == 2 && ctx.first_bytes[2] == 3);
    mempool_projection_close(p);
    event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_emit_helpers(void)
{
    int failures = 0;
    char dir[256], elog_path[300], proj_path[300];
    uint8_t txid[32];
    uint8_t raw[] = {0x10, 0x20, 0x30, 0x40, 0x50};
    test_make_tmpdir(dir, sizeof(dir), "mempool_projection", "emit");
    test_projection_paths(dir, "mempool", elog_path, sizeof(elog_path),
                          proj_path, sizeof(proj_path));
    fill_txid(txid, 91);
    event_log_t *log = event_log_open(elog_path);
    mempool_projection_t *p = mempool_projection_open(proj_path, log);
    mempool_projection_set_event_log(log);
    MP_CHECK("emit admit",
             mempool_projection_emit_admit(txid, 7000, sizeof(raw),
                                           sizeof(raw), 123, raw,
                                           sizeof(raw)));
    MP_CHECK("catch emitted admit",
             mempool_projection_catch_up(p) != UINT64_MAX &&
             mempool_projection_count(p) == 1);
    MP_CHECK("emit remove", mempool_projection_emit_remove(txid, 2));
    MP_CHECK("catch emitted remove",
             mempool_projection_catch_up(p) != UINT64_MAX &&
             mempool_projection_count(p) == 0);
    mempool_projection_set_event_log(NULL);
    mempool_projection_close(p);
    event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_model_clear_emits_removes(void)
{
    int failures = 0;
    char dir[256], elog_path[300], proj_path[300], db_path[300];
    uint8_t txid[32];
    uint8_t raw[] = {0x01, 0x02, 0x03};
    test_make_tmpdir(dir, sizeof(dir), "mempool_projection", "clear");
    test_projection_paths(dir, "mempool", elog_path, sizeof(elog_path),
                          proj_path, sizeof(proj_path));
    snprintf(db_path, sizeof(db_path), "%s/node.db", dir);
    fill_txid(txid, 122);

    event_log_t *log = event_log_open(elog_path);
    mempool_projection_t *p = mempool_projection_open(proj_path, log);
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    MP_CHECK("model db open", node_db_open(&ndb, db_path));
    mempool_projection_set_event_log(log);

    struct db_mempool_entry e;
    memset(&e, 0, sizeof(e));
    memcpy(e.txid, txid, 32);
    e.raw_tx = raw;
    e.raw_tx_len = sizeof(raw);
    e.fee = 9000;
    e.size = (int)sizeof(raw);
    e.time_added = 1700000002;
    MP_CHECK("model save emits admit", db_mempool_save(&ndb, &e));
    MP_CHECK("projection sees model save",
             mempool_projection_catch_up(p) != UINT64_MAX &&
             mempool_projection_count(p) == 1 &&
             mempool_projection_total_fee(p) == 9000);
    MP_CHECK("model fee aggregate", db_mempool_total_fee(&ndb) == 9000);
    MP_CHECK("model clear emits remove", db_mempool_clear(&ndb));
    MP_CHECK("projection sees model clear",
             mempool_projection_catch_up(p) != UINT64_MAX &&
             mempool_projection_count(p) == 0);

    mempool_projection_set_event_log(NULL);
    node_db_close(&ndb);
    mempool_projection_close(p);
    event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int check_header_log_save_edges(sqlite3 *db)
{
    int failures = 0;
    struct db_header_admit_log header = { .height = 1, .hash = {2} };
    MP_CHECK("header hooks ready at access",
             db_header_admit_log_callbacks()->n_before_save == 1 &&
             db_header_admit_log_callbacks()->n_after_save == 1);
    MP_CHECK("header without parent rejected",
             db_header_admit_log_ensure_schema(db) &&
             !db_header_admit_log_save(db, &header));
    header.has_parent = true;
    MP_CHECK("header with parent saved", db_header_admit_log_save(db, &header));
    return failures;
}

static int check_block_save_edges(struct node_db *ndb)
{
    int failures = 0;
    uint8_t solution[8192] = {1};
    struct db_block block = {
        .hash = {3}, .merkle_root = {4}, .time = 1, .bits = 1,
        .solution = solution, .solution_len = sizeof(solution),
    }, out;
    MP_CHECK("block hooks ready at access",
             db_block_callbacks()->n_before_save == 1 &&
             db_block_callbacks()->n_after_save == 1);
    int old_limit = sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, 4096);
    MP_CHECK("block bind failure reports the original SQLite error",
             !db_block_save(ndb, &block) && ndb->last_sqlite_rc == SQLITE_TOOBIG);
    sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, old_limit);
    MP_CHECK("block bind failure leaves no row",
             !db_block_find_by_hash(ndb, block.hash, &out));
    block.solution_len = 1;
    MP_CHECK("cached block insert recovers", db_block_save(ndb, &block));
    MP_CHECK("tree data length cannot narrow",
             !db_block_update_sapling_tree_data(ndb, block.hash, solution,
                                                (size_t)INT_MAX + 1u));
    MP_CHECK("seed the wrapped successor height",
             sqlite3_exec(ndb->db, "UPDATE blocks SET height=-2147483648,status=3",
                          NULL, NULL, NULL) == SQLITE_OK);
    block.height = INT_MAX;
    MP_CHECK("maximum height has no successor", !db_block_next(ndb, &block, &out));
    MP_CHECK("seed a block height that would narrow to one",
             sqlite3_exec(ndb->db, "UPDATE blocks SET height=4294967297",
                          NULL, NULL, NULL) == SQLITE_OK);
    MP_CHECK("find by hash rejects overflowing block height",
             !db_block_find_by_hash(ndb, block.hash, &out));
    return failures;
}

static void count_model_entry(const struct db_mempool_entry *entry, void *ctx)
{
    if (entry) (*(int *)ctx)++;
}

static int check_mempool_save_edges(struct node_db *ndb)
{
    int failures = 0;
    static uint8_t raw[] = {1};
    static const struct db_mempool_entry entry = {
        .txid = {1}, .raw_tx = raw, .raw_tx_len = sizeof(raw), .size = 1,
    };
    MP_CHECK("mempool hooks ready at access",
             db_mempool_callbacks()->n_before_save == 1);
    MP_CHECK("save a const entry with a default timestamp",
             db_mempool_save(ndb, &entry) && entry.time_added == 0);
    MP_CHECK("reject a null entry", !db_mempool_save(ndb, NULL));
    MP_CHECK("preserve maximum outpoint key",
             db_mempool_add_spend(ndb, entry.txid, entry.txid, UINT32_MAX) &&
             db_mempool_is_spent(ndb, entry.txid, UINT32_MAX) &&
             !db_mempool_is_spent(ndb, entry.txid, UINT32_MAX - 1u));
    int seen = 0;
    MP_CHECK("saved entry is readable",
             db_mempool_each(ndb, count_model_entry, &seen) == 1 && seen == 1);
    MP_CHECK("seed a height that would narrow to one",
             sqlite3_exec(ndb->db, "UPDATE mempool SET height_added=4294967297",
                          NULL, NULL, NULL) == SQLITE_OK);
    MP_CHECK("overflowing height never reaches the callback",
             db_mempool_each(ndb, count_model_entry, &seen) == -1 && seen == 1);
    return failures;
}

static int t_storage_model_save_edges(void)
{
    char dir[256], path[300];
    test_make_tmpdir(dir, sizeof(dir), "storage_model", "save_edges");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db ndb = {0};
    if (!node_db_open(&ndb, path)) {
        test_cleanup_tmpdir(dir);
        return 1;
    }
    int failures = check_mempool_save_edges(&ndb);
    failures += check_header_log_save_edges(ndb.db);
    failures += check_block_save_edges(&ndb);
    node_db_close(&ndb);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_snapshot_path_and_file_validation(void)
{
    int failures = 0;
    char dir[256], path[300], long_path[512];
    test_make_tmpdir(dir, sizeof(dir), "storage_model", "snapshot");
    snprintf(path, sizeof(path), "%s/blk00000.dat.bak", dir);
    FILE *file = fopen(path, "wb");
    if (!file) {
        test_cleanup_tmpdir(dir);
        return 1;
    }
    fclose(file);
    struct block_data data = { .src_dir = dir, .dst_dir = dir };
    struct ar_errors errors;
    MP_CHECK("backup suffix does not count as a block file",
             !block_data_validate(&data, &errors) && data.num_blk_files == 0);
    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[sizeof(long_path) - 1] = 0;
    struct chain_snapshot snapshot = { .src_dir = dir, .dst_dir = long_path };
    MP_CHECK("too-long snapshot destination is rejected before wiring children",
             !chain_snapshot_validate(&snapshot) && snapshot.blocks.dst_dir == NULL);
    MP_CHECK("null snapshot rejected",
             !chain_snapshot_validate(NULL) && !chain_snapshot_save(NULL));
    MP_CHECK("null block data rejected", !block_data_validate(NULL, &errors));
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool make_snapshot_fixture_file(const char *dir, const char *name)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fputc(1, file) != EOF;
    return fclose(file) == 0 && ok;
}

static int check_snapshot_index_copy(const struct block_data *blocks, const char *dir)
{
    int failures = 0;
    char missing[300], index_dst[300], state_dst[300];
    snprintf(missing, sizeof(missing), "%s/missing-index", dir);
    snprintf(index_dst, sizeof(index_dst), "%s/index", dir);
    snprintf(state_dst, sizeof(state_dst), "%s/chainstate", dir);
    struct chain_snapshot snapshot = {
        .src_valid = true, .src_has_index = true, .blocks = *blocks,
        .index = { .src_dir = missing, .dst_dir = index_dst },
        .chainstate = { .src_dir = blocks->src_dir, .dst_dir = state_dst },
    };
    MP_CHECK("required index copy failure prevents snapshot success",
             !chain_snapshot_save(&snapshot) && snapshot.copy_blocks_ok &&
             !snapshot.copy_index_ok && snapshot.copy_chainstate_ok);
    return failures;
}

static int t_snapshot_copy_failure(void)
{
    int failures = 0;
    char dir[256], src[280], dst[280], undo_dst[300];
    test_make_tmpdir(dir, sizeof(dir), "storage_model", "copy_failure");
    snprintf(src, sizeof(src), "%s/src", dir);
    snprintf(dst, sizeof(dst), "%s/dst", dir);
    snprintf(undo_dst, sizeof(undo_dst), "%s/rev00000.dat", dst);
    if (platform_directory_create(src, 0700) != 0 ||
        platform_directory_create(dst, 0700) != 0 ||
        platform_directory_create(undo_dst, 0700) != 0 ||
        !make_snapshot_fixture_file(src, "blk00000.dat") ||
        !make_snapshot_fixture_file(src, "rev00000.dat")) {
        (void)zcl_tree_remove(dir);
        return 1;
    }
    struct ar_errors errors;
    struct block_data blocks = { .src_dir = src, .dst_dir = dst };
    MP_CHECK("validate block and undo files", block_data_validate(&blocks, &errors));
    MP_CHECK("successful block copy cannot mask failed undo copy",
             !block_data_save(&blocks) && blocks.copy_blk_ok && !blocks.copy_rev_ok);
    MP_CHECK("remove the undo destination obstruction", rmdir(undo_dst) == 0);
    failures += check_snapshot_index_copy(&blocks, dir);
    MP_CHECK("remove snapshot fixture", zcl_tree_remove(dir).ok);
    return failures;
}

struct mp_perf_obs {
    int prepares;
    int dump_stmts;
};

static int mp_perf_auth(void *ud, int action, const char *a, const char *b,
                        const char *c, const char *d)
{
    (void)a; (void)b; (void)c; (void)d;
    struct mp_perf_obs *obs = ud;
    if (action == SQLITE_SELECT || action == SQLITE_INSERT ||
        action == SQLITE_UPDATE || action == SQLITE_DELETE)
        obs->prepares++;
    return SQLITE_OK;
}

static int mp_perf_trace(unsigned type, void *ud, void *p, void *x)
{
    (void)x;
    if (type != SQLITE_TRACE_PROFILE || !p)
        return 0;
    struct mp_perf_obs *obs = ud;
    const char *sql = sqlite3_sql((sqlite3_stmt *)p);
    if (sql && strstr(sql, "FROM mempool"))
        obs->dump_stmts++;
    return 0;
}

static bool mp_append_multi_input_tx(event_log_t *log, const uint8_t txid[32],
                                     uint8_t prev_seed, size_t n_in,
                                     int64_t fee, uint32_t weight)
{
    struct transaction tx;
    transaction_init(&tx);
    tx.version = 1;
    tx.vin = calloc(n_in, sizeof(*tx.vin)); // raw-alloc-ok:test-fixture
    tx.num_vin = n_in;
    tx.vout = calloc(1, sizeof(*tx.vout)); // raw-alloc-ok:test-fixture
    tx.num_vout = 1;
    if (!tx.vin || !tx.vout) {
        transaction_free(&tx);
        return false;
    }
    for (size_t i = 0; i < n_in; i++) {
        memset(tx.vin[i].prevout.hash.data, (uint8_t)(prev_seed + i), 32);
        tx.vin[i].prevout.n = (uint32_t)i;
        tx.vin[i].sequence = 0xffffffffu;
    }
    tx.vout[0].value = 100000;
    struct byte_stream bs;
    stream_init(&bs, 256);
    bool ser = transaction_serialize(&tx, &bs);
    transaction_free(&tx);
    if (!ser) {
        stream_free(&bs);
        return false;
    }
    struct ev_tx_admit_mempool ev;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.txid, txid, 32);
    ev.fee = fee;
    ev.size_bytes = (uint32_t)bs.size;
    ev.weight = weight;
    ev.admitted_unix = 1700000000;
    ev.raw_tx = bs.data;
    ev.raw_tx_len = bs.size;
    uint8_t *buf = malloc(EV_TX_ADMIT_MEMPOOL_FIXED_LEN + bs.size); // raw-alloc-ok:test-fixture
    size_t len = 0;
    bool ok = buf &&
              ev_tx_admit_mempool_serialize(&ev, buf,
                  EV_TX_ADMIT_MEMPOOL_FIXED_LEN + bs.size, &len) &&
              event_log_append(log, EV_TX_ADMIT_MEMPOOL, buf, len) != UINT64_MAX;
    free(buf);
    stream_free(&bs);
    return ok;
}

static int64_t mp_count_spends(sqlite3 *db)
{
    sqlite3_stmt *s = NULL;
    int64_t n = -1;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM mempool_spends",
                           -1, &s, NULL) == SQLITE_OK) {
        if (sqlite3_step(s) == SQLITE_ROW)
            n = sqlite3_column_int64(s, 0);
        sqlite3_finalize(s);
    }
    return n;
}

static int mp_check_fused_dump(event_log_t *log, mempool_projection_t *p,
                               const uint8_t tx2[32], const uint8_t tx3[32],
                               struct mp_perf_obs *obs)
{
    int failures = 0;
    bool ok = mp_append_multi_input_tx(log, tx2, 20, 2, 1500, 2200) &&
              mp_append_multi_input_tx(log, tx3, 40, 2, 2500, 3300) &&
              mempool_projection_catch_up(p) != UINT64_MAX;
    memset(obs, 0, sizeof(*obs));
    struct json_value dump;
    json_init(&dump);
    bool dumped = mempool_projection_dump_state_json(&dump, NULL);
    const struct json_value *tc = json_get(&dump, "tx_count");
    const struct json_value *tf = json_get(&dump, "total_fee");
    const struct json_value *tw = json_get(&dump, "total_weight");
    bool vals_ok = tc && tc->val.i == 2 && tf && tf->val.i == 4000 &&
                   tw && tw->val.i == 5500;
    MP_CHECK("fused dump_state_json uses 1 mempool query with exact sums",
             ok && dumped && obs->dump_stmts == 1 && vals_ok);
    json_free(&dump);
    return failures;
}

static int t_stmt_cache_spends_and_fused_dump(void)
{
    int failures = 0;
    char dir[256], elog_path[300], proj_path[300];
    uint8_t tx1[32], tx2[32], tx3[32];
    fill_txid(tx1, 0x31);
    fill_txid(tx2, 0x41);
    fill_txid(tx3, 0x51);
    test_make_tmpdir(dir, sizeof(dir), "mempool_projection", "stmt_cache");
    test_projection_paths(dir, "mempool", elog_path, sizeof(elog_path),
                          proj_path, sizeof(proj_path));
    event_log_t *log = event_log_open(elog_path);
    mempool_projection_t *p = mempool_projection_open(proj_path, log);
    sqlite3 *db = mempool_projection_test_db(p);
    MP_CHECK("stmt cache fixture opens", log && p && db);
    if (!log || !p || !db)
        goto cleanup;

    struct mp_perf_obs obs = { 0 };
    sqlite3_set_authorizer(db, mp_perf_auth, &obs);
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, mp_perf_trace, &obs);

    /* Warm up all 6 cached fold statements */
    bool ok = mp_append_multi_input_tx(log, tx1, 1, 8, 500, 1000) &&
              append_remove(log, tx1) &&
              mempool_projection_catch_up(p) != UINT64_MAX;
    MP_CHECK("warmup multi-input admit+remove", ok);

    memset(&obs, 0, sizeof(obs));
    ok = mp_append_multi_input_tx(log, tx2, 20, 8, 1200, 2000) &&
         mempool_projection_catch_up(p) != UINT64_MAX;
    MP_CHECK("steady-state 8-input admit uses 0 prepares",
             ok && obs.prepares == 0 && mp_count_spends(db) == 8);

    memset(&obs, 0, sizeof(obs));
    ok = append_remove(log, tx2) &&
         mempool_projection_catch_up(p) != UINT64_MAX;
    MP_CHECK("steady-state remove uses 0 prepares",
             ok && obs.prepares == 0 && mp_count_spends(db) == 0);

    failures += mp_check_fused_dump(log, p, tx2, tx3, &obs);

    sqlite3_trace_v2(db, 0, NULL, NULL);
    sqlite3_set_authorizer(db, NULL, NULL);
cleanup:
    mempool_projection_close(p);
    MP_CHECK("mempool_projection_close finalizes all stmts cleanly",
             mempool_projection_test_last_close_clean());
    event_log_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

int test_mempool_projection(void)
{
    int failures = 0;
    printf("\n=== mempool_projection tests ===\n");
    failures += t_payload_roundtrip();
    failures += t_add_remove_replay();
    failures += t_iterate_sorted();
    failures += t_emit_helpers();
    failures += t_storage_model_save_edges();
    failures += t_model_clear_emits_removes();
    failures += t_snapshot_path_and_file_validation();
    failures += t_snapshot_copy_failure();
    failures += t_stmt_cache_spends_and_fused_dump();
    printf("mempool_projection: %d failures\n", failures);
    return failures;
}
