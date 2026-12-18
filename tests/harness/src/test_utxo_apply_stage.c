/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Unit tests for Wave S S-8 utxo_apply stage. */

#include "test/block_index_ext_fixture.h"
#include "test/test_core.h"
#include "test/test_block_map.h"
#include "test/block_fixtures.h"
#include "transaction_v6_ironwood_fixture.h"

#include "base/hex.h"
#include "bloom/merkle.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "controllers/agent_security_posture.h"
#include "core/uint256.h"
#include "core/serialize.h"
#include "primitives/transaction_v6_decode.h"
#include "jobs/utxo_apply_turnstile.h"
#include "json/json.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_wire.h"
#include "sapling/incremental_merkle_tree.h"
#include "jobs/created_outputs_index.h"
#include "jobs/reducer_frontier.h"
#include "jobs/stage_helpers.h"
#include "jobs/utxo_apply_batch_commit.h"
#include "jobs/utxo_apply_history_hold.h"
#include "jobs/utxo_apply_nullifiers.h"
#include "jobs/utxo_apply_anchors.h"
#include "jobs/utxo_apply_delta.h"
#include "jobs/utxo_apply_stage.h"
#include "../../../engine/jobs/src/utxo_apply_log_store.h"
#include "script/script.h"
#include "jobs/tip_finalize_stage.h"
#include "storage/anchor_kv.h"
#include "storage/coins_kv.h"
#include "storage/disk_block_io.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"
#include "storage/shielded_pool_kv.h"
#include "storage/projection_store.h"
#include "storage/seal_kv.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/stage.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/main_logic.h"
#include "validation/main_state.h"

/* src-private: the select-idle reason enum + note fn under test (Task A #1). */
#include "../../../engine/jobs/src/utxo_apply_stage_internal.h"

#include <errno.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define UV_CHECK(name, expr) do { \
    printf("utxo_apply: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

/* Rewind primitives under test in the nullifier rewind case (f). Mirrors
 * engine/jobs/src/utxo_apply_delta_internal.h (a src-private header). */
bool utxo_apply_emit_inverse_delta(sqlite3 *db, int height);
bool utxo_apply_delete_rows_above(sqlite3 *db, int first_h, int last_h);
bool utxo_apply_unwind_write_cursor(sqlite3 *db, uint64_t value);

enum uv_fail_kind {
    UV_FAIL_NONE = 0,
    UV_FAIL_UNKNOWN,
    UV_FAIL_COLLISION,
    UV_FAIL_OVERFLOW,
};

struct external_utxo {
    struct uint256 txid;
    uint32_t vout;
    int64_t value;
};

struct synth_chain_uv {
    struct block_index *blocks;
    struct uint256     *hashes;
    struct block       *bodies;
    struct external_utxo *ext;
    int                 n;
    int                 upstream_fail_height;
    int                 read_calls;
    int                 read_fail_height;  /* fake_reader() fails here */
    int                 v6_metadata_fault_height;
    int                 v6_metadata_fault_tx;
    bool                v6_metadata_wrong_group;
    bool                funded_on;
    struct uint256      funded_txid;
    int64_t             funded_value;
    uint8_t             funded_script[25];
    enum uv_fail_kind   fail_kind;
};

static int mkdir_p_uv(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static void synthetic_txid(struct uint256 *out, int h, int salt)
{
    uint256_set_null(out);
    out->data[0] = (uint8_t)(0x80 + h);
    out->data[1] = (uint8_t)salt;
    out->data[2] = (uint8_t)((unsigned)h >> 8); /* distinct ids past h=255 */
}

static bool make_tx(struct transaction *tx, int h, bool coinbase,
                    const struct uint256 *prev, int64_t in_value,
                    int64_t out_value)
{
    transaction_init(tx);
    if (!transaction_alloc(tx, 1, 1)) return false;
    if (coinbase) {
        outpoint_set_null(&tx->vin[0].prevout);
    } else {
        tx->vin[0].prevout.hash = *prev;
        tx->vin[0].prevout.n = 0;
        (void)in_value;
    }
    tx->vout[0].value = out_value;
    tx->vout[0].script_pub_key.size = 0;
    synthetic_txid(&tx->hash, h, coinbase ? 1 : 2);
    return true;
}

static bool uv_security_posture_nullifier_gap(bool expect_gap,
                                              int64_t expect_cursor)
{
    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    agent_push_security_posture_json(&root, "security_posture", NULL);
    const struct json_value *posture = json_get(&root, "security_posture");
    bool ok = posture && posture->type == JSON_OBJ;
    ok = ok && strcmp(json_get_str(json_get(posture, "schema")),
                      "zcl.security_posture.v1") == 0;
    ok = ok && json_get_bool(json_get(posture, "nullifier_backfill_gap")) ==
        expect_gap;
    ok = ok && json_get_int(json_get(posture,
                                     "nullifier_activation_cursor")) ==
        expect_cursor;
    ok = ok && json_get_bool(json_get(posture,
                                      "nullifier_history_complete")) ==
        !expect_gap;
    if (expect_gap) {
        ok = ok && strcmp(json_get_str(json_get(posture, "status")),
                          "review_required_nullifier_backfill_gap") == 0;
        ok = ok && strcmp(json_get_str(json_get(posture, "next_action")),
                          "run_shielded_history_backfill_or_from_genesis_refold")
            == 0;
    }
    json_free(&root);
    return ok;
}

static bool uv_security_posture_anchor_gap(bool expect_gap,
                                           int64_t expect_sapling_cursor)
{
    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    agent_push_security_posture_json(&root, "security_posture", NULL);
    const struct json_value *posture = json_get(&root, "security_posture");
    bool ok = posture && posture->type == JSON_OBJ;
    ok = ok && json_get_bool(json_get(posture, "anchor_backfill_gap")) ==
        expect_gap;
    ok = ok && json_get_int(json_get(
        posture, "sapling_anchor_activation_cursor")) ==
        expect_sapling_cursor;
    ok = ok && json_get_bool(json_get(posture,
                                      "anchor_history_complete")) ==
        !expect_gap;
    if (expect_gap)
        ok = ok && strcmp(json_get_str(json_get(posture, "status")),
                          "review_required_anchor_backfill_gap") == 0;
    json_free(&root);
    return ok;
}

static bool make_body(struct synth_chain_uv *sc, int h)
{
    struct block *b = &sc->bodies[h];
    block_init(b);
    b->header.nVersion = 4;
    b->header.nTime = (uint32_t)(1700002000u + (uint32_t)h);
    b->header.nBits = 0x1f07ffff;
    b->num_vtx = 2;
    b->vtx = zcl_calloc(2, sizeof(struct transaction), "uv_tx");
    if (!b->vtx) return false;

    struct uint256 prev;
    synthetic_txid(&prev, h, 9);
    sc->ext[h].txid = prev;
    sc->ext[h].vout = 0;
    sc->ext[h].value = 1000 + h;

    if (!make_tx(&b->vtx[0], h, true, NULL, 0, 50 + h)) return false;
    int64_t out_value = (sc->fail_kind == UV_FAIL_OVERFLOW && h == 1)
        ? 5000 : 900 + h;
    if (!make_tx(&b->vtx[1], h, false, &prev, sc->ext[h].value, out_value))
        return false;
    struct uint256 txids[2] = { b->vtx[0].hash, b->vtx[1].hash };
    b->header.hashMerkleRoot = compute_merkle_root(txids, 2);
    return true;
}

/* Turn one not-yet-applied synthetic block into the production incident's
 * exact safe-repair shape: coinbase plus no transparent-input transaction.
 * The caller uses a two-block chain, so changing the final block hash cannot
 * invalidate a successor link. */
static bool uv_make_block_coinbase_only(struct synth_chain_uv *sc, int h)
{
    if (!sc || h < 0 || h >= sc->n || sc->bodies[h].num_vtx != 2)
        return false;
    struct block *blk = &sc->bodies[h];
    transaction_free(&blk->vtx[1]);
    blk->num_vtx = 1;
    blk->header.hashMerkleRoot = blk->vtx[0].hash;
    block_header_get_hash(&blk->header, &sc->hashes[h]);
    tbi_ext(&sc->blocks[h])->hashMerkleRoot = blk->header.hashMerkleRoot;
    return true;
}

static bool synth_chain_uv_build(struct synth_chain_uv *sc, int n)
{
    sc->blocks = zcl_calloc((size_t)n, sizeof(struct block_index),
                            "uv_blocks");
    sc->hashes = zcl_calloc((size_t)n, sizeof(struct uint256),
                            "uv_hashes");
    sc->bodies = zcl_calloc((size_t)n, sizeof(struct block),
                            "uv_bodies");
    sc->ext = zcl_calloc((size_t)n, sizeof(struct external_utxo),
                         "uv_ext");
    if (!sc->blocks || !sc->hashes || !sc->bodies || !sc->ext)
        return false;
    sc->read_fail_height = -1;
    sc->v6_metadata_fault_height = -1;
    for (int i = 0; i < n; i++) {
        if (!make_body(sc, i)) return false;
        if (i > 0)
            sc->bodies[i].header.hashPrevBlock = sc->hashes[i - 1];
        block_header_get_hash(&sc->bodies[i].header, &sc->hashes[i]);
        block_index_init(&sc->blocks[i]);
        sc->blocks[i].phashBlock = &sc->hashes[i];
        tbi_ext(&sc->blocks[i])->hashMerkleRoot = sc->bodies[i].header.hashMerkleRoot;
        sc->blocks[i].nHeight = i;
        sc->blocks[i].nVersion = sc->bodies[i].header.nVersion;
        sc->blocks[i].nTime = sc->bodies[i].header.nTime;
        sc->blocks[i].nBits = sc->bodies[i].header.nBits;
        sc->blocks[i].nStatus = BLOCK_HAVE_DATA;
        if (i > 0) sc->blocks[i].pprev = &sc->blocks[i - 1];
    }
    sc->n = n;
    return true;
}

/* Research-stage cases must start at the descriptor genesis and use real
 * txids, because the session replays and authenticates every parent body. */
static bool uv_research_genesis(struct synth_chain_uv *sc)
{
    const struct chain_research_descriptor *d = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (!d || !d->chain || !d->genesis_wire || sc->n < 1) return false;
    struct byte_stream s;
    stream_init_from_data(&s, d->genesis_wire, d->genesis_wire_len);
    block_free(&sc->bodies[0]);
    if (!block_deserialize(&sc->bodies[0], &s) || stream_remaining(&s)) return false;
    block_get_hash(&sc->bodies[0], &sc->hashes[0]);
    if (!uint256_eq(&sc->hashes[0], &d->chain->consensus.hashGenesisBlock)) return false;
    for (int h=0; h<sc->n; ++h) {
        struct block *b = &sc->bodies[h];
        if (h) {
            for (size_t i=0; i<b->num_vtx; ++i) transaction_compute_hash(&b->vtx[i]);
            struct uint256 ids[2] = {b->vtx[0].hash, b->vtx[1].hash};
            b->header.hashMerkleRoot = compute_merkle_root(ids, 2);
            b->header.hashPrevBlock = sc->hashes[h-1];
            block_get_hash(b, &sc->hashes[h]);
        }
        sc->blocks[h].nVersion = b->header.nVersion;
        sc->blocks[h].nTime = b->header.nTime;
        sc->blocks[h].nBits = b->header.nBits;
        tbi_ext(&sc->blocks[h])->hashMerkleRoot = b->header.hashMerkleRoot;
    }
    return true;
}


static void synth_chain_uv_free(struct synth_chain_uv *sc)
{
    if (sc->bodies) {
        for (int i = 0; i < sc->n; i++)
            block_free(&sc->bodies[i]);
    }
    free(sc->blocks);
    free(sc->hashes);
    free(sc->bodies);
    free(sc->ext);
    memset(sc, 0, sizeof(*sc));
}

static bool fake_reader(struct block *out, const struct block_index *bi,
                        const char *datadir, void *user)
{
    (void)datadir;
    struct synth_chain_uv *sc = user;
    if (!out || !bi || !sc || bi->nHeight < 0 || bi->nHeight >= sc->n)
        return false;
    if (bi->nHeight == sc->read_fail_height)
        return false;  /* simulate on-disk bytes vanished/corrupted */
    sc->read_calls++;
    if (!test_block_copy(out, &sc->bodies[bi->nHeight], "uv_tx_copy"))
        return false;
    if (bi->nHeight == sc->v6_metadata_fault_height) {
        if (sc->v6_metadata_fault_tx < 0 ||
            (size_t)sc->v6_metadata_fault_tx >= out->num_vtx)
            return false;
        struct transaction *tx = &out->vtx[sc->v6_metadata_fault_tx];
        if (!tx->v6_wire.data)
            return false;
        if (sc->v6_metadata_wrong_group)
            tx->version_group_id = IRONWOOD_VERSION_GROUP_ID ^ 1u;
        else
            tx->overwintered = false;
    }
    return true;
}

static bool fake_lookup(const struct uint256 *txid, uint32_t vout,
                        struct utxo_apply_lookup *out, void *user)
{
    struct synth_chain_uv *sc = user;
    memset(out, 0, sizeof(*out));
    if (!sc) return true;
    if (sc->funded_on && vout == 0 && uint256_eq(txid, &sc->funded_txid)) {
        out->found = true;
        out->value = sc->funded_value;
        out->is_coinbase = true;
        out->script_len = sizeof sc->funded_script;
        memcpy(out->script, sc->funded_script, sizeof sc->funded_script);
        return true;
    }
    if (sc->fail_kind == UV_FAIL_COLLISION &&
        uint256_eq(txid, &sc->bodies[1].vtx[1].hash) && vout == 0) {
        out->found = true;
        out->value = 1;
        return true;
    }
    if (sc->fail_kind == UV_FAIL_UNKNOWN &&
        uint256_eq(txid, &sc->ext[1].txid) && vout == sc->ext[1].vout)
        return true;
    for (int i = 0; i < sc->n; i++) {
        if (sc->ext[i].vout == vout && uint256_eq(&sc->ext[i].txid, txid)) {
            out->found = true;
            out->value = sc->ext[i].value;
            return true;
        }
    }
    return true;
}

static bool exec_sql(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

/* Count created_outputs rows at `height` (lane-A1 prune subtest). */
static int co_rows_at(sqlite3 *db, int height)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM created_outputs WHERE height=?",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, height);
    int n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return n;
}

static bool seed_proof_validate(sqlite3 *db, const struct synth_chain_uv *sc,
                                int n, int upstream_fail_height)
{
    if (!exec_sql(db,
        "CREATE TABLE IF NOT EXISTS proof_validate_log ("
        "  height                  INTEGER PRIMARY KEY,"
        "  status                  TEXT    NOT NULL,"
        "  ok                      INTEGER NOT NULL,"
        "  sapling_spends_total    INTEGER NOT NULL,"
        "  sapling_outputs_total   INTEGER NOT NULL,"
        "  sprout_joinsplits_total INTEGER NOT NULL,"
        "  block_hash              BLOB,"
        "  first_failure_txid      BLOB,"
        "  first_failure_proof_type TEXT,"
        "  validated_at            INTEGER NOT NULL"
        ")"))
        return false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO proof_validate_log "
        "(height, status, ok, sapling_spends_total, sapling_outputs_total, "
        " sprout_joinsplits_total, block_hash, validated_at) "
        "VALUES (?, ?, ?, 0, 0, 0, ?, 1)",
        -1, &st, NULL) != SQLITE_OK)
        return false;
    for (int h = 0; h < n; h++) {
        int ok = (h == upstream_fail_height) ? 0 : 1;
        sqlite3_bind_int(st, 1, h);
        sqlite3_bind_text(st, 2, ok ? "verified" : "proof_invalid",
                          -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, ok);
        sqlite3_bind_blob(st, 4, sc->hashes[h].data, 32, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) {
            sqlite3_finalize(st);
            return false;
        }
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
    }
    sqlite3_finalize(st);

    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO stage_cursor(name, cursor, updated_at) "
        "VALUES('proof_validate', ?, 1)",
        -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, n);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

static bool set_proof_validate_hash(sqlite3 *db, int height,
                                    const struct uint256 *hash)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "UPDATE proof_validate_log SET block_hash=? WHERE height=?",
            -1, &st, NULL) != SQLITE_OK)
        return false;
    int bind_rc = hash ? sqlite3_bind_blob(st, 1, hash->data, 32,
                                           SQLITE_STATIC)
                       : sqlite3_bind_null(st, 1);
    bool ok = bind_rc == SQLITE_OK &&
              sqlite3_bind_int(st, 2, height) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    sqlite3_finalize(st);
    return ok;
}

/* Seed a script_validate_log verdict row hash-bound to `hash` (the table is
 * ensured by utxo_apply_stage_init, so seeding after uv_setup is valid). */
static bool seed_script_validate_row(sqlite3 *db, int height, int ok,
                                     const struct uint256 *hash)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO script_validate_log "
        "(height, status, ok, tx_count, input_count, validated_at, "
        " block_hash) VALUES (?, 'verified', ?, 1, 1, 1, ?)",
        -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, height);
    sqlite3_bind_int(st, 2, ok);
    sqlite3_bind_blob(st, 3, hash->data, 32, SQLITE_STATIC);
    bool done = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return done;
}

static bool seed_tip_finalize_anchor_row(sqlite3 *db, int height,
                                         const struct uint256 *hash)
{
    if (!exec_sql(db,
        "CREATE TABLE IF NOT EXISTS tip_finalize_log ("
        "  height           INTEGER PRIMARY KEY,"
        "  status           TEXT    NOT NULL,"
        "  ok               INTEGER NOT NULL,"
        "  work_delta_high  INTEGER NOT NULL,"
        "  work_delta_low   INTEGER NOT NULL,"
        "  utxo_size_after  INTEGER NOT NULL,"
        "  reorg_depth      INTEGER NOT NULL,"
        "  finalized_at     INTEGER NOT NULL,"
        "  tip_hash         BLOB"
        ")"))
        return false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO tip_finalize_log "
        "(height, status, ok, work_delta_high, work_delta_low, "
        " utxo_size_after, reorg_depth, finalized_at, tip_hash) "
        "VALUES (?, 'anchor', 1, 0, 0, -1, 0, 1, ?)",
        -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, height);
    sqlite3_bind_blob(st, 2, hash->data, 32, SQLITE_STATIC);
    bool done = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return done;
}

static bool uv_write_body_to_disk(struct synth_chain_uv *sc, int height)
{
    if (!sc || height < 0 || height >= sc->n)
        return false;
    char datadir[512];
    GetDataDir(true, datadir, sizeof(datadir));
    if (mkdir_p_uv(datadir) != 0)
        return false;
    char blocks_dir[640];
    snprintf(blocks_dir, sizeof(blocks_dir), "%s/blocks", datadir);
    if (mkdir_p_uv(blocks_dir) != 0)
        return false;

    const unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(&sc->bodies[height], &pos, datadir, msg_start))
        return false;
    sc->blocks[height].nFile = pos.nFile;
    sc->blocks[height].nDataPos = pos.nPos;
    return true;
}

static bool log_row_at(sqlite3 *db, int height, int *out_ok,
                       char *out_status, size_t status_size,
                       char *out_kind, size_t kind_size)
{
    *out_ok = -1;
    if (out_status && status_size) out_status[0] = 0;
    if (out_kind && kind_size) out_kind[0] = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT ok, status, first_failure_kind "
        "FROM utxo_apply_log WHERE height = ?",
        -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, height);
    bool found = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *out_ok = sqlite3_column_int(st, 0);
        const unsigned char *txt = sqlite3_column_text(st, 1);
        if (txt && out_status && status_size)
            snprintf(out_status, status_size, "%s", (const char *)txt);
        const unsigned char *kind = sqlite3_column_text(st, 2);
        if (kind && out_kind && kind_size)
            snprintf(out_kind, kind_size, "%s", (const char *)kind);
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

static int uv_setup(const char *tag, int n, enum uv_fail_kind fail_kind,
                    int upstream_fail_height, char *dir_out,
                    size_t dir_out_size, struct main_state *ms,
                    struct synth_chain_uv *sc)
{
    test_fmt_tmpdir(dir_out, dir_out_size, "utxo_apply", tag);
    mkdir_p_uv("./test-tmp");
    mkdir_p_uv(dir_out);
    SetDataDir(dir_out);
    if (!progress_store_open(dir_out)) return 1;
    /* address_index / txindex projection co-writers use the projection handle;
     * open it too so any projection tick in the harness has a store. The
     * created_outputs prune itself now runs on the kernel handle (A3 flip —
     * created_outputs lives in consensus.db). */
    if (!projection_store_open(dir_out)) return 1;

    memset(sc, 0, sizeof(*sc));
    sc->fail_kind = fail_kind;
    sc->upstream_fail_height = upstream_fail_height;
    main_state_init(ms);
    if (!synth_chain_uv_build(sc, n)) return 2;
    const struct chain_research_descriptor *profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (profile && chain_research_profile_current() == profile) {
        if (!uv_research_genesis(sc) || !exec_sql(progress_store_db(),
            "INSERT OR REPLACE INTO stage_cursor(name,cursor,updated_at) VALUES('utxo_apply',0,0)")) return 2;
    }
    active_chain_move_window_tip(&ms->chain_active, &sc->blocks[n - 1]);

    if (!seed_proof_validate(progress_store_db(), sc, n,
                             upstream_fail_height))
        return 3;
    if (!utxo_apply_stage_init(ms)) return 4;
    for (int h = 0; h < n; h++) {
        if (!seed_script_validate_row(progress_store_db(), h, 1,
                                      &sc->hashes[h]))
            return 5;
    }
    utxo_apply_stage_set_reader(fake_reader, sc);
    utxo_apply_stage_set_lookup(fake_lookup, sc);
    return 0;
}

static void uv_teardown(const char *dir, struct main_state *ms,
                        struct synth_chain_uv *sc)
{
    utxo_apply_stage_shutdown();
    main_state_free(ms);
    synth_chain_uv_free(sc);
    projection_store_close();
    progress_store_close();
    SetDataDir("");
    ClearDataDirCache();
    test_cleanup_tmpdir(dir);
}

/* ── Shielded-nullifier (C-3) helpers ──────────────────────────────────
 * Bodies are mutated AFTER uv_setup (the fake reader deep-copies them at
 * drain time, and the synthetic tx hashes / merkle wiring do not cover
 * shielded data, so post-build mutation is safe). */

static void uv_nf_bytes(uint8_t out[32], uint8_t a, uint8_t b)
{
    memset(out, 0, 32);
    out[0] = a;
    out[1] = b;
}

/* Attach `n` Sapling spends whose nullifiers are (tags[i], mark). */
static bool uv_add_sapling_spends(struct transaction *tx,
                                  const uint8_t *tags, size_t n,
                                  uint8_t mark)
{
    tx->v_shielded_spend =
        zcl_calloc(n, sizeof(struct spend_description), "uv_sap");
    if (!tx->v_shielded_spend) return false;
    tx->num_shielded_spend = n;
    struct incremental_merkle_tree empty;
    struct uint256 empty_root;
    sapling_tree_init(&empty);
    incremental_tree_root(&empty, &empty_root);
    for (size_t i = 0; i < n; i++) {
        /* Keep the synthetic proof fixture anchored to a protocol-defined
         * active root so this nullifier test reaches the predicate it owns. */
        tx->v_shielded_spend[i].anchor = empty_root;
        tx->v_shielded_spend[i].nullifier.data[0] = tags[i];
        tx->v_shielded_spend[i].nullifier.data[1] = mark;
    }
    return true;
}

/* Attach ONE JoinSplit (vpub_old = vpub_new = 0, money-neutral) whose two
 * Sprout nullifiers are (tag0, mark) and (tag1, mark). */
static bool uv_add_joinsplit_nfs(struct transaction *tx, uint8_t tag0,
                                 uint8_t tag1, uint8_t mark)
{
    tx->v_joinsplit =
        zcl_calloc(1, sizeof(struct js_description), "uv_js");
    if (!tx->v_joinsplit) return false;
    tx->num_joinsplit = 1;
    struct incremental_merkle_tree empty;
    sprout_tree_init(&empty);
    incremental_tree_root(&empty, &tx->v_joinsplit[0].anchor);
    tx->v_joinsplit[0].nullifiers[0].data[0] = tag0;
    tx->v_joinsplit[0].nullifiers[0].data[1] = mark;
    tx->v_joinsplit[0].nullifiers[1].data[0] = tag1;
    tx->v_joinsplit[0].nullifiers[1].data[1] = mark;
    return true;
}

/* Append a bare tx (no vin/vout — money-neutral shielded-data carrier) to a
 * built body, for the intra-block cross-tx duplicate case. The existing vtx
 * array is shallow-moved: inner pointers transfer; the old array is released
 * with plain free (no per-tx free), so nothing double-frees at block_free. */
static bool uv_append_bare_tx(struct block *b, int h)
{
    struct transaction *nv =
        zcl_calloc(b->num_vtx + 1, sizeof(*nv), "uv_tx3");
    if (!nv) return false;
    memcpy(nv, b->vtx, b->num_vtx * sizeof(*nv));
    free(b->vtx);
    b->vtx = nv;
    struct transaction *tx = &b->vtx[b->num_vtx];
    transaction_init(tx);
    synthetic_txid(&tx->hash, h, 3);
    b->num_vtx++;
    return true;
}

/* Build an opaque, structurally parseable Ironwood carrier with n actions.
 * The reducer under test consumes only action nullifiers; no proof validity is
 * claimed by this fixture or by its admission directly into the stage body. */
static bool uv_ironwood_original_view(struct v6_wire_view *original)
{
    return v6_core_parse(ironwood_anchor_a, sizeof ironwood_anchor_a,
                         original) == V6_WIRE_OK &&
        original->ironwood.count == 1 &&
        original->ironwood.actions.size == 820 &&
        original->ironwood.signatures.size == 64 &&
        original->ironwood.binding_signature.size == 64;
}

static uint8_t *uv_build_ironwood_wire(const struct v6_wire_view *original,
                                       const uint8_t *tags, size_t n,
                                       uint8_t mark, size_t *size_out)
{
    const uint8_t *base = ironwood_anchor_a;
    size_t prefix = (size_t)(original->ironwood.actions.data - base);
    size_t tail = (size_t)(original->ironwood.flags.data - base);
    size_t signatures = (size_t)(original->ironwood.signatures.data - base);
    size_t binding = (size_t)(original->ironwood.binding_signature.data - base);
    size_t action_size = original->ironwood.actions.size;
    size_t signature_size = original->ironwood.signatures.size;
    if (!prefix || base[prefix - 1] != 1 || tail <= prefix ||
        signatures < tail || binding < signatures ||
        n - 1 > (SIZE_MAX - sizeof ironwood_anchor_a) /
            (action_size + signature_size))
        return NULL;
    size_t size = sizeof ironwood_anchor_a +
        (n - 1) * (action_size + signature_size);
    uint8_t *wire = zcl_malloc(size, "uv_iw_wire");
    if (!wire)
        return NULL;
    memcpy(wire, base, prefix);
    wire[prefix - 1] = (uint8_t)n;
    for (size_t i = 0; i < n; i++) {
        size_t at = prefix + i * action_size;
        memcpy(wire + at, original->ironwood.actions.data, action_size);
        uv_nf_bytes(wire + at + 32, tags[i], mark);
    }
    size_t new_tail = prefix + n * action_size;
    size_t middle_size = signatures - tail;
    memcpy(wire + new_tail, base + tail, middle_size);
    size_t new_signatures = new_tail + middle_size;
    for (size_t i = 0; i < n; i++)
        memcpy(wire + new_signatures + i * signature_size,
               original->ironwood.signatures.data, signature_size);
    size_t new_binding = new_signatures + n * signature_size;
    memcpy(wire + new_binding, base + binding,
           original->ironwood.binding_signature.size);
    *size_out = size;
    return wire;
}

static bool uv_ironwood_wire_valid(const uint8_t *wire, size_t size,
                                   const uint8_t *tags, size_t n, uint8_t mark)
{
    struct v6_wire_view check;
    bool ok = v6_core_parse(wire, size, &check) == V6_WIRE_OK &&
        check.ironwood.count == n;
    for (size_t i = 0; ok && i < n; i++) {
        struct v6_action_view action;
        uint8_t expected[32];
        uv_nf_bytes(expected, tags[i], mark);
        ok = v6_core_bundle_action(&check.ironwood, i, &action) &&
            action.nullifier.size == sizeof expected &&
            memcmp(action.nullifier.data, expected, sizeof expected) == 0;
    }
    return ok;
}

static bool uv_add_ironwood_actions(struct transaction *tx,
                                    const uint8_t *tags, size_t n,
                                    uint8_t mark)
{
    if (!tx || !tags || n == 0 || n >= 253)
        return false;
    struct v6_wire_view original;
    if (!uv_ironwood_original_view(&original))
        return false;
    size_t size = 0;
    uint8_t *wire = uv_build_ironwood_wire(&original, tags, n, mark, &size);
    if (!wire)
        return false;
    bool ok = uv_ironwood_wire_valid(wire, size, tags, n, mark);
    if (ok) {
        tx->overwintered = true;
        tx->version = IRONWOOD_TX_VERSION;
        tx->version_group_id = IRONWOOD_VERSION_GROUP_ID;
        ok = transaction_v6_store_wire(tx, wire, size, size);
    }
    free(wire);
    return ok;
}

static bool uv_add_malformed_ironwood(struct transaction *tx)
{
    uint8_t wire[sizeof ironwood_anchor_a - 1];
    memcpy(wire, ironwood_anchor_a, sizeof wire);
    tx->overwintered = true;
    tx->version = IRONWOOD_TX_VERSION;
    tx->version_group_id = IRONWOOD_VERSION_GROUP_ID;
    return transaction_v6_store_wire(tx, wire, sizeof wire, sizeof wire);
}

/* Add one v6 Sapling spend alongside one Ironwood action. Proof bytes remain
 * zero: this exercises nullifier accounting below proof validation, not
 * transaction admission. */
enum { UV_V6_SPEND = 96, UV_V6_PROOF = 192, UV_V6_SIGNATURE = 64 };

static bool uv_mixed_v6_original_view(struct v6_wire_view *original)
{
    return v6_core_parse(ironwood_anchor_a, sizeof ironwood_anchor_a,
                         original) == V6_WIRE_OK &&
        !original->sapling_spends.count && !original->sapling_outputs.count &&
        !original->orchard.count && original->ironwood.count == 1 &&
        original->sapling_tail.size == 0 &&
        original->sapling_spends.wire.data && original->sapling_tail.data;
}

static uint8_t *uv_build_mixed_v6_wire(const struct v6_wire_view *original,
                                       uint8_t sapling_tag, uint8_t mark,
                                       size_t *size_out)
{
    const uint8_t *base = ironwood_anchor_a;
    size_t spends = (size_t)(original->sapling_spends.wire.data - base);
    size_t tail = (size_t)(original->sapling_tail.data - base);
    size_t tail_size = 8 + 32 + UV_V6_PROOF + UV_V6_SIGNATURE +
        UV_V6_SIGNATURE;
    if (!spends || base[spends - 1] != 0 || tail < spends ||
        tail > sizeof ironwood_anchor_a ||
        tail_size > SIZE_MAX - sizeof ironwood_anchor_a - UV_V6_SPEND)
        return NULL;
    size_t size = sizeof ironwood_anchor_a + UV_V6_SPEND + tail_size;
    uint8_t *wire = zcl_calloc(size, 1, "uv_v6_mixed");
    if (!wire)
        return NULL;
    memcpy(wire, base, spends);
    wire[spends - 1] = 1;
    struct incremental_merkle_tree empty;
    struct uint256 empty_root;
    sapling_tree_init(&empty);
    incremental_tree_root(&empty, &empty_root);
    uv_nf_bytes(wire + spends + 32, sapling_tag, mark);
    memcpy(wire + spends + UV_V6_SPEND, base + spends, tail - spends);
    size_t new_tail = tail + UV_V6_SPEND;
    memcpy(wire + new_tail + 8, empty_root.data, 32);
    memcpy(wire + new_tail + tail_size, base + tail,
           sizeof ironwood_anchor_a - tail);
    *size_out = size;
    return wire;
}

static bool uv_mixed_v6_wire_valid(const uint8_t *wire, size_t size,
                                   struct v6_wire_view *check)
{
    return v6_core_parse(wire, size, check) == V6_WIRE_OK &&
        check->sapling_spends.count == 1 &&
        check->sapling_spends.wire.size == UV_V6_SPEND &&
        !check->orchard.count && check->ironwood.count == 1 &&
        check->sapling_spends.wire.data;
}

static bool uv_add_mixed_v6_sapling(struct transaction *tx,
                                             uint8_t sapling_tag,
                                             uint8_t ironwood_tag,
                                             uint8_t mark)
{
    struct v6_wire_view original;
    if (!uv_mixed_v6_original_view(&original))
        return false;
    size_t size = 0;
    uint8_t *wire = uv_build_mixed_v6_wire(&original, sapling_tag, mark, &size);
    if (!wire)
        return false;
    struct v6_wire_view check;
    bool ok = uv_mixed_v6_wire_valid(wire, size, &check);
    struct v6_action_view action;
    ok = ok && v6_core_bundle_action(&check.ironwood, 0, &action);
    if (ok) {
        uv_nf_bytes((uint8_t *)action.nullifier.data, ironwood_tag, mark);
        struct byte_stream stream;
        stream_init_from_data(&stream, wire, size);
        ok = transaction_v6_decode_prefix(tx, &stream, size) &&
            !stream_remaining(&stream);
    }
    free(wire);
    return ok;
}

/* COUNT(*) of nullifier rows revealed at `height`. -1 on error. */
static int64_t uv_nf_rows_at(sqlite3 *db, int height)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM nullifiers WHERE height = ?",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, height);
    int64_t n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

static int64_t uv_table_rows_at(sqlite3 *db, const char *table, int height)
{
    char sql[128];
    snprintf(sql, sizeof(sql),
             "SELECT COUNT(*) FROM %s WHERE height = ?", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, height);
    int64_t n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

/* COUNT(*) of canonical coin rows created at `height`. -1 on error. */
static int64_t uv_coin_rows_at(sqlite3 *db, int height)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM coins WHERE height = ?",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, height);
    int64_t n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

/* True iff the utxo_apply.apply_failed blocker reason contains `needle`
 * (block_apply_failure embeds "status=... kind=..." in the reason). */
static bool uv_blocker_reason_has(const char *needle)
{
    struct blocker_snapshot snaps[16];
    int n = blocker_snapshot_all(snaps, 16);
    for (int i = 0; i < n; i++)
        if (strcmp(snaps[i].id, "utxo_apply.apply_failed") == 0 &&
            strstr(snaps[i].reason, needle) != NULL)
            return true;
    return false;
}

static bool uv_blocker_fire_count(const char *id, uint32_t *count_out)
{
    struct blocker_snapshot snaps[16];
    int n = blocker_snapshot_all(snaps, 16);
    for (int i = 0; i < n; i++) {
        if (strcmp(snaps[i].id, id) == 0) {
            if (count_out) *count_out = snaps[i].fire_count;
            return true;
        }
    }
    return false;
}

static bool uv_meta_is(sqlite3 *db, const char *key, const char *want)
{
    char buf[24] = {0};
    size_t len = 0;
    bool found = false;
    size_t want_len = strlen(want);
    return progress_meta_get(db, key, buf, sizeof(buf), &len, &found) &&
           found && len == want_len && memcmp(buf, want, want_len) == 0;
}

/* True iff the utxo_apply dump_state JSON contains `needle` — the counter
 * surface for statuses without a public accessor (mirrors native dumpstate). */
static bool uv_dump_has(const char *needle)
{
    struct json_value v;
    json_init(&v);
    bool ok = utxo_apply_dump_state_json(&v, NULL);
    char buf[2048];
    size_t n = json_write(&v, buf, sizeof(buf));
    json_free(&v);
    return ok && n > 0 && n < sizeof(buf) && strstr(buf, needle) != NULL;
}

static void run_fail_case(int *failures_out, enum uv_fail_kind kind,
                          const char *expected_status,
                          uint64_t (*counter)(void))
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("failure: setup",
             uv_setup(expected_status, 3, kind, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    UV_CHECK("failure: drains until failed height", utxo_apply_stage_drain(100) == 1);
    UV_CHECK("failure: counter == 1", counter() == 1);
    int ok = -1; char status[32]; char kindbuf[32];
    bool found = log_row_at(progress_store_db(), 1, &ok, status, sizeof(status),
                            kindbuf, sizeof(kindbuf));
    UV_CHECK("failure: h=1 row rolled back", !found && ok == -1);
    UV_CHECK("failure: cursor held at h=1", utxo_apply_stage_cursor() == 1);
    UV_CHECK("failure: typed blocker recorded",
             blocker_exists("utxo_apply.apply_failed"));
    /* A block that FAILED utxo_apply must never report success: this is what
     * keeps reducer_pending_body_is_accepted from accepting a stateful-invalid
     * block. The failed verdict blocks and rolls back its scratch row, so no
     * ok=0 row can masquerade as an applied height. */
    UV_CHECK("failure: succeeded_at(1) false (no committed row)",
             !utxo_apply_stage_succeeded_at(1));
    /* CS-F4: the blocked height recomputes every tick (retry semantics), but
     * the per-status total counts BLOCKS — a retry tick of the unchanged
     * (height,status) pair must not inflate it. */
    UV_CHECK("failure: retry tick stays BLOCKED",
             utxo_apply_stage_step_once() == JOB_BLOCKED);
    UV_CHECK("failure: counter still 1 after retry tick", counter() == 1);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    *failures_out += failures;
}

/* ── Inverse-delta ordering / framing (P0: intra-block create-then-spend) ──
 * Drives utxo_apply_emit_inverse_delta against delta rows laid out exactly as
 * the forward writer records them (utxo_apply_delta.c serialize_spent /
 * serialize_added): an output created AND spent in one block sits in BOTH
 * blobs. */
bool utxo_apply_log_insert(sqlite3 *db, int height, const char *status,
                           bool ok, size_t spent_count, size_t added_count,
                           int64_t total_value_delta, const char *failure_kind,
                           const uint8_t failure_detail[36]);
bool reducer_frontier_replay_inverse_delta_range_checked(sqlite3 *db,
                                                         int first_h,
                                                         int cursor);

struct ib_buf { uint8_t d[512]; size_t n; };

static void ib_u32(struct ib_buf *b, uint32_t v)
{
    for (int i = 0; i < 4; i++) b->d[b->n++] = (uint8_t)(v >> (8 * i));
}

static void ib_added(struct ib_buf *b, uint8_t id, uint32_t vout)
{
    memset(b->d + b->n, id, 32); b->n += 32;
    ib_u32(b, vout);
}

static void ib_spent(struct ib_buf *b, uint8_t id, uint32_t vout, int64_t value,
                     uint32_t height, bool cb, const uint8_t *script,
                     uint32_t slen)
{
    ib_added(b, id, vout);
    for (int i = 0; i < 8; i++) b->d[b->n++] = (uint8_t)((uint64_t)value >> (8 * i));
    ib_u32(b, height);
    b->d[b->n++] = cb ? 1 : 0;
    ib_u32(b, slen);
    if (slen) { memcpy(b->d + b->n, script, slen); b->n += slen; }
}

static bool ib_put_delta(sqlite3 *db, int h, const struct ib_buf *sp,
                         const struct ib_buf *ad)
{
    static const uint8_t bh[32] = { 0xBB };
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT OR REPLACE INTO utxo_apply_delta"
            "(height,branch_hash,spent_blob,added_blob) VALUES(?,?,?,?)",
            -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_int(st, 1, h);
    sqlite3_bind_blob(st, 2, bh, 32, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, sp->d, (int)sp->n, SQLITE_STATIC);
    sqlite3_bind_blob(st, 4, ad->d, (int)ad->n, SQLITE_STATIC);
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

/* Full coin-set image: every column of every row in key order. */
static void ib_snap(sqlite3 *db, char *out, size_t cap)
{
    out[0] = '\0';
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT hex(txid),vout,value,height,is_coinbase,hex(script) "
            "FROM coins ORDER BY txid,vout", -1, &st, NULL) != SQLITE_OK) {
        snprintf(out, cap, "PREPARE-FAILED");
        return;
    }
    size_t n = 0;
    while (sqlite3_step(st) == SQLITE_ROW && n + 200 < cap) {  // raw-sql-ok:progress-kv-kernel-store
        n += (size_t)snprintf(out + n, cap - n, "%s:%d:%lld:%d:%d:%s;",
            (const char *)sqlite3_column_text(st, 0), sqlite3_column_int(st, 1),
            (long long)sqlite3_column_int64(st, 2), sqlite3_column_int(st, 3),
            sqlite3_column_int(st, 4), (const char *)sqlite3_column_text(st, 5));
    }
    sqlite3_finalize(st);
}

static bool ib_add(sqlite3 *db, uint8_t id, uint32_t vout, int64_t v, int h,
                   bool cb, const uint8_t *s, size_t sl)
{
    uint8_t t[32]; memset(t, id, 32);
    return coins_kv_add(db, t, vout, v, h, cb, s, sl);
}

static bool ib_has(sqlite3 *db, uint8_t id, uint32_t vout)
{
    uint8_t t[32]; memset(t, id, 32);
    return coins_kv_exists(db, t, vout);
}

/* p's restored payload must match the pre-image bit for bit. */
static bool ib_p_exact(sqlite3 *db)
{
    static const uint8_t sp[5] = { 0x76, 0xA9, 0x14, 0x01, 0x88 };
    uint8_t t[32]; memset(t, 0x11, 32);
    int64_t v = 0; uint8_t sc[16]; size_t sl = 0; int32_t h = 0; bool cb = false;
    return coins_kv_get_prevout(db, t, 0, &v, sc, sizeof(sc), &sl, &h, &cb) &&
           v == 5000 && h == 3 && cb && sl == 5 && memcmp(sc, sp, 5) == 0;
}

static const uint8_t s_p[5] = { 0x76, 0xA9, 0x14, 0x01, 0x88 };
static const uint8_t s_x[3] = { 0x51, 0x52, 0x53 };
static const uint8_t s_u[2] = { 0xAC, 0xAD };
static const uint8_t s_q[1] = { 0x6A };
/* Spendable (not OP_RETURN) script for the real-forward coinbase output. */
static const uint8_t s_b[2] = { 0x51, 0xAC };

/* Witness: block H. Pre-block set {u,p}; T1 spends p creates x; T2 spends x
 * creates y; coinbase creates b. Forward result {u,y,b}. */
static int inverse_order_witness(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    const int H = 50;
    UV_CHECK("inverse order: prestate seeded",
             ib_add(db, 0x55, 0, 77, 1, false, s_u, 2) &&
             ib_add(db, 0x11, 0, 5000, 3, true, s_p, 5));
    ib_snap(db, before, sizeof(before));
    {
        uint8_t tp[32]; memset(tp, 0x11, 32);
        UV_CHECK("inverse order: forward effect applied",
                 coins_kv_spend(db, tp, 0) &&
                 ib_add(db, 0x33, 1, 3000, H, false, NULL, 0) &&
                 ib_add(db, 0x44, 0, 625, H, true, s_q, 1));
    }
    struct ib_buf sp = {0}, ad = {0};
    ib_spent(&sp, 0x11, 0, 5000, 3, true, s_p, 5);
    ib_spent(&sp, 0x22, 0, 4000, H, false, s_x, 3);   /* x: intra-block */
    ib_added(&ad, 0x22, 0); ib_added(&ad, 0x33, 1); ib_added(&ad, 0x44, 0);
    UV_CHECK("inverse order: delta row persisted", ib_put_delta(db, H, &sp, &ad));
    UV_CHECK("inverse order: witness inverse ok",
             exec_sql(db, "BEGIN IMMEDIATE") &&
             utxo_apply_emit_inverse_delta(db, H) && exec_sql(db, "COMMIT"));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("inverse order: witness set == prestate exactly (full payloads)",
             strcmp(before, after) == 0);
    UV_CHECK("inverse order: p restored with value/height/coinbase/script",
             ib_p_exact(db));
    UV_CHECK("inverse order: x,y,b absent",
             !ib_has(db, 0x22, 0) && !ib_has(db, 0x33, 1) &&
             !ib_has(db, 0x44, 0));
    return failures;
}

/* Plain block H2: forward spent q, created r. */
static int inverse_order_plain(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    const int H2 = 51;
    uint8_t tq[32]; memset(tq, 0x66, 32);
    UV_CHECK("inverse order: plain seeded",
             ib_add(db, 0x66, 2, 900, 9, false, s_x, 3));
    ib_snap(db, before, sizeof(before));
    UV_CHECK("inverse order: plain forward effect",
             coins_kv_spend(db, tq, 2) &&
             ib_add(db, 0x77, 0, 899, H2, false, NULL, 0));
    struct ib_buf sp2 = {0}, ad2 = {0};
    ib_spent(&sp2, 0x66, 2, 900, 9, false, s_x, 3);
    ib_added(&ad2, 0x77, 0);
    UV_CHECK("inverse order: plain delta persisted",
             ib_put_delta(db, H2, &sp2, &ad2));
    UV_CHECK("inverse order: plain inverts exactly",
             utxo_apply_emit_inverse_delta(db, H2));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("inverse order: plain set == prestate", strcmp(before, after) == 0);
    return failures;
}

/* Atomicity: two heights in one txn, the second blob malformed. The rollback
 * must leave the set equal to the state before both inverses. */
static int inverse_order_atomic(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    const int H2 = 51, H3 = 52, H4 = 53;
    uint8_t tq[32]; memset(tq, 0x66, 32);
    struct ib_buf sp2 = {0}, ad2 = {0};
    ib_spent(&sp2, 0x66, 2, 900, 9, false, s_x, 3);
    ib_added(&ad2, 0x77, 0);
    UV_CHECK("inverse order: atomic seeded",
             coins_kv_spend(db, tq, 2) &&
             ib_add(db, 0x77, 0, 899, H2, false, NULL, 0));
    ib_snap(db, before, sizeof(before));
    struct ib_buf bad = ad2;
    memset(bad.d + bad.n, 0xEE, 5); bad.n += 5;   /* trailing fragment */
    UV_CHECK("inverse order: atomic deltas persisted",
             ib_put_delta(db, H3, &sp2, &ad2) && ib_put_delta(db, H4, &sp2, &bad));
    UV_CHECK("inverse order: atomic txn begins", exec_sql(db, "BEGIN IMMEDIATE"));
    bool first = utxo_apply_emit_inverse_delta(db, H3);
    bool second = utxo_apply_emit_inverse_delta(db, H4);
    UV_CHECK("inverse order: first inverse ok, malformed second false",
             first && !second);
    UV_CHECK("inverse order: rollback succeeds", exec_sql(db, "ROLLBACK"));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("inverse order: rollback restores pre-both-inverses set",
             strcmp(before, after) == 0);
    UV_CHECK("inverse order: trailing fragment alone is false",
             !utxo_apply_emit_inverse_delta(db, H4));
    struct ib_buf trunc = sp2; trunc.n -= 2;   /* truncated spent entry */
    UV_CHECK("inverse order: truncated spent persisted",
             ib_put_delta(db, H4, &trunc, &ad2));
    UV_CHECK("inverse order: truncated spent blob is false",
             !utxo_apply_emit_inverse_delta(db, H4));
    return failures;
}

static int inverse_order_edges(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    /* No delta row AND no log row -> refused (lost history), no mutation. A
     * failure row (ok=0) with no delta is the only benign absence; see
     * inverse_order_missing_delta_log. */
    ib_snap(db, before, sizeof(before));
    UV_CHECK("inverse order: absent delta and log row returns false",
             !utxo_apply_emit_inverse_delta(db, 9999));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("inverse order: absent row mutates nothing", strcmp(before, after) == 0);
    /* SQL error: prepare failure (table missing) is false, not "no row". A
     * step-time SQL error is not cheaply injectable without a fault VFS. */
    UV_CHECK("inverse order: sql prepare error is false",
             exec_sql(db, "ALTER TABLE utxo_apply_delta RENAME TO ib_hidden") &&
             !utxo_apply_emit_inverse_delta(db, 50) &&
             exec_sql(db, "ALTER TABLE ib_hidden RENAME TO utxo_apply_delta"));
    return failures;
}

/* Caller compatibility: reducer_frontier replay's own row check. */
static int inverse_order_caller(sqlite3 *db)
{
    int failures = 0;
    struct ib_buf e = {0};
    UV_CHECK("inverse order: caller log rows seeded",
             utxo_apply_log_insert(db, 60, "ok", true, 0, 0, 0, NULL, NULL) &&
             utxo_apply_log_insert(db, 61, "failed", false, 0, 0, 0, "x", NULL) &&
             utxo_apply_log_insert(db, 62, "failed", false, 0, 0, 0, "x", NULL));
    UV_CHECK("inverse order: caller ok=1 with absent delta refused",
             !reducer_frontier_replay_inverse_delta_range_checked(db, 60, 61));
    UV_CHECK("inverse order: caller ok=0 with absent delta allowed (empty inverse)",
             reducer_frontier_replay_inverse_delta_range_checked(db, 61, 62));
    UV_CHECK("inverse order: caller ok=0 with present delta refused",
             ib_put_delta(db, 62, &e, &e) &&
             !reducer_frontier_replay_inverse_delta_range_checked(db, 62, 63));
    UV_CHECK("inverse order: caller ok=1 with present delta inverts",
             ib_put_delta(db, 60, &e, &e) &&
             reducer_frontier_replay_inverse_delta_range_checked(db, 60, 61));
    return failures;
}

/* Truncated spent blob at each parser boundary of a 53-byte entry (script_len
 * 0). Each cut must return exactly false. The coin table must be unchanged
 * before ROLLBACK (no partial re-add was made) and after it. */
static void tsp_label(char *out, size_t cap, size_t cut, const char *what)
{
    snprintf(out, cap, "trunc spent L=%zu: %s", cut, what);
}

static int inverse_order_trunc_spent(sqlite3 *db)
{
    int failures = 0;
    static const size_t cuts[5] = { 36, 44, 48, 49, 52 };
    const int H = 70;
    struct ib_buf whole = {0};
    ib_spent(&whole, 0x22, 0, 4000, 50, false, NULL, 0);
    UV_CHECK("trunc spent: whole entry is 53 bytes", whole.n == 53);
    for (size_t i = 0; i < 5; i++) {
        char lbl[160], before[4096], inside[4096], after[4096];
        struct ib_buf sp = whole, ad = {0};
        sp.n = cuts[i];
        tsp_label(lbl, sizeof(lbl), cuts[i], "delta persisted");
        UV_CHECK(lbl, ib_put_delta(db, H, &sp, &ad));
        ib_snap(db, before, sizeof(before));
        tsp_label(lbl, sizeof(lbl), cuts[i], "BEGIN");
        UV_CHECK(lbl, exec_sql(db, "BEGIN IMMEDIATE"));
        bool r = utxo_apply_emit_inverse_delta(db, H);
        tsp_label(lbl, sizeof(lbl), cuts[i], "inverse returns exactly false");
        UV_CHECK(lbl, r == false);
        ib_snap(db, inside, sizeof(inside));
        tsp_label(lbl, sizeof(lbl), cuts[i], "table unchanged before ROLLBACK");
        UV_CHECK(lbl, strcmp(before, inside) == 0);
        tsp_label(lbl, sizeof(lbl), cuts[i], "ROLLBACK");
        UV_CHECK(lbl, exec_sql(db, "ROLLBACK"));
        ib_snap(db, after, sizeof(after));
        tsp_label(lbl, sizeof(lbl), cuts[i], "table unchanged after ROLLBACK");
        UV_CHECK(lbl, strcmp(before, after) == 0);
    }
    return failures;
}

/* Valid entry restoring q, then the first 44 bytes of a second entry. The
 * inverse must return exactly false; ROLLBACK must restore every column,
 * including q being absent again. */
static int inverse_order_trunc_prefix(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    const int H = 71;
    UV_CHECK("trunc prefix: q absent before", !ib_has(db, 0x88, 0));
    struct ib_buf sp = {0}, ad = {0};
    ib_spent(&sp, 0x88, 0, 1234, 9, false, s_q, 1);      /* complete, 54 bytes */
    size_t mark = sp.n;
    ib_spent(&sp, 0xA1, 0, 555, 9, false, NULL, 0);      /* second entry */
    sp.n = mark + 44;                                    /* cut after value */
    UV_CHECK("trunc prefix: delta persisted", ib_put_delta(db, H, &sp, &ad));
    ib_snap(db, before, sizeof(before));
    UV_CHECK("trunc prefix: BEGIN", exec_sql(db, "BEGIN IMMEDIATE"));
    bool r = utxo_apply_emit_inverse_delta(db, H);
    UV_CHECK("trunc prefix: inverse returns exactly false", r == false);
    UV_CHECK("trunc prefix: ROLLBACK", exec_sql(db, "ROLLBACK"));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("trunc prefix: table equals pre-BEGIN state exactly",
             strcmp(before, after) == 0);
    UV_CHECK("trunc prefix: q absent after ROLLBACK", !ib_has(db, 0x88, 0));
    return failures;
}

/* Valid spent re-add of q, then added_blob = one valid 36-byte key (a coin
 * that exists) + 20 trailing bytes. The inverse must return exactly false;
 * ROLLBACK must restore every column (the spent key back, q absent again). */
static int inverse_order_trunc_added(sqlite3 *db)
{
    int failures = 0;
    char before[4096], after[4096];
    const int H = 72;
    UV_CHECK("trunc added: key 0x99 seeded", ib_add(db, 0x99, 0, 321, 9, false, s_u, 2));
    UV_CHECK("trunc added: q absent before", !ib_has(db, 0x88, 0));
    struct ib_buf sp = {0}, ad = {0};
    ib_spent(&sp, 0x88, 0, 1234, 9, false, s_q, 1);
    ib_added(&ad, 0x99, 0);
    memset(ad.d + ad.n, 0xEE, 20); ad.n += 20;           /* trailing fragment */
    UV_CHECK("trunc added: delta persisted", ib_put_delta(db, H, &sp, &ad));
    ib_snap(db, before, sizeof(before));
    UV_CHECK("trunc added: BEGIN", exec_sql(db, "BEGIN IMMEDIATE"));
    bool r = utxo_apply_emit_inverse_delta(db, H);
    UV_CHECK("trunc added: inverse returns exactly false", r == false);
    UV_CHECK("trunc added: ROLLBACK", exec_sql(db, "ROLLBACK"));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("trunc added: table equals pre-BEGIN state exactly",
             strcmp(before, after) == 0);
    UV_CHECK("trunc added: q absent after ROLLBACK", !ib_has(db, 0x88, 0));
    UV_CHECK("trunc added: key 0x99 still present after ROLLBACK",
             ib_has(db, 0x99, 0));
    return failures;
}

/* Real forward witness. Block H is applied by the actual stage writer
 * (utxo_apply_stage_step_once -> compute_block_delta, apply_coins_kv,
 * utxo_apply_delta_persist) over a same-block chain: the coinbase creates b,
 * T1 spends p and creates x, T2 spends x and creates y. Every txid is the real
 * transaction_compute_hash of its transaction, and T2 spends T1's real hash. */
static int ifw_rows(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int n = -1;
    if (sqlite3_prepare_v2(db, "SELECT count(*) FROM coins", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return n;
}

/* One single-in single-out transaction with its REAL hash. A null `prev`
 * makes it a coinbase. */
static bool ifw_tx(struct transaction *tx, const struct uint256 *prev,
                   int64_t value, const uint8_t *script, uint32_t slen)
{
    if (!transaction_alloc(tx, 1, 1)) return false;
    if (prev) {
        tx->vin[0].prevout.hash = *prev;
        tx->vin[0].prevout.n = 0;
    } else {
        outpoint_set_null(&tx->vin[0].prevout);
    }
    tx->vout[0].value = value;
    script_set(&tx->vout[0].script_pub_key, script, slen);
    transaction_compute_hash(tx);
    return true;
}

/* Replace synthetic body H with coinbase(b), T1(p -> x), T2(x -> y), then
 * re-bind merkle root, block hash and the upstream verdict rows to it. */
static bool ifw_rebuild_body(struct synth_chain_uv *sc, sqlite3 *db, int H)
{
    struct block *b = &sc->bodies[H];
    for (size_t i = 0; i < b->num_vtx; i++) transaction_free(&b->vtx[i]);
    free(b->vtx);
    b->vtx = NULL;
    b->num_vtx = 0;
    struct transaction *v = zcl_calloc(3, sizeof(*v), "ifw_vtx");
    if (!v) return false;
    for (size_t i = 0; i < 3; i++) transaction_init(&v[i]);
    b->vtx = v;
    b->num_vtx = 3;
    uint8_t p_id[32];
    memset(p_id, 0x11, 32);
    struct uint256 p_tx;
    memcpy(p_tx.data, p_id, 32);
    if (!ifw_tx(&v[0], NULL, 625, s_b, 2) ||
        !ifw_tx(&v[1], &p_tx, 4000, s_x, 3) ||
        !ifw_tx(&v[2], &v[1].hash, 3000, s_u, 2))
        return false;
    struct uint256 txids[3] = { v[0].hash, v[1].hash, v[2].hash };
    b->header.hashMerkleRoot = compute_merkle_root(txids, 3);
    block_header_get_hash(&b->header, &sc->hashes[H]);
    tbi_ext(&sc->blocks[H])->hashMerkleRoot = b->header.hashMerkleRoot;
    return seed_proof_validate(db, sc, sc->n, -1) &&
           seed_script_validate_row(db, H, 1, &sc->hashes[H]);
}

/* Live coin set before block H is exactly {p}: non-coinbase, 5000, height 3. */
static bool ifw_seed_p(sqlite3 *db)
{
    return exec_sql(db, "DELETE FROM coins") &&
           ib_add(db, 0x11, 0, 5000, 3, false, s_p, 5) && ifw_rows(db) == 1;
}

static bool ifw_has(sqlite3 *db, const struct uint256 *txid)
{
    return coins_kv_exists(db, txid->data, 0);
}

/* After the stage applied H: log row ok=1 and the coin table is exactly {y,b}. */
static int ifw_check_forward(sqlite3 *db, const struct synth_chain_uv *sc, int H)
{
    int failures = 0, ok = -1;
    const struct transaction *v = sc->bodies[H].vtx;
    log_row_at(db, H, &ok, NULL, 0, NULL, 0);
    UV_CHECK("forward witness: stage log row ok=1", ok == 1);
    UV_CHECK("forward witness: forward post-state is exactly {y,b}",
             ifw_rows(db) == 2 && ifw_has(db, &v[2].hash) &&
             ifw_has(db, &v[0].hash) && !ifw_has(db, &v[1].hash) &&
             !ib_has(db, 0x11, 0));
    return failures;
}

/* Prestate is exactly {p}. Block H is applied by the real stage writer; the
 * inverse of the persisted delta must restore it exactly, on every column. */
static int inverse_order_forward_witness(void)
{
    int failures = 0;
    char dir[256], before[4096], after[4096];
    struct main_state ms; struct synth_chain_uv sc;
    const int H = 4;
    UV_CHECK("forward witness: setup",
             uv_setup("inverse_order_fwd", H + 1, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    if (!db) return failures + 1;
    UV_CHECK("forward witness: same-block chain built, real txids",
             ifw_rebuild_body(&sc, db, H));
    UV_CHECK("forward witness: blocks below H applied",
             utxo_apply_stage_drain(H) == H);
    UV_CHECK("forward witness: prestate is exactly {p}", ifw_seed_p(db));
    ib_snap(db, before, sizeof(before));
    utxo_apply_stage_set_lookup(utxo_apply_stage_lookup_live, NULL);
    UV_CHECK("forward witness: stage applies block H",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    failures += ifw_check_forward(db, &sc, H);
    UV_CHECK("forward witness: inverse returns exactly true",
             exec_sql(db, "BEGIN IMMEDIATE") &&
             utxo_apply_emit_inverse_delta(db, H) == true &&
             exec_sql(db, "COMMIT"));
    ib_snap(db, after, sizeof(after));
    UV_CHECK("forward witness: inverse restores exactly {p}, every column",
             strcmp(before, after) == 0);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

/* Full image of the unwind-relevant state: coins, apply log, deltas, the
 * persisted cursor and the coins applied-height frontier. */
static void mld_snap(sqlite3 *db, char *out, size_t cap)
{
    char coins[4096];
    ib_snap(db, coins, sizeof(coins));
    char rows[4096] = "";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT (SELECT coalesce(group_concat(height||':'||ok||':'||status"
            "||':'||spent_count||':'||added_count||':'||total_value_delta,';'),'') "
            "FROM (SELECT * FROM utxo_apply_log ORDER BY height)),"
            "(SELECT coalesce(group_concat(height||':'||hex(branch_hash)||':'"
            "||hex(spent_blob)||':'||hex(added_blob),';'),'') "
            "FROM (SELECT * FROM utxo_apply_delta ORDER BY height))",
            -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        snprintf(rows, sizeof(rows), "%s|%s",
                 (const char *)sqlite3_column_text(st, 0),
                 (const char *)sqlite3_column_text(st, 1));
    }
    sqlite3_finalize(st);
    int32_t fr = -1; bool fnd = false;
    (void)coins_kv_get_applied_height(db, &fr, &fnd);
    snprintf(out, cap, "%s#%s#cur=%llu#fr=%d/%d", coins, rows,
             (unsigned long long)stage_cursor_persisted(db, "utxo_apply", "mld"),
             (int)fr, (int)fnd);
}

static job_result_t mld_noop_step(struct stage_step_ctx *c)
{
    (void)c;
    return JOB_IDLE;
}

/* Missing delta below the top of an unwound range: the real unwind loop must
 * refuse and roll back everything (the inverses already applied above it, the
 * row deletes and the cursor/frontier rewind). Block 4 is retracted from the
 * active window to genesis (operator-invalidate shape), so heights 3..1 unwind
 * and height 2's delta (a lower, non-top height) has been deleted. */
/* ok_sql NULL keeps the original case (height 2 log ok=1, delta deleted). A
 * non-NULL ok_sql runs after the delta delete and rewrites height 2's log ok by
 * direct SQL, so the unwind must refuse a non-INTEGER-0 ok. */
static int inverse_order_missing_lower_delta_v(const char *label,
                                               const char *setup_name,
                                               const char *ok_sql)
{
    int failures = 0;
    char chk[192];
    char dir[256], before[16384], after[16384];
    struct main_state ms; struct synth_chain_uv sc;
    const int N = 4;
    snprintf(chk, sizeof(chk), "%s: setup", label);
    UV_CHECK(chk,
             uv_setup(setup_name, N, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    if (!db) return failures + 1;
    snprintf(chk, sizeof(chk), "%s: chain applied through the real stage", label);
    UV_CHECK(chk, utxo_apply_stage_drain(100) == N);
    int ok2 = -1;
    snprintf(chk, sizeof(chk), "%s: height 2 log ok=1 and delta row present", label);
    UV_CHECK(chk, log_row_at(db, 2, &ok2, NULL, 0, NULL, 0) && ok2 == 1 &&
             exec_sql(db, "DELETE FROM utxo_apply_delta WHERE height = 2"));
    snprintf(chk, sizeof(chk), "%s: delta row for height 2 gone, log kept", label);
    UV_CHECK(chk, log_row_at(db, 2, &ok2, NULL, 0, NULL, 0) && ok2 == 1 &&
             sqlite3_changes(db) == 1);
    if (ok_sql) {
        snprintf(chk, sizeof(chk), "%s: height 2 log ok rewritten by SQL", label);
        UV_CHECK(chk, exec_sql(db, ok_sql));
    }
    snprintf(chk, sizeof(chk), "%s: old tip hash-addressable and FAILED", label);
    UV_CHECK(chk, test_block_map_insert(&ms.map_block_index, sc.blocks[N - 1].phashBlock,
                                   &sc.blocks[N - 1]));
    sc.blocks[N - 1].nStatus |= BLOCK_FAILED_VALID;
    snprintf(chk, sizeof(chk), "%s: retract active window to genesis", label);
    UV_CHECK(chk, active_chain_move_window_tip(&ms.chain_active, &sc.blocks[0]));
    mld_snap(db, before, sizeof(before));
    stage_t *probe = stage_create("utxo_apply", mld_noop_step, NULL);
    snprintf(chk, sizeof(chk), "%s: probe stage", label);
    UV_CHECK(chk, probe != NULL);
    _Atomic uint64_t unwound_n = 0;
    _Atomic int64_t blocked_t = 0;
    progress_store_tx_lock();
    bool unwound = utxo_apply_reorg_unwind_if_needed(db, probe, &ms,
                                                     &unwound_n, &blocked_t);
    progress_store_tx_unlock();
    snprintf(chk, sizeof(chk), "%s: unwind refused (false)", label);
    UV_CHECK(chk, !unwound);
    snprintf(chk, sizeof(chk), "%s: unwind not counted", label);
    UV_CHECK(chk, (uint64_t)unwound_n == 0);
    mld_snap(db, after, sizeof(after));
    snprintf(chk, sizeof(chk), "%s: coins, log, delta, cursor, frontier unchanged", label);
    UV_CHECK(chk, strcmp(before, after) == 0 && strstr(before, "cur=4#") != NULL);
    if (probe) stage_destroy(probe);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int inverse_order_missing_lower_delta(void)
{
    int failures = inverse_order_missing_lower_delta_v(
        "missing lower delta", "inverse_order_mld", NULL);
    failures += inverse_order_missing_lower_delta_v(
        "missing lower delta (ok=4294967296)", "inverse_order_mld_huge",
        "UPDATE utxo_apply_log SET ok = 4294967296 WHERE height = 2");
    failures += inverse_order_missing_lower_delta_v(
        "missing lower delta (ok='x')", "inverse_order_mld_text",
        "UPDATE utxo_apply_log SET ok = 'x' WHERE height = 2");
    return failures;
}

/* Direct inverse at heights with no delta row: a failure row (ok=0) is a
 * benign no-op; no log row at all is a lost history and is refused. */
static int inverse_order_missing_delta_log(sqlite3 *db)
{
    int failures = 0;
    char before[16384], after[16384];
    UV_CHECK("failure row no delta: log row ok=0 seeded",
             utxo_apply_log_insert(db, 80, "failed", false, 0, 0, 0, "x", NULL));
    mld_snap(db, before, sizeof(before));
    UV_CHECK("failure row no delta: returns true",
             utxo_apply_emit_inverse_delta(db, 80));
    mld_snap(db, after, sizeof(after));
    UV_CHECK("failure row no delta: mutates nothing", strcmp(before, after) == 0);
    UV_CHECK("missing log no delta: returns false",
             !utxo_apply_emit_inverse_delta(db, 81));
    mld_snap(db, after, sizeof(after));
    UV_CHECK("missing log no delta: mutates nothing", strcmp(before, after) == 0);
    UV_CHECK("ok=1 log no delta: returns false",
             utxo_apply_log_insert(db, 82, "ok", true, 0, 0, 0, NULL, NULL) &&
             !utxo_apply_emit_inverse_delta(db, 82));
    return failures;
}

static int inverse_order_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("inverse order: setup",
             uv_setup("inverse_order", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    failures += inverse_order_witness(db);
    failures += inverse_order_plain(db);
    failures += inverse_order_atomic(db);
    failures += inverse_order_edges(db);
    failures += inverse_order_caller(db);
    failures += inverse_order_missing_delta_log(db);
    failures += inverse_order_trunc_spent(db);
    failures += inverse_order_trunc_prefix(db);
    failures += inverse_order_trunc_added(db);
    uv_teardown(dir, &ms, &sc);
    failures += inverse_order_forward_witness();
    failures += inverse_order_missing_lower_delta();
    return failures;
}

/* ── Lock order: progress_store_tx_lock before the stage lock ──────────
 * Boot runs utxo_apply_stage_init while block intake drains. A drain holds
 * progress_store_tx_lock for its batch; if it then waits on the stage lock
 * that init holds while init waits on progress_store_tx_lock, neither thread
 * proceeds. With the stage lock held here, a drain must still finish and
 * release progress_store_tx_lock. The wait is a bounded poll count and the
 * stage lock is released afterwards, so a regression fails these checks
 * instead of hanging the suite. */
#define UV_LOCK_ORDER_POLLS 2000

struct uv_lock_order_drain {
    atomic_bool done;
    int advanced;
};

static void *uv_lock_order_drain_thread(void *arg)
{
    struct uv_lock_order_drain *d = arg;
    d->advanced = utxo_apply_stage_drain(100);
    atomic_store(&d->done, true);
    return NULL;
}

/* Drains on a second thread while this thread holds the stage lock. Returns
 * the drain's advance count, or -1 when the drain did not finish within the
 * poll bound. *tx_free reports whether progress_store_tx_lock was free at the
 * end of the bound. */
static int uv_lock_order_drain_under_stage_lock(bool *tx_free)
{
    struct uv_lock_order_drain d = { .advanced = -1 };
    atomic_init(&d.done, false);
    utxo_apply_stage_test_hold_lock(true);
    pthread_t t;
    if (pthread_create(&t, NULL, uv_lock_order_drain_thread, &d) != 0) {
        utxo_apply_stage_test_hold_lock(false);
        *tx_free = false;
        return -1;
    }
    for (int i = 0; i < UV_LOCK_ORDER_POLLS && !atomic_load(&d.done); i++)
        platform_sleep_ms(1);
    bool finished = atomic_load(&d.done);
    *tx_free = progress_store_tx_trylock();
    if (*tx_free)
        progress_store_tx_unlock();
    utxo_apply_stage_test_hold_lock(false);
    pthread_join(t, NULL);
    return finished ? d.advanced : -1;
}

static int uv_lock_order_cases(void)
{
    int failures = 0;
    char dir[256];
    bool tx_free = false;
    test_fmt_tmpdir(dir, sizeof(dir), "utxo_apply", "lock_order_uninit");
    mkdir_p_uv("./test-tmp");
    mkdir_p_uv(dir);
    UV_CHECK("lock order: store opens before init", progress_store_open(dir));
    UV_CHECK("lock order: drain before init finishes under the stage lock",
             uv_lock_order_drain_under_stage_lock(&tx_free) == 0);
    UV_CHECK("lock order: drain before init releases progress_store_tx_lock",
             tx_free);
    progress_store_close();
    test_cleanup_tmpdir(dir);

    struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("lock order: setup",
             uv_setup("lock_order", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    tx_free = false;
    UV_CHECK("lock order: initialised drain applies 3 under the stage lock",
             uv_lock_order_drain_under_stage_lock(&tx_free) == 3);
    UV_CHECK("lock order: initialised drain releases progress_store_tx_lock",
             tx_free);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_happy_path_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("happy: setup",
             uv_setup("happy", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
#ifdef ZCL_TESTING
    utxo_apply_log_store_test_reset_prepares();
#endif
    UV_CHECK("happy: drains 3", utxo_apply_stage_drain(100) == 3);
#ifdef ZCL_TESTING
    UV_CHECK("happy: batched drain reuses stmts (2 prepares for 3 blocks)",
             utxo_apply_log_store_test_prepares() == 2);
#endif
    UV_CHECK("happy: drain finalized all cached stmts",
             sqlite3_next_stmt(progress_store_db(), NULL) == NULL);
    UV_CHECK("happy: one reorg audit per batch",
             utxo_apply_stage_reorg_audit_total() == 1);
    UV_CHECK("happy: cursor at 3", utxo_apply_stage_cursor() == 3);
    UV_CHECK("happy: verified_total == 3",
             utxo_apply_stage_verified_total() == 3);
    UV_CHECK("happy: added_total == 6",
             utxo_apply_stage_outputs_added_total() == 6);
    UV_CHECK("happy: spent_total == 3",
             utxo_apply_stage_outputs_spent_total() == 3);
    for (int h = 0; h < 3; h++) {
        int ok = -1; char status[32]; char kind[32];
        log_row_at(progress_store_db(), h, &ok, status, sizeof(status),
                   kind, sizeof(kind));
        UV_CHECK("happy: row ok=1", ok == 1);
        UV_CHECK("happy: row status verified",
                 strcmp(status, "verified") == 0);
        UV_CHECK("happy: failure kind null", kind[0] == 0);
    }
    /* The reducer front door (reducer_pending_body_is_accepted) gates
     * acceptance of an un-finalizable tip on this accessor: an applied
     * (ok=1) height reports success; an un-applied height and a negative
     * height report failure. This is the consensus gate added to close the
     * accept-on-HAVE_DATA hole. */
    UV_CHECK("happy: succeeded_at(2) true",
             utxo_apply_stage_succeeded_at(2));
    UV_CHECK("happy: succeeded_at(99) false (no row)",
             !utxo_apply_stage_succeeded_at(99));
    UV_CHECK("happy: succeeded_at(-1) false",
             !utxo_apply_stage_succeeded_at(-1));
    UV_CHECK("happy: next step IDLE",
             utxo_apply_stage_step_once() == JOB_IDLE);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_body_read_failed_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("body_read_failed: setup",
             uv_setup("body_read_failed", 3, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sc.read_fail_height = 1;
    UV_CHECK("body_read_failed: drains only up to the hole",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("body_read_failed: cursor held at the hole (1)",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("body_read_failed: next step stays JOB_IDLE",
             utxo_apply_stage_step_once() == JOB_IDLE);

    struct blocker_snapshot rf_snaps[16];
    int rf_n = blocker_snapshot_all(rf_snaps, 16);
    bool rf_found = false, rf_fields_ok = false;
    for (int k = 0; k < rf_n; k++) {
        if (strcmp(rf_snaps[k].id, "utxo_apply.body_read_failed") == 0) {
            rf_found = true;
            rf_fields_ok = strstr(rf_snaps[k].reason, "height=1") &&
                           rf_snaps[k].class == BLOCKER_TRANSIENT;
            break;
        }
    }
    UV_CHECK("body_read_failed: typed blocker raised", rf_found);
    UV_CHECK("body_read_failed: blocker names height + class TRANSIENT",
             rf_fields_ok);

    int ok2 = -1; char status2[32]; char kind2[32];
    UV_CHECK("body_read_failed: no terminal row written at the hole",
             !log_row_at(progress_store_db(), 1, &ok2, status2,
                         sizeof(status2), kind2, sizeof(kind2)));

    sc.read_fail_height = -1;
    UV_CHECK("body_read_failed: resumes once the read succeeds again",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("body_read_failed: cursor advanced to tip (3)",
             utxo_apply_stage_cursor() == 3);
    UV_CHECK("body_read_failed: blocker cleared on resolve",
             !blocker_exists("utxo_apply.body_read_failed"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_label_splice_heal_cases(const struct uint256 *wrong,
                                      struct synth_chain_uv *sc)
{
    int failures = 0;
    /* Heal: re-bind the verdict to the block actually being applied. */
    UV_CHECK("label_splice: re-bind verdict to the true block",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc->blocks[1].phashBlock));
    UV_CHECK("label_splice: text-typed proof hash refuses",
             exec_sql(progress_store_db(),
                 "UPDATE proof_validate_log SET block_hash="
                 "'12345678901234567890123456789012' WHERE height=1") &&
                 utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("label_splice: hashless proof refuses",
             set_proof_validate_hash(progress_store_db(), 1, NULL) &&
                 utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("label_splice: stale proof also refuses",
             set_proof_validate_hash(progress_store_db(), 1, wrong) &&
                 utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("label_splice: proof receipt re-bound",
             exec_sql(progress_store_db(),
                 "UPDATE proof_validate_log SET ok=1 WHERE height=1") &&
                 set_proof_validate_hash(progress_store_db(), 1,
                                         sc->blocks[1].phashBlock));
    UV_CHECK("label_splice: malformed script verdict refuses apply",
             seed_script_validate_row(progress_store_db(), 1, 2,
                                      sc->blocks[1].phashBlock) &&
                 utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 utxo_apply_stage_cursor() == 1 &&
                 blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("label_splice: current script failure refuses apply",
             seed_script_validate_row(progress_store_db(), 1, 0,
                                      sc->blocks[1].phashBlock) &&
                 utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 utxo_apply_stage_cursor() == 1 &&
                 blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("label_splice: current script receipt recovers",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc->blocks[1].phashBlock));
    return failures;
}

static int uv_label_splice_verdict_gate_cases(void)
{
    int failures = 0;
    /* HASH-BOUND VERDICT GATE (height-splice class): a
     * script_validate_log row at the apply height that is provably bound
     * to a DIFFERENT block hash (a stale verdict surviving a header
     * relabel/reorg) must REFUSE the apply with the typed transient
     * blocker utxo_apply.label_splice — never re-use the height-keyed
     * verdict for the wrong block (the coin-hole mechanism, detected 28
     * labels later as bad-cb-height). Re-binding the row to the block
     * actually applied clears the refusal. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.label_splice");
    UV_CHECK("label_splice: setup",
             uv_setup("label_splice", 3, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    struct uint256 wrong;
    uint256_set_null(&wrong);
    wrong.data[0] = 0x5a;
    UV_CHECK("label_splice: foreign failed proof fixture",
             set_proof_validate_hash(progress_store_db(), 1, &wrong) &&
                 exec_sql(progress_store_db(),
                     "UPDATE proof_validate_log SET ok=0 WHERE height=1"));
    UV_CHECK("label_splice: seed mismatched-hash verdict at h=1",
             seed_script_validate_row(progress_store_db(), 1, 1, &wrong));
    UV_CHECK("label_splice: drains only h0, refuses h1",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("label_splice: cursor held at 1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("label_splice: typed blocker recorded",
             blocker_exists("utxo_apply.label_splice") &&
                 !blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("label_splice: counter counts the height",
             uv_dump_has("\"label_splice_total\":1"));
    int ok = -1; char status[32]; char kindbuf[32];
    UV_CHECK("label_splice: no log row committed at h=1",
             !log_row_at(progress_store_db(), 1, &ok, status,
                         sizeof(status), kindbuf, sizeof(kindbuf)));
    UV_CHECK("label_splice: retry tick stays BLOCKED",
             utxo_apply_stage_step_once() == JOB_BLOCKED);
    UV_CHECK("label_splice: retry tick does not inflate the counter",
             uv_dump_has("\"label_splice_total\":1"));
    failures += uv_label_splice_heal_cases(&wrong, &sc);
    UV_CHECK("label_splice: healed drain applies the rest",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("label_splice: cursor at 3 after heal",
             utxo_apply_stage_cursor() == 3);
    UV_CHECK("label_splice: typed blocker clears after heal",
             !blocker_exists("utxo_apply.label_splice") &&
                 !blocker_exists("utxo_apply.apply_failed"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_hash_fallback_cases(void)
{
    int failures = 0;
    /* Hash-bound apply fallback: the self-mint anchor producer can have
     * proof/script/body logs proving the next height while the active-chain
     * window does not expose that height. If the script verdict is ok,
     * hash-bound to a block in the map, and that block extends the visible
     * parent, utxo_apply must use that exact block instead of idling. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("hash_fallback: setup",
             uv_setup("hash_fallback", 3, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("hash_fallback: retract visible window to h0",
             active_chain_move_window_tip(&ms.chain_active,
                                          &sc.blocks[0]));
    UV_CHECK("hash_fallback: block_map has h1 by hash",
             test_block_map_insert(&ms.map_block_index, sc.blocks[1].phashBlock,
                              &sc.blocks[1]));
    UV_CHECK("hash_fallback: seed h1 script hash verdict",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc.blocks[1].phashBlock));
    UV_CHECK("hash_fallback: h0 applies through active window",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    sc.blocks[1].nStatus |= BLOCK_FAILED_VALID;
    UV_CHECK("hash_fallback: failed h1 verdict cannot be reapplied",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 utxo_apply_stage_cursor() == 1 &&
                 uv_dump_has("\"select_idle_reason\":\"block_failed\"") &&
                 uv_dump_has("\"hash_bound_fallback_total\":0"));
    sc.blocks[1].nStatus &= ~(unsigned)BLOCK_FAILED_ANY_MASK;
    UV_CHECK("hash_fallback: reconsidered h1 applies through hash-bound fallback",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("hash_fallback: cursor at 2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("hash_fallback: fallback counter recorded",
             uv_dump_has("\"hash_bound_fallback_total\":1"));
    UV_CHECK("hash_fallback: fallback height recorded",
             uv_dump_has("\"hash_bound_fallback_height\":1"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_hash_fallback_stale_data_bit_cases(void)
{
    int failures = 0;
    /* Anchor-resume stale-data-bit fallback: a resumed offline mint can
     * have durable proof/script rows for h1 and a correct disk position in
     * the block index, while the in-memory BLOCK_HAVE_DATA bit was lost
     * during boot/window repair. The hash-bound fallback may refresh that
     * bit only after the indexed body re-reads and hashes to the scripted
     * block, then the production reader must apply h1. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("hash_fallback_stale_data_bit: setup",
             uv_setup("hash_fallback_stale_data_bit", 3, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("hash_fallback_stale_data_bit: visible h0 only",
             active_chain_move_window_tip(&ms.chain_active,
                                          &sc.blocks[0]));
    UV_CHECK("hash_fallback_stale_data_bit: seed h1 script hash verdict",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc.blocks[1].phashBlock));
    UV_CHECK("hash_fallback_stale_data_bit: block_map has h1 by hash",
             test_block_map_insert(&ms.map_block_index, sc.blocks[1].phashBlock,
                              &sc.blocks[1]));
    UV_CHECK("hash_fallback_stale_data_bit: h1 body on disk",
             uv_write_body_to_disk(&sc, 1));
    sc.blocks[1].nStatus &= ~(unsigned)BLOCK_HAVE_DATA;
    UV_CHECK("hash_fallback_stale_data_bit: h1 data bit cleared",
             (sc.blocks[1].nStatus & BLOCK_HAVE_DATA) == 0);
    UV_CHECK("hash_fallback_stale_data_bit: h0 applies",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    utxo_apply_stage_set_reader(NULL, NULL);
    UV_CHECK("hash_fallback_stale_data_bit: h1 applies with refreshed bit",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("hash_fallback_stale_data_bit: cursor at 2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("hash_fallback_stale_data_bit: data bit restored",
             (sc.blocks[1].nStatus & BLOCK_HAVE_DATA) != 0);
    UV_CHECK("hash_fallback_stale_data_bit: fallback counter recorded",
             uv_dump_has("\"hash_bound_fallback_total\":1"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_hash_fallback_durable_parent_cases(void)
{
    int failures = 0;
    /* Anchor-resume fallback: after a long offline mint resumes, the
     * visible active-chain window can lose the already-applied parent.
     * The next block is still safe to apply when script_validate_log binds
     * the current height and tip_finalize_log durably witnesses the
     * parent hash. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("hash_fallback_durable_parent: setup",
             uv_setup("hash_fallback_durable_parent", 3, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("hash_fallback_durable_parent: visible h0 only",
             active_chain_move_window_tip(&ms.chain_active,
                                          &sc.blocks[0]));
    UV_CHECK("hash_fallback_durable_parent: seed h1 script hash verdict",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc.blocks[1].phashBlock));
    UV_CHECK("hash_fallback_durable_parent: block_map has h1 by hash",
             test_block_map_insert(&ms.map_block_index, sc.blocks[1].phashBlock,
                              &sc.blocks[1]));
    UV_CHECK("hash_fallback_durable_parent: h0 applies",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("hash_fallback_durable_parent: durable h0 witness",
             seed_tip_finalize_anchor_row(progress_store_db(), 0,
                                          sc.blocks[0].phashBlock));
    uint8_t durable_parent_hash[32] = {0};
    UV_CHECK("hash_fallback_durable_parent: h0 witness resolves",
             tip_finalize_stage_block_hash_at(progress_store_db(), 0,
                                              durable_parent_hash) &&
             memcmp(durable_parent_hash, sc.blocks[0].phashBlock->data,
                    sizeof(durable_parent_hash)) == 0);
    active_chain_free(&ms.chain_active);
    active_chain_init(&ms.chain_active);
    UV_CHECK("hash_fallback_durable_parent: h1 applies without visible parent",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("hash_fallback_durable_parent: cursor at 2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("hash_fallback_durable_parent: fallback counter recorded",
             uv_dump_has("\"hash_bound_fallback_total\":1"));
    UV_CHECK("hash_fallback_durable_parent: fallback height recorded",
             uv_dump_has("\"hash_bound_fallback_height\":1"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_hash_fallback_trusted_base_cases(void)
{
    int failures = 0;
    /* Checkpoint first-transition fallback: once tip_finalize replaces the
     * seed anchor row, the exact trusted-base metadata remains the only
     * durable hash(H) witness until the next transition. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("hash_fallback_trusted_base: setup",
             uv_setup("hash_fallback_trusted_base", 3, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("hash_fallback_trusted_base: visible h0 only",
             active_chain_move_window_tip(&ms.chain_active,
                                          &sc.blocks[0]));
    UV_CHECK("hash_fallback_trusted_base: seed h1 script hash verdict",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      sc.blocks[1].phashBlock));
    UV_CHECK("hash_fallback_trusted_base: block_map has h1 by hash",
             test_block_map_insert(&ms.map_block_index, sc.blocks[1].phashBlock,
                              &sc.blocks[1]));
    UV_CHECK("hash_fallback_trusted_base: h0 applies",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    uint8_t trusted_height[8] = {0};
    UV_CHECK("hash_fallback_trusted_base: exact authority pair stored",
             progress_meta_set(progress_store_db(),
                               REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                               trusted_height, sizeof(trusted_height)) &&
             progress_meta_set(progress_store_db(),
                               REDUCER_TRUSTED_BASE_HASH_KEY,
                               sc.blocks[0].phashBlock->data, 32));
    UV_CHECK("hash_fallback_trusted_base: h1 body on disk",
             uv_write_body_to_disk(&sc, 1));
    /* A block-file scan can create a same-hash body owner whose derived
     * pprev link is absent even though the body header itself carries the
     * exact durable parent hash. The apply gate must bind to the validated
     * body bytes, not that rebuildable pointer. */
    sc.blocks[1].pprev = NULL;
    active_chain_free(&ms.chain_active);
    active_chain_init(&ms.chain_active);
    UV_CHECK("hash_fallback_trusted_base: h1 applies without anchor row",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("hash_fallback_trusted_base: fallback counter recorded",
             uv_dump_has("\"hash_bound_fallback_total\":1"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_upstream_failed_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("upstream_failed: setup",
             uv_setup("upstream", 3, UV_FAIL_NONE, 2, dir, sizeof(dir),
                      &ms, &sc) == 0);
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("upstream_failed: drains until failed height",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("upstream_failed: counter == 1",
             utxo_apply_stage_upstream_failed_total() == 1);
    int ok = -1; char status[32]; char kind[32];
    bool found = log_row_at(progress_store_db(), 2, &ok, status,
                            sizeof(status), kind, sizeof(kind));
    UV_CHECK("upstream_failed: h=2 row rolled back", !found && ok == -1);
    UV_CHECK("upstream_failed: cursor held at h=2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("upstream_failed: typed blocker recorded",
             blocker_exists("utxo_apply.apply_failed"));
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_memo_dedup_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("dedup: setup",
             uv_setup("dedup", 3, UV_FAIL_UNKNOWN, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    UV_CHECK("dedup: drains until failed height",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("dedup: counter == 1 after first reject",
             utxo_apply_stage_spend_unknown_total() == 1);
    UV_CHECK("dedup: retry tick 1 stays BLOCKED",
             utxo_apply_stage_step_once() == JOB_BLOCKED);
    UV_CHECK("dedup: retry tick 2 stays BLOCKED",
             utxo_apply_stage_step_once() == JOB_BLOCKED);
    UV_CHECK("dedup: counter still 1 (counts blocks, not ticks)",
             utxo_apply_stage_spend_unknown_total() == 1);
    sc.fail_kind = UV_FAIL_NONE;   /* heal: prevout resolvable again */
    UV_CHECK("dedup: healed drain applies the rest",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("dedup: cursor at 3", utxo_apply_stage_cursor() == 3);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_idle_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("idle: setup",
             uv_setup("idle", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    sqlite3_exec(progress_store_db(),
        "UPDATE stage_cursor SET cursor=1 WHERE name='proof_validate'",
        NULL, NULL, NULL);
    UV_CHECK("idle: advances one", utxo_apply_stage_drain(100) == 1);
    UV_CHECK("idle: next step IDLE",
             utxo_apply_stage_step_once() == JOB_IDLE);
    UV_CHECK("idle: cursor stays 1", utxo_apply_stage_cursor() == 1);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_uninitialised_guard_cases(void)
{
    int failures = 0;
    UV_CHECK("guard: step_once with no init returns IDLE",
             utxo_apply_stage_step_once() == JOB_IDLE);
    UV_CHECK("guard: init(NULL) rejected",
             !utxo_apply_stage_init(NULL));
    return failures;
}

static int uv_dump_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("dump: setup",
             uv_setup("dump", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    utxo_apply_stage_drain(100);
    struct json_value v;
    json_init(&v);
    UV_CHECK("dump: returns true", utxo_apply_dump_state_json(&v, NULL));
    char buf[2048];   /* headroom: the dump grew two C-2/C-3 counters */
    size_t n = json_write(&v, buf, sizeof(buf));
    UV_CHECK("dump: serializes", n > 0 && n < sizeof(buf));
    UV_CHECK("dump: stage_name",
             strstr(buf, "\"stage_name\":\"utxo_apply\"") != NULL);
    UV_CHECK("dump: cursor=2", strstr(buf, "\"cursor\":2") != NULL);
    UV_CHECK("dump: verified_total=2",
             strstr(buf, "\"verified_total\":2") != NULL);
    /* Lane 1.1 (per-stage step latency/rate metrics): the shared
     * stage_dump_counters() helper adds these keys to every one of the
     * eight stage dumpstates for free (see engine/jobs/include/jobs/
     * stage_helpers.h). Two blocks were driven above via drain(100),
     * which stops at the first non-ADVANCED step_once() — so the drain
     * issues one extra IDLE probe after the two ADVANCED steps
     * (STAGE_DRAIN_IMPL breaks on the first result != JOB_ADVANCED).
     * steps_total must equal the sum of the four verdict counters
     * rather than a hardcoded 2, so this doesn't hardcode that drain
     * internal. */
    int64_t adv = json_get_int(json_get(&v, "advanced_count"));
    int64_t blk = json_get_int(json_get(&v, "blocked_count"));
    int64_t idl = json_get_int(json_get(&v, "idle_count"));
    int64_t err = json_get_int(json_get(&v, "error_count"));
    UV_CHECK("dump: advanced_count=2", adv == 2);
    UV_CHECK("dump: steps_total == sum of verdict counters",
             json_get_int(json_get(&v, "steps_total")) ==
                 adv + blk + idl + err);
    UV_CHECK("dump: last_step_us key present",
             strstr(buf, "\"last_step_us\":") != NULL);
    UV_CHECK("dump: step_us_ewma key present",
             strstr(buf, "\"step_us_ewma\":") != NULL);
    UV_CHECK("dump: steps_per_sec_ewma key present",
             strstr(buf, "\"steps_per_sec_ewma\":") != NULL);
    UV_CHECK("dump: last_step_us > 0",
             json_get_int(json_get(&v, "last_step_us")) > 0);
    UV_CHECK("dump: step_us_ewma > 0",
             json_get_int(json_get(&v, "step_us_ewma")) > 0);
    json_free(&v);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_sapling_cross_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf sapling: setup",
             uv_setup("nf_sapling", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t h1_tags[1] = { 0xA1 };
    const uint8_t h2_tags[2] = { 0xAE, 0xA1 };   /* fresh X, then dup N */
    UV_CHECK("nf sapling: h=1 spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], h1_tags, 1, 0x5A));
    UV_CHECK("nf sapling: h=2 spends attach",
             uv_add_sapling_spends(&sc.bodies[2].vtx[1], h2_tags, 2, 0x5A));
    UV_CHECK("nf sapling: drains until dup height",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf sapling: counter == 1",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf sapling: blocker status",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf sapling: blocker kind is zclassicd's exact string",
             uv_blocker_reason_has(
                 "kind=bad-txns-joinsplit-requirements-not-met"));
    UV_CHECK("nf sapling: retry stays JOB_BLOCKED",
             utxo_apply_stage_step_once() == JOB_BLOCKED);
    UV_CHECK("nf sapling: counter still 1 after retry (CS-F4 dedup)",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf sapling: cursor held at h=2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf sapling: h=1 row revealed",
             uv_nf_rows_at(progress_store_db(), 1) == 1);
    UV_CHECK("nf sapling: rejected h=2 left ZERO rows (no partial insert)",
             uv_nf_rows_at(progress_store_db(), 2) == 0);
    {
        uint8_t x[32]; bool found = true;
        uv_nf_bytes(x, 0xAE, 0x5A);
        UV_CHECK("nf sapling: fresh X of the rejected block absent",
                 nullifier_kv_get(progress_store_db(), x,
                                  NULLIFIER_POOL_SAPLING, &found, NULL) &&
                 !found);
    }
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_sprout_cross_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf sprout: setup",
             uv_setup("nf_sprout", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    UV_CHECK("nf sprout: h=1 joinsplit attaches",
             uv_add_joinsplit_nfs(&sc.bodies[1].vtx[1], 0xB1, 0xB2, 0x5B));
    UV_CHECK("nf sprout: h=2 joinsplit attaches",
             uv_add_joinsplit_nfs(&sc.bodies[2].vtx[1], 0xB1, 0xB3, 0x5B));
    UV_CHECK("nf sprout: drains until dup height",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf sprout: counter == 1",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf sprout: blocker status",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf sprout: cursor held at h=2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf sprout: h=1 revealed both sprout rows",
             uv_nf_rows_at(progress_store_db(), 1) == 2);
    UV_CHECK("nf sprout: rejected h=2 left zero rows",
             uv_nf_rows_at(progress_store_db(), 2) == 0);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_intra_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf intra: setup",
             uv_setup("nf_intra", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t tag[1] = { 0xC1 };
    UV_CHECK("nf intra: vtx[1] spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x5C));
    UV_CHECK("nf intra: bare tx appends",
             uv_append_bare_tx(&sc.bodies[1], 1));
    UV_CHECK("nf intra: vtx[2] dup spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[2], tag, 1, 0x5C));
    UV_CHECK("nf intra: drains until dup block",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("nf intra: counter == 1",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf intra: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf intra: rejected block left zero rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_intra_block_many_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf intra many: setup",
             uv_setup("nf_intra_many", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    uint8_t tags[64];
    for (size_t i = 0; i < 64; i++)
        tags[i] = (uint8_t)(0x20u + i);
    UV_CHECK("nf intra many: vtx[1] spends attach",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tags, 64, 0x71));
    UV_CHECK("nf intra many: bare tx appends",
             uv_append_bare_tx(&sc.bodies[1], 1));
    const uint8_t dup[1] = { tags[37] };
    UV_CHECK("nf intra many: vtx[2] dup spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[2], dup, 1, 0x71));
    UV_CHECK("nf intra many: drains until dup block",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("nf intra many: counter == 1",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf intra many: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf intra many: rejected block left zero rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_cross_pool_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf xpool: setup",
             uv_setup("nf_xpool", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t tag[1] = { 0xD1 };
    UV_CHECK("nf xpool: sapling spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x5D));
    UV_CHECK("nf xpool: sprout joinsplit attaches (same bytes)",
             uv_add_joinsplit_nfs(&sc.bodies[2].vtx[1], 0xD1, 0xD2, 0x5D));
    UV_CHECK("nf xpool: ALL heights apply", utxo_apply_stage_drain(100) == 3);
    UV_CHECK("nf xpool: cursor at 3", utxo_apply_stage_cursor() == 3);
    {
        uint8_t nf[32]; bool fs = false, fz = false;
        int64_t hs = -1, hz = -1;
        uv_nf_bytes(nf, 0xD1, 0x5D);
        UV_CHECK("nf xpool: sapling row at h=1",
                 nullifier_kv_get(progress_store_db(), nf,
                                  NULLIFIER_POOL_SAPLING, &fz, &hz) &&
                 fz && hz == 1);
        UV_CHECK("nf xpool: sprout row (same bytes) at h=2",
                 nullifier_kv_get(progress_store_db(), nf,
                                  NULLIFIER_POOL_SPROUT, &fs, &hs) &&
                 fs && hs == 2);
    }
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_cross_pool_intra_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf xpool intra: setup",
             uv_setup("nf_xpool_intra", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    const uint8_t tag[1] = { 0xE1 };
    UV_CHECK("nf xpool intra: vtx[1] sapling spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x6A));
    UV_CHECK("nf xpool intra: bare tx appends",
             uv_append_bare_tx(&sc.bodies[1], 1));
    UV_CHECK("nf xpool intra: vtx[2] sprout joinsplit (same bytes)",
             uv_add_joinsplit_nfs(&sc.bodies[1].vtx[2], 0xE1, 0xE2, 0x6A));
    UV_CHECK("nf xpool intra: block APPLIES",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf xpool intra: cursor at 2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf xpool intra: no blocker recorded",
             !blocker_exists("utxo_apply.apply_failed"));
    {
        uint8_t nf[32]; bool fz = false, fs = false;
        int64_t hz = -1, hs = -1;
        uv_nf_bytes(nf, 0xE1, 0x6A);
        UV_CHECK("nf xpool intra: sapling row at h=1",
                 nullifier_kv_get(progress_store_db(), nf,
                                  NULLIFIER_POOL_SAPLING, &fz, &hz) &&
                 fz && hz == 1);
        UV_CHECK("nf xpool intra: sprout row (same bytes) at h=1",
                 nullifier_kv_get(progress_store_db(), nf,
                                  NULLIFIER_POOL_SPROUT, &fs, &hs) &&
                 fs && hs == 1);
    }
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_sprout_intra_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf sprout intra: setup",
             uv_setup("nf_sprout_intra", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("nf sprout intra: vtx[1] joinsplit attaches",
             uv_add_joinsplit_nfs(&sc.bodies[1].vtx[1], 0xE5, 0xE6, 0x6B));
    UV_CHECK("nf sprout intra: bare tx appends",
             uv_append_bare_tx(&sc.bodies[1], 1));
    UV_CHECK("nf sprout intra: vtx[2] dup joinsplit attaches",
             uv_add_joinsplit_nfs(&sc.bodies[1].vtx[2], 0xE5, 0xE7, 0x6B));
    UV_CHECK("nf sprout intra: drains until dup block",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("nf sprout intra: counter == 1",
             uv_dump_has("\"shielded_double_spend_total\":1"));
    UV_CHECK("nf sprout intra: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf sprout intra: rejected block left zero rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_rewind_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf rewind: setup",
             uv_setup("nf_rewind", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t f1[1] = { 0xF1 };
    const uint8_t f2[1] = { 0xF2 };
    UV_CHECK("nf rewind: h=1 spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], f1, 1, 0x5F));
    UV_CHECK("nf rewind: h=2 spend attaches",
             uv_add_sapling_spends(&sc.bodies[2].vtx[1], f2, 1, 0x5F));
    UV_CHECK("nf rewind: first apply drains 3",
             utxo_apply_stage_drain(100) == 3);
    sqlite3 *db = progress_store_db();
    UV_CHECK("nf rewind: rows revealed",
             uv_nf_rows_at(db, 1) == 1 && uv_nf_rows_at(db, 2) == 1);
    /* Rewind [1..2] exactly like the unwind/repair paths do. */
    bool rewound =
        exec_sql(db, "BEGIN IMMEDIATE") &&
        utxo_apply_emit_inverse_delta(db, 2) &&
        utxo_apply_emit_inverse_delta(db, 1) &&
        utxo_apply_delete_rows_above(db, 1, 2) &&
        utxo_apply_unwind_write_cursor(db, 1) &&
        coins_kv_set_applied_height_in_tx(db, 1) &&
        exec_sql(db, "COMMIT");
    UV_CHECK("nf rewind: rewind txn commits", rewound);
    UV_CHECK("nf rewind: rewound nullifier rows deleted",
             uv_nf_rows_at(db, 1) == 0 && uv_nf_rows_at(db, 2) == 0);
    UV_CHECK("nf rewind: re-apply drains 2 (NO false reject)",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf rewind: cursor back at 3",
             utxo_apply_stage_cursor() == 3);
    UV_CHECK("nf rewind: rows re-revealed",
             uv_nf_rows_at(db, 1) == 1 && uv_nf_rows_at(db, 2) == 1);
    UV_CHECK("nf rewind: no blocker recorded",
             !blocker_exists("utxo_apply.apply_failed"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_cross_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf ironwood cross: setup",
             uv_setup("nf_iw_cross", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t first[1] = { 0x31 };
    const uint8_t second[2] = { 0x32, 0x31 };
    UV_CHECK("nf ironwood cross: h=1 action attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], first, 1, 0x81));
    UV_CHECK("nf ironwood cross: h=2 actions attach",
             uv_append_bare_tx(&sc.bodies[2], 2) &&
             uv_add_ironwood_actions(&sc.bodies[2].vtx[2], second, 2, 0x81));
    UV_CHECK("nf ironwood cross: drains until duplicate height",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf ironwood cross: duplicate blocker",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf ironwood cross: cursor held at h=2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf ironwood cross: h=1 row revealed",
             uv_nf_rows_at(progress_store_db(), 1) == 1);
    UV_CHECK("nf ironwood cross: rejected h=2 has no partial rows",
             uv_nf_rows_at(progress_store_db(), 2) == 0);
    uint8_t fresh[32]; bool found = true;
    uv_nf_bytes(fresh, 0x32, 0x81);
    UV_CHECK("nf ironwood cross: fresh action from rejected block absent",
             nullifier_kv_get(progress_store_db(), fresh,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_intra_block_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf ironwood intra: setup",
             uv_setup("nf_iw_intra", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t first[1] = { 0x41 };
    const uint8_t second[2] = { 0x42, 0x41 };
    UV_CHECK("nf ironwood intra: first tx attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], first, 1, 0x82));
    UV_CHECK("nf ironwood intra: duplicate tx attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[3], second, 2, 0x82));
    UV_CHECK("nf ironwood intra: drains until duplicate block",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("nf ironwood intra: duplicate blocker",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf ironwood intra: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf ironwood intra: rejected block has no partial rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    uint8_t fresh[32]; bool found = true;
    uv_nf_bytes(fresh, 0x42, 0x82);
    UV_CHECK("nf ironwood intra: fresh action from rejected tx absent",
             nullifier_kv_get(progress_store_db(), fresh,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_duplicate_action_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf ironwood actions: setup",
             uv_setup("nf_iw_actions", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t tags[3] = { 0x51, 0x52, 0x52 };
    UV_CHECK("nf ironwood actions: duplicate actions attach",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], tags, 3, 0x83));
    UV_CHECK("nf ironwood actions: drains until duplicate block",
             utxo_apply_stage_drain(100) == 1);
    UV_CHECK("nf ironwood actions: duplicate blocker",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf ironwood actions: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf ironwood actions: no partial rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    uint8_t fresh[32]; bool found = true;
    uv_nf_bytes(fresh, 0x51, 0x83);
    UV_CHECK("nf ironwood actions: earlier fresh action absent",
             nullifier_kv_get(progress_store_db(), fresh,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_cross_pool_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf ironwood xpool: setup",
             uv_setup("nf_iw_xpool", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x61 };
    UV_CHECK("nf ironwood xpool: Sapling action attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x84));
    UV_CHECK("nf ironwood xpool: same-byte Ironwood action attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], tag, 1, 0x84));
    UV_CHECK("nf ironwood xpool: block applies",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf ironwood xpool: both pool rows revealed",
             uv_nf_rows_at(progress_store_db(), 1) == 2);
    uint8_t nf[32]; bool sapling = false, ironwood = false;
    int64_t sapling_h = -1, ironwood_h = -1;
    uv_nf_bytes(nf, 0x61, 0x84);
    UV_CHECK("nf ironwood xpool: Sapling row retained",
             nullifier_kv_get(progress_store_db(), nf, NULLIFIER_POOL_SAPLING,
                              &sapling, &sapling_h) && sapling && sapling_h == 1);
    UV_CHECK("nf ironwood xpool: Ironwood row retained separately",
             nullifier_kv_get(progress_store_db(), nf, NULLIFIER_POOL_IRONWOOD,
                              &ironwood, &ironwood_h) && ironwood && ironwood_h == 1);
    UV_CHECK("nf ironwood xpool: no apply blocker",
             !blocker_exists("utxo_apply.apply_failed"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_malformed_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear("utxo_apply.fatal_store");
    UV_CHECK("nf ironwood malformed: setup",
             uv_setup("nf_iw_malformed", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x71 };
    UV_CHECK("nf ironwood malformed: earlier valid action attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], tag, 1, 0x85));
    UV_CHECK("nf ironwood malformed: truncated opaque image attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_malformed_ironwood(&sc.bodies[1].vtx[3]));
    UV_CHECK("nf ironwood malformed: genesis applies",
             utxo_apply_stage_drain(1) == 1);
    UV_CHECK("nf ironwood malformed: reducer fails closed",
             utxo_apply_stage_step_once() == JOB_FATAL);
    UV_CHECK("nf ironwood malformed: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf ironwood malformed: no partial rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    uint8_t nf[32]; bool found = true;
    uv_nf_bytes(nf, 0x71, 0x85);
    UV_CHECK("nf ironwood malformed: earlier valid action absent",
             nullifier_kv_get(progress_store_db(), nf,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    UV_CHECK("nf ironwood malformed: fatal store blocker named",
             blocker_exists("utxo_apply.fatal_store"));
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear("utxo_apply.fatal_store");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_mixed_v6_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf ironwood mixed v6: setup",
             uv_setup("nf_iw_mixed_v6", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t prior[1] = { 0x21 };
    UV_CHECK("nf ironwood mixed v6: mixed Sapling and Ironwood tx attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_mixed_v6_sapling(&sc.bodies[1].vtx[2],
                                      prior[0], 0x21, 0x91));
    UV_CHECK("nf ironwood mixed v6: duplicate Sapling spend attaches",
             uv_append_bare_tx(&sc.bodies[2], 1) &&
             uv_add_mixed_v6_sapling(&sc.bodies[2].vtx[2],
                                      prior[0], 0x23, 0x91));
    UV_CHECK("nf ironwood mixed v6: mixed migration block applies",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf ironwood mixed v6: duplicate drain stops at h2",
             utxo_apply_stage_drain(100) == 0);
    UV_CHECK("nf ironwood mixed v6: duplicate blocker",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf ironwood mixed v6: cursor held at h=2",
             utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf ironwood mixed v6: both migration nullifiers retained",
             uv_nf_rows_at(progress_store_db(), 1) == 2);
    UV_CHECK("nf ironwood mixed v6: zero new nullifier rows",
             uv_nf_rows_at(progress_store_db(), 2) == 0);
    uint8_t fresh[32]; bool found = true;
    uv_nf_bytes(fresh, prior[0], 0x91);
    UV_CHECK("nf ironwood mixed v6: Sapling nullifier retained",
             nullifier_kv_get(progress_store_db(), fresh,
                              NULLIFIER_POOL_SAPLING, &found, NULL) && found);
    uv_nf_bytes(fresh, 0x23, 0x91);
    UV_CHECK("nf ironwood mixed v6: new Ironwood action absent",
             nullifier_kv_get(progress_store_db(), fresh,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_metadata_cases(bool wrong_group)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear("utxo_apply.fatal_store");
    const char *name = wrong_group ? "nf_iw_wrong_group" : "nf_iw_non_overwinter";
    UV_CHECK("nf ironwood metadata: setup",
             uv_setup(name, 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t good[1] = { 0x24 };
    const uint8_t bad[1] = { 0x25 };
    UV_CHECK("nf ironwood metadata: earlier valid action attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], good, 1, 0x92));
    UV_CHECK("nf ironwood metadata: second valid wire attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[3], bad, 1, 0x92));
    sc.v6_metadata_fault_height = 1;
    sc.v6_metadata_fault_tx = 3;
    sc.v6_metadata_wrong_group = wrong_group;
    UV_CHECK("nf ironwood metadata: genesis applies",
             utxo_apply_stage_drain(1) == 1);
    UV_CHECK(wrong_group ? "nf ironwood wrong-group: rejected" :
                           "nf ironwood non-overwintered: rejected",
             utxo_apply_stage_step_once() == JOB_FATAL);
    UV_CHECK("nf ironwood metadata: cursor held at h=1",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf ironwood metadata: no partial rows",
             uv_nf_rows_at(progress_store_db(), 1) == 0);
    uint8_t prior[32]; bool found = true;
    uv_nf_bytes(prior, 0x24, 0x92);
    UV_CHECK("nf ironwood metadata: earlier valid action absent",
             nullifier_kv_get(progress_store_db(), prior,
                              NULLIFIER_POOL_IRONWOOD, &found, NULL) && !found);
    UV_CHECK("nf ironwood metadata: fatal refusal named",
             blocker_exists("utxo_apply.fatal_store"));
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear("utxo_apply.fatal_store");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_ironwood_wrong_group_cases(void)
{
    return uv_nf_ironwood_metadata_cases(true);
}

static int uv_nf_ironwood_non_overwintered_cases(void)
{
    return uv_nf_ironwood_metadata_cases(false);
}

static int uv_nf_ironwood_rewind_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf ironwood rewind: setup",
             uv_setup("nf_iw_rewind", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    const uint8_t first[1] = { 0x91 };
    const uint8_t second[1] = { 0x92 };
    UV_CHECK("nf ironwood rewind: h=1 action attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], first, 1, 0x86));
    UV_CHECK("nf ironwood rewind: h=2 action attaches",
             uv_append_bare_tx(&sc.bodies[2], 2) &&
             uv_add_ironwood_actions(&sc.bodies[2].vtx[2], second, 1, 0x86));
    UV_CHECK("nf ironwood rewind: first apply drains 3",
             utxo_apply_stage_drain(100) == 3);
    sqlite3 *db = progress_store_db();
    UV_CHECK("nf ironwood rewind: rows revealed",
             uv_nf_rows_at(db, 1) == 1 && uv_nf_rows_at(db, 2) == 1);
    bool rewound =
        exec_sql(db, "BEGIN IMMEDIATE") &&
        utxo_apply_emit_inverse_delta(db, 2) &&
        utxo_apply_emit_inverse_delta(db, 1) &&
        utxo_apply_delete_rows_above(db, 1, 2) &&
        utxo_apply_unwind_write_cursor(db, 1) &&
        coins_kv_set_applied_height_in_tx(db, 1) &&
        exec_sql(db, "COMMIT");
    UV_CHECK("nf ironwood rewind: rewind txn commits", rewound);
    UV_CHECK("nf ironwood rewind: rewound rows deleted",
             uv_nf_rows_at(db, 1) == 0 && uv_nf_rows_at(db, 2) == 0);
    UV_CHECK("nf ironwood rewind: re-apply has no false duplicate",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("nf ironwood rewind: cursor back at 3",
             utxo_apply_stage_cursor() == 3);
    UV_CHECK("nf ironwood rewind: rows re-revealed",
             uv_nf_rows_at(db, 1) == 1 && uv_nf_rows_at(db, 2) == 1);
    UV_CHECK("nf ironwood rewind: no blocker recorded",
             !blocker_exists("utxo_apply.apply_failed"));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static bool uv_pool_total(sqlite3 *db, int64_t height, int64_t expected)
{
    int64_t total = 0;
    bool known = false, found = false;
    return shielded_pool_kv_get_ironwood(db, height, &total, &known, &found) &&
        found && known && total == expected;
}

static bool uv_pool_absent(sqlite3 *db, int64_t height)
{
    int64_t total = 0;
    bool known = false, found = false;
    return shielded_pool_kv_get_ironwood(db, height, &total, &known, &found) &&
        !found;
}

static bool uv_read_v6(struct transaction *tx, const char *path, size_t size)
{
    uint8_t *wire = zcl_malloc(size, "stage v6 fixture");
    if (!wire) return false;
    FILE *f = fopen(path, "rb");
    bool ok = f && fread(wire, 1, size, f) == size && fgetc(f) == EOF && !ferror(f);
    if (f && fclose(f)) ok = false;
    if (ok) {
        struct byte_stream s;
        stream_init_from_data(&s, wire, size);
        ok = transaction_v6_decode_prefix(tx, &s, size) && !stream_remaining(&s);
    }
    free(wire);
    return ok;
}

/* The stage holds v6 until parent coverage and checked authorization agree. */
static bool uv_install_reward(struct synth_chain_uv *sc, sqlite3 *db, int h)
{
    struct block *b = &sc->bodies[h];
    transaction_free(&b->vtx[1]);
    transaction_init(&b->vtx[1]);
    if (!uv_read_v6(&b->vtx[1], "tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", 9313)) return false;
    struct uint256 ids[2] = {b->vtx[0].hash, b->vtx[1].hash};
    b->header.hashMerkleRoot = compute_merkle_root(ids, 2);
    block_get_hash(b, &sc->hashes[h]);
    tbi_ext(&sc->blocks[h])->hashMerkleRoot = b->header.hashMerkleRoot;
    return set_proof_validate_hash(db, h, &sc->hashes[h]) &&
        seed_script_validate_row(db, h, 1, &sc->hashes[h]);
}

static bool uv_ironwood_coverage(sqlite3 *db, int height,
    const struct uint256 *hash, bool expected)
{
    const struct chain_research_descriptor *profile =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    bool matches = false;
    if (!profile || !hash || !exec_sql(db, "BEGIN"))
        return false;
    bool ok = nullifier_kv_ironwood_coverage_matches(db,
        profile->chain->consensus.hashGenesisBlock.data, height, hash->data,
        &matches);
    return exec_sql(db, "ROLLBACK") && ok && matches == expected;
}

static bool uv_ironwood_coverage_rollback(sqlite3 *db, int height,
    const struct uint256 *hash)
{
    const struct chain_research_descriptor *profile =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    uint8_t nf[32] = {0x91};
    bool covered = true;
    if (!profile || !hash || !exec_sql(db, "BEGIN IMMEDIATE"))
        return false;
    bool ok = nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, height) &&
        nullifier_kv_ironwood_coverage_matches(db,
            profile->chain->consensus.hashGenesisBlock.data, height, hash->data,
            &covered) && !covered;
    return exec_sql(db, "ROLLBACK") && ok &&
        uv_ironwood_coverage(db, height, hash, true);
}

static bool uv_ironwood_rewind_fault(sqlite3 *db, const struct uint256 *hash)
{
    if (!exec_sql(db, "CREATE TRIGGER uv_rewind_fault BEFORE DELETE ON "
        "utxo_apply_delta BEGIN SELECT RAISE(FAIL,'fixture'); END"))
        return false;
    bool published_before = uv_dump_has("\"log_rows\":3");
    bool refused = !utxo_apply_delete_rows_above(db, 2, 2);
    bool published_after = uv_dump_has("\"log_rows\":3");
    bool coverage = uv_ironwood_coverage(db, 2, hash, true);
    bool cleaned = exec_sql(db, "DROP TRIGGER uv_rewind_fault");
    return published_before && refused && published_after && coverage && cleaned;
}

static int uv_ironwood_pool_rewind_cases(void)
{
    int failures = 0;
    UV_CHECK("ironwood pool: select research chain", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("ironwood pool: setup with pinned genesis", uv_setup("iw_pool_rewind", 3, UV_FAIL_NONE, -1, dir, sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    UV_CHECK("ironwood pool: apply three zero-delta blocks", utxo_apply_stage_drain(100) == 3);
    UV_CHECK("ironwood pool: durable zero totals", uv_pool_total(db,0,0) && uv_pool_total(db,1,0) && uv_pool_total(db,2,0));
    UV_CHECK("ironwood coverage: exact applied parent", uv_ironwood_coverage(db,2,&sc.hashes[2],true));
    UV_CHECK("ironwood coverage: wrong same-height parent", uv_ironwood_coverage(db,2,&sc.hashes[1],false));
    UV_CHECK("ironwood coverage: mutation rollback", uv_ironwood_coverage_rollback(db,2,&sc.hashes[2]));
    UV_CHECK("ironwood coverage: standalone rewind failure rolls back",
        uv_ironwood_rewind_fault(db, &sc.hashes[2]));
    utxo_apply_stage_shutdown();
    UV_CHECK("ironwood pool: restart preserves total", utxo_apply_stage_init(&ms) && uv_pool_total(db,2,0));
    UV_CHECK("ironwood coverage: survives restart", uv_ironwood_coverage(db,2,&sc.hashes[2],true));
    utxo_apply_stage_set_reader(fake_reader, &sc);
    bool rewound = exec_sql(db,"BEGIN IMMEDIATE") && utxo_apply_emit_inverse_delta(db,2) &&
        utxo_apply_emit_inverse_delta(db,1) && utxo_apply_delete_rows_above(db,1,2) &&
        utxo_apply_unwind_write_cursor(db,1) && coins_kv_set_applied_height_in_tx(db,1) && exec_sql(db,"COMMIT");
    UV_CHECK("ironwood pool: rewind commits", rewound);
    UV_CHECK("ironwood pool: abandoned rows removed", uv_pool_absent(db,2) && uv_pool_total(db,0,0));
    UV_CHECK("ironwood coverage: rewind invalidates", uv_ironwood_coverage(db,0,&sc.hashes[0],false));
    UV_CHECK("ironwood pool: reconnect restores totals", utxo_apply_stage_drain(100) == 2 && uv_pool_total(db,1,0) && uv_pool_total(db,2,0));
    UV_CHECK("ironwood coverage: reconnect cannot invent coverage", uv_ironwood_coverage(db,2,&sc.hashes[2],false));
    uv_teardown(dir,&ms,&sc);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}

static bool uv_ironwood_hold_reason(const char *needle)
{
    struct blocker_snapshot snaps[16];
    int n = blocker_snapshot_all(snaps, 16);
    for (int i = 0; i < n; ++i)
        if (!strcmp(snaps[i].id, "utxo_apply.ironwood") &&
            strstr(snaps[i].reason, needle))
            return true;
    return false;
}

static int uv_ironwood_nonvirgin_coin_cases(void)
{
    int failures = 0;
    UV_CHECK("ironwood nonvirgin: select research chain",
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("ironwood nonvirgin: setup",
        uv_setup("iw_nonvirgin_coins", 1, UV_FAIL_NONE, -1,
                 dir, sizeof dir, &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    UV_CHECK("ironwood nonvirgin: seed durable coin row",
        exec_sql(db, "INSERT INTO coins(txid,vout,value,height,is_coinbase,script) "
                     "VALUES(zeroblob(32),77,1,0,0,x'51')") &&
        coins_kv_count_sqlite(db) == 1);
    UV_CHECK("ironwood nonvirgin: genesis applies without claiming coverage",
        utxo_apply_stage_drain(1) == 1 &&
        uv_ironwood_coverage(db, 0, &sc.hashes[0], false));
    uv_teardown(dir, &ms, &sc);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}

static int uv_ironwood_hold_auth_gap(sqlite3 *db, struct synth_chain_uv *sc)
{
    int failures = 0;
    UV_CHECK("ironwood hold: apply genesis and parent", utxo_apply_stage_drain(2) == 2 && uv_pool_total(db,1,0));
    UV_CHECK("ironwood hold: install genuine v6 reward", uv_install_reward(sc, db, 2));
    UV_CHECK("ironwood hold: real v6 waits for authorization", utxo_apply_stage_drain(10) == 0 && utxo_apply_stage_cursor() == 2 && blocker_exists("utxo_apply.ironwood") && uv_ironwood_hold_reason("full v6 authorization evidence"));
    UV_CHECK("ironwood hold: no v6 pool row committed", uv_pool_absent(db,2));
    const struct chain_research_descriptor *profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    UV_CHECK("ironwood hold: replace with wrong-parent coverage", profile &&
        exec_sql(db,"BEGIN IMMEDIATE") && nullifier_kv_ironwood_coverage_write_in_tx(db,
            profile->chain->consensus.hashGenesisBlock.data,1,sc->hashes[0].data) && exec_sql(db,"COMMIT"));
    blocker_clear("utxo_apply.ironwood");
    UV_CHECK("ironwood hold: wrong-parent coverage remains idle",
        utxo_apply_stage_drain(10) == 0 && utxo_apply_stage_cursor() == 2 &&
        uv_ironwood_hold_reason("authenticated nullifier pre-state"));
    return failures;
}

static int uv_ironwood_hold_missing_coverage(sqlite3 *db, struct synth_chain_uv *sc)
{
    int failures = 0;
    const struct chain_research_descriptor *profile =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    UV_CHECK("ironwood hold: remove coverage", exec_sql(db,"BEGIN IMMEDIATE") &&
        nullifier_kv_ironwood_coverage_invalidate_in_tx(db) && exec_sql(db,"COMMIT"));
    blocker_clear("utxo_apply.ironwood");
    UV_CHECK("ironwood hold: missing coverage remains idle", utxo_apply_stage_drain(10) == 0 &&
        utxo_apply_stage_cursor() == 2 && uv_ironwood_hold_reason("authenticated nullifier pre-state"));
    UV_CHECK("ironwood hold: restore parent coverage", profile &&
        exec_sql(db, "BEGIN IMMEDIATE") && nullifier_kv_ironwood_coverage_write_in_tx(db,
            profile->chain->consensus.hashGenesisBlock.data, 1, sc->hashes[1].data) &&
        exec_sql(db, "COMMIT") && uv_ironwood_coverage(db, 1, &sc->hashes[1], true));
    return failures;
}

static int uv_ironwood_hold_sprout(struct synth_chain_uv *sc)
{
    int failures = 0;
    struct transaction *v6 = &sc->bodies[2].vtx[1];
    v6->v_joinsplit = zcl_calloc(1, sizeof *v6->v_joinsplit, "uv sprout");
    v6->num_joinsplit = v6->v_joinsplit ? 1 : 0;
    blocker_clear("utxo_apply.ironwood");
    UV_CHECK("ironwood hold: sprout stays unauthorized", v6->v_joinsplit &&
        utxo_apply_stage_drain(10) == 0 && utxo_apply_stage_cursor() == 2 &&
        uv_ironwood_hold_reason("sprout migration authorization"));
    v6->num_joinsplit = 0;
    free(v6->v_joinsplit);
    v6->v_joinsplit = NULL;
    return failures;
}

static bool uv_ironwood_left_auth_hold(bool progressed, bool history)
{
    return !blocker_exists("utxo_apply.fatal_store") &&
        !uv_ironwood_hold_reason("full v6 authorization evidence") &&
        !uv_ironwood_hold_reason("authenticated nullifier pre-state") &&
        !uv_ironwood_hold_reason("sprout migration authorization") &&
        (progressed || history);
}

static int uv_ironwood_hold_funded(struct synth_chain_uv *sc)
{
    int failures = 0;
    UV_CHECK("ironwood auth: fund reward prevout",
        zcl_hex_decode("e46d7568c0973fff0d0bb1daaf9fcb4ff98e2f91d2e253e9e40d772d5a5223b9",
            sc->funded_txid.data, 32) &&
        zcl_hex_decode("76a91479b000887626b294a914501a4cd226b58b23598388ac",
            sc->funded_script, sizeof sc->funded_script));
    sc->funded_value = 1250000000;
    sc->funded_on = true;
    blocker_clear("utxo_apply.ironwood");
    int applied = utxo_apply_stage_drain(10);
    bool progressed = applied == 1 && utxo_apply_stage_cursor() == 3;
    bool history = applied == 0 && utxo_apply_stage_cursor() == 2 &&
        uv_ironwood_hold_reason("authenticated checkpoint history");
    UV_CHECK("ironwood auth: funded reward leaves the auth hold",
        uv_ironwood_left_auth_hold(progressed, history));
    return failures;
}

static int uv_ironwood_reject_status_cases(void)
{
    int failures = 0;
    UV_CHECK("ironwood hold: select research chain", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("ironwood hold: setup with pinned genesis", uv_setup("iw_auth_hold", 3, UV_FAIL_NONE, -1, dir, sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    failures += uv_ironwood_hold_auth_gap(db, &sc);
    failures += uv_ironwood_hold_missing_coverage(db, &sc);
    failures += uv_ironwood_hold_sprout(&sc);
    failures += uv_ironwood_hold_funded(&sc);
    uv_teardown(dir,&ms,&sc);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}

/* A known negative total can have been retained while enforcement was in
 * shadow mode. The next ordinary block must be classified under enforcement. */
static int uv_ironwood_negative_parent_cases(void)
{
    int failures = 0;
    UV_CHECK("ironwood negative parent: select research chain", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("ironwood negative parent: setup with pinned genesis", uv_setup("iw_negative_parent", 3, UV_FAIL_NONE, -1, dir, sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    UV_CHECK("ironwood negative parent: apply genesis and parent", utxo_apply_stage_drain(2) == 2 && uv_pool_total(db,1,0));
    UV_CHECK("ironwood negative parent: fixture records prior shadow total", exec_sql(db,"UPDATE shielded_pool_totals SET ironwood=-1 WHERE height=1") && uv_pool_total(db,1,-1));
    atomic_store(&g_enforce_turnstile,true);
    UV_CHECK("ironwood negative parent: ordinary next block is refused", utxo_apply_stage_drain(10) == 0 && utxo_apply_stage_cursor() == 2);
    UV_CHECK("ironwood negative parent: rejection counter is classified", uv_dump_has("\"turnstile_ironwood_reject_total\":1") && uv_dump_has("\"internal_error_total\":0"));
    UV_CHECK("ironwood negative parent: no rejected row committed", uv_pool_absent(db,2));
    atomic_store(&g_enforce_turnstile,false);
    uv_teardown(dir,&ms,&sc);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}

/* Exercise real decoded v6 values through the turnstile component directly.
 * This call is not stage admission. */
static bool uv_turnstile_v6_step(sqlite3 *db, const char *path, size_t size,
                                  int height, int64_t expected, bool accept)
{
    struct transaction tx;
    transaction_init(&tx);
    if (!uv_read_v6(&tx,path,size)) { transaction_free(&tx); return false; }
    struct block b = {.vtx=&tx,.num_vtx=1};
    struct delta_summary summary = {.ok=true,.status="ok"};
    struct utxo_apply_turnstile_pending pending = {0};
    bool ok = utxo_apply_turnstile_stage_check(db,&b,height,NULL,&summary,&pending);
    if (accept) ok = ok && summary.ok && pending.ironwood_known && pending.ironwood == expected &&
        shielded_pool_kv_put(db,height,pending.sprout,pending.sapling) &&
        shielded_pool_kv_put_ironwood(db,height,pending.ironwood);
    else ok = ok && !summary.ok && !pending.write &&
        !strcmp(summary.failure_kind,"bad-txns-ironwood-turnstile-violation");
    transaction_free(&tx);
    return ok;
}

static int uv_ironwood_v6_turnstile_cases(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    UV_CHECK("v6 pool: select research chain", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    UV_CHECK("v6 pool: open fixture", sqlite3_open(":memory:",&db) == SQLITE_OK && shielded_pool_kv_ensure_schema(db));
    UV_CHECK("v6 pool: seed known zero", shielded_pool_kv_put(db,0,0,0) && shielded_pool_kv_put_ironwood(db,0,0));
    atomic_store(&g_enforce_turnstile,true);
    const char *reward="tests/fixtures/ironwood/postnu63-h1-reward-spend.v6";
    const char *withdraw="tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6";
    UV_CHECK("v6 pool: reward deposits actual amount", uv_turnstile_v6_step(db,reward,9313,1,1249985000,true));
    UV_CHECK("v6 pool: withdrawal returns to zero", uv_turnstile_v6_step(db,withdraw,9200,2,0,true));
    UV_CHECK("v6 pool: rewind removes withdrawal", shielded_pool_kv_delete_range(db,2,2) && uv_pool_total(db,1,1249985000) && uv_pool_absent(db,2));
    UV_CHECK("v6 pool: reconnect repeats withdrawal", uv_turnstile_v6_step(db,withdraw,9200,2,0,true));
    UV_CHECK("v6 pool: withdrawal beyond zero refused", uv_turnstile_v6_step(db,withdraw,9200,3,0,false) && uv_pool_absent(db,3));
    atomic_store(&g_enforce_turnstile,false);
    if (db) sqlite3_close(db);
    chain_params_select(CHAIN_REGTEST);
    return failures;
}


static int uv_suffix_reconcile_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("suffix reconcile: setup",
             uv_setup("suffix_reconcile", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("suffix reconcile: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    UV_CHECK("suffix reconcile: seed kept and future shielded rows",
             exec_sql(db,
                 "INSERT OR REPLACE INTO sapling_anchors"
                 "(anchor,height,tree) VALUES(zeroblob(32),0,x'');"
                 "INSERT OR REPLACE INTO sapling_anchors"
                 "(anchor,height,tree) VALUES(x'01',1,x'');"
                 "INSERT OR REPLACE INTO nullifiers"
                 "(nf,pool,height) VALUES(zeroblob(32),1,1)"));
    UV_CHECK("suffix reconcile: restart succeeds",
             utxo_apply_stage_init(&ms));
    UV_CHECK("suffix reconcile: future kernel rows removed",
             uv_table_rows_at(db, "sapling_anchors", 1) == 0 &&
                 uv_nf_rows_at(db, 1) == 0);
    UV_CHECK("suffix reconcile: below-frontier row preserved",
             uv_table_rows_at(db, "sapling_anchors", 0) == 1 &&
                 stage_cursor_persisted(db, "utxo_apply",
                                        "suffix_reconcile_test") == 1);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_coin_suffix_reconcile_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("coin suffix reconcile: setup",
             uv_setup("coin_suffix_reconcile", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("coin suffix reconcile: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    UV_CHECK("coin suffix reconcile: make zero-spend suffix",
             uv_make_block_coinbase_only(&sc, 1));
    const struct transaction *cb = &sc.bodies[1].vtx[0];
    UV_CHECK("coin suffix reconcile: seed exact future coin",
             coins_kv_add(db, cb->hash.data, 0, cb->vout[0].value, 1,
                          true, cb->vout[0].script_pub_key.data,
                          cb->vout[0].script_pub_key.size) &&
                 uv_coin_rows_at(db, 1) == 1);
    utxo_apply_stage_set_reader(fake_reader, &sc);
    UV_CHECK("coin suffix reconcile: restart proves and repairs",
             utxo_apply_stage_init(&ms));
    UV_CHECK("coin suffix reconcile: future coin removed",
             uv_coin_rows_at(db, 1) == 0 &&
                 stage_cursor_persisted(db, "utxo_apply",
                                        "coin_suffix_test") == 1);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_coin_suffix_spend_restore_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("coin suffix spend restore: setup",
             uv_setup("coin_suffix_spend_restore", 2, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("coin suffix spend restore: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    struct transaction *spend = &sc.bodies[1].vtx[1];
    const struct transaction *creator = &sc.bodies[0].vtx[0];
    spend->vin[0].prevout.hash = creator->hash;
    spend->vin[0].prevout.n = 0;
    UV_CHECK("coin suffix spend restore: creator indexed",
             created_outputs_index_put_block(db, &sc.bodies[0], 0));
    UV_CHECK("coin suffix spend restore: simulate applied spend",
             coins_kv_spend(db, creator->hash.data, 0) &&
                 uv_coin_rows_at(db, 0) == 1);
    bool seeded = true;
    for (size_t ti = 0; ti < sc.bodies[1].num_vtx && seeded; ti++) {
        const struct transaction *tx = &sc.bodies[1].vtx[ti];
        seeded = coins_kv_add(
            db, tx->hash.data, 0, tx->vout[0].value, 1,
            transaction_is_coinbase(tx),
            tx->vout[0].script_pub_key.data,
            tx->vout[0].script_pub_key.size);
    }
    UV_CHECK("coin suffix spend restore: future outputs seeded",
             seeded && uv_coin_rows_at(db, 1) == 2);
    utxo_apply_stage_set_reader(fake_reader, &sc);
    UV_CHECK("coin suffix spend restore: restart proves and repairs",
             utxo_apply_stage_init(&ms));
    UV_CHECK("coin suffix spend restore: pre-suffix set reconstructed",
             uv_coin_rows_at(db, 1) == 0 &&
                 uv_coin_rows_at(db, 0) == 2 &&
                 coins_kv_exists(db, creator->hash.data, 0));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_partial_coin_suffix_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("partial coin suffix: setup",
             uv_setup("partial_coin_suffix", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("partial coin suffix: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    struct transaction *spend = &sc.bodies[1].vtx[1];
    const struct transaction *creator = &sc.bodies[0].vtx[0];
    spend->vin[0].prevout.hash = creator->hash;
    spend->vin[0].prevout.n = 0;
    UV_CHECK("partial coin suffix: creator indexed and still live",
             created_outputs_index_put_block(db, &sc.bodies[0], 0) &&
                 coins_kv_exists(db, creator->hash.data, 0));
    bool seeded = true;
    for (size_t ti = 0; ti < sc.bodies[1].num_vtx && seeded; ti++) {
        const struct transaction *tx = &sc.bodies[1].vtx[ti];
        seeded = coins_kv_add(
            db, tx->hash.data, 0, tx->vout[0].value, 1,
            transaction_is_coinbase(tx),
            tx->vout[0].script_pub_key.data,
            tx->vout[0].script_pub_key.size);
    }
    UV_CHECK("partial coin suffix: future outputs seeded",
             seeded && uv_coin_rows_at(db, 1) == 2);
    utxo_apply_stage_set_reader(fake_reader, &sc);
    UV_CHECK("partial coin suffix: restart proves and repairs",
             utxo_apply_stage_init(&ms));
    UV_CHECK("partial coin suffix: live input retained exactly once",
             uv_coin_rows_at(db, 1) == 0 &&
                 coins_kv_exists(db, creator->hash.data, 0));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_gapped_coin_suffix_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("gapped coin suffix: setup",
             uv_setup("gapped_coin_suffix", 3, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("gapped coin suffix: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    struct transaction *spend = &sc.bodies[2].vtx[1];
    const struct transaction *gap_creator = &sc.bodies[1].vtx[0];
    spend->vin[0].prevout.hash = gap_creator->hash;
    spend->vin[0].prevout.n = 0;
    UV_CHECK("gapped coin suffix: creator indexed",
             created_outputs_index_put_block(db, &sc.bodies[1], 1));
    bool seeded = true;
    for (size_t ti = 0; ti < sc.bodies[2].num_vtx && seeded; ti++) {
        const struct transaction *tx = &sc.bodies[2].vtx[ti];
        seeded = coins_kv_add(
            db, tx->hash.data, 0, tx->vout[0].value, 2,
            transaction_is_coinbase(tx),
            tx->vout[0].script_pub_key.data,
            tx->vout[0].script_pub_key.size);
    }
    UV_CHECK("gapped coin suffix: future outputs seeded",
             seeded && uv_coin_rows_at(db, 1) == 0 &&
                 uv_coin_rows_at(db, 2) == 2);
    utxo_apply_stage_set_reader(fake_reader, &sc);
    UV_CHECK("gapped coin suffix: restart proves and repairs",
             utxo_apply_stage_init(&ms));
    UV_CHECK("gapped coin suffix: creator remains unapplied",
             uv_coin_rows_at(db, 1) == 0 &&
                 uv_coin_rows_at(db, 2) == 0 &&
                 !coins_kv_exists(db, gap_creator->hash.data, 0));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_coin_suffix_spend_refusal_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("coin suffix spend refusal: setup",
             uv_setup("coin_suffix_spend_refusal", 2, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("coin suffix spend refusal: establish cursor one",
             utxo_apply_stage_drain(1) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    const struct block *blk = &sc.bodies[1];
    bool seeded = true;
    for (size_t ti = 0; ti < blk->num_vtx && seeded; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        seeded = coins_kv_add(
            db, tx->hash.data, 0, tx->vout[0].value, 1,
            transaction_is_coinbase(tx),
            tx->vout[0].script_pub_key.data,
            tx->vout[0].script_pub_key.size);
    }
    UV_CHECK("coin suffix spend refusal: seed future outputs",
             seeded && uv_coin_rows_at(db, 1) == 2);
    utxo_apply_stage_set_reader(fake_reader, &sc);
    UV_CHECK("coin suffix spend refusal: restart fails closed",
             !utxo_apply_stage_init(&ms));
    UV_CHECK("coin suffix spend refusal: rows preserved",
             uv_coin_rows_at(db, 1) == 2 &&
                 stage_cursor_persisted(db, "utxo_apply",
                                        "coin_suffix_refusal_test") == 1);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_activation_gap_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("nf gap: setup",
             uv_setup("nf_gap", 2, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    /* Fresh store: table first created at cursor 0 → marker "0", so
     * init's refresh must NOT have registered the gap blocker. */
    UV_CHECK("nf gap: fresh store has no gap blocker",
             !blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    UV_CHECK("nf gap: marker write",
             progress_meta_set(db, "nullifier_kv.activation_cursor",
                               "3134000", 7));
    utxo_apply_nullifier_gap_blocker_refresh(db);
    int64_t nf_cursor = -1;
    bool nf_gap = false;
    UV_CHECK("nf gap: runtime snapshot caches marker without SQL",
             utxo_apply_nullifier_gap_snapshot(&nf_cursor, &nf_gap) &&
                 nf_cursor == 3134000 && nf_gap);
    UV_CHECK("nf gap: blocker registered for marker > 0",
             blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    UV_CHECK("nf gap: blocker is PERMANENT (operator-clear only)",
             blocker_class_for(UTXO_APPLY_NF_GAP_BLOCKER_ID) ==
                 BLOCKER_PERMANENT);
    UV_CHECK("nf gap: security posture exposes review-required gap",
             uv_security_posture_nullifier_gap(true, 3134000));
    UV_CHECK("nf gap: transparent-only blocks still advance",
             utxo_apply_stage_drain(100) == 2 &&
                 utxo_apply_stage_cursor() == 2);
    UV_CHECK("nf gap: transparent h=1 coins were committed",
             uv_coin_rows_at(db, 1) > 0);
    const uint8_t iw_tag[1] = { 0x79 };
    UV_CHECK("nf gap: Ironwood fixture attaches",
             uv_append_bare_tx(&sc.bodies[1], 1) &&
             uv_add_ironwood_actions(&sc.bodies[1].vtx[2], iw_tag, 1, 0x86));
    struct delta_summary iw_gap = { .ok = true };
    UV_CHECK("nf gap: Ironwood action holds on incomplete history",
             utxo_apply_shielded_history_gate(db, &sc.bodies[1], 1, &iw_gap) ==
                 UTXO_SHIELDED_GATE_HOLD && !iw_gap.ok);
    UV_CHECK("nf gap: absent marker simulated",
             progress_meta_delete(db,
                                  "nullifier_kv.activation_cursor"));
    utxo_apply_nullifier_gap_blocker_refresh(db);
    UV_CHECK("nf gap: absent marker is unknown, not complete",
             utxo_apply_nullifier_gap_snapshot(&nf_cursor, &nf_gap) &&
                 nf_cursor == -1 && nf_gap &&
                 blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    struct delta_summary iw_absent = { .ok = true };
    UV_CHECK("nf gap: Ironwood action holds on missing marker",
             utxo_apply_shielded_history_gate(db, &sc.bodies[1], 1, &iw_absent) ==
                 UTXO_SHIELDED_GATE_HOLD && !iw_absent.ok);
    UV_CHECK("nf gap: marker reset",
             progress_meta_set(db, "nullifier_kv.activation_cursor",
                               "0", 1));
    utxo_apply_nullifier_gap_blocker_refresh(db);
    UV_CHECK("nf gap: runtime snapshot observes cleared marker",
             utxo_apply_nullifier_gap_snapshot(&nf_cursor, &nf_gap) &&
                 nf_cursor == 0 && !nf_gap);
    UV_CHECK("nf gap: blocker cleared for marker == 0",
             !blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    UV_CHECK("nf gap: security posture clears nullifier gap",
             uv_security_posture_nullifier_gap(false, 0));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_old_full_history_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf old full: setup",
             uv_setup("nf_old_full", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x91 };
    uint8_t old_nf[32];
    uv_nf_bytes(old_nf, tag[0], 0x73);
    UV_CHECK("nf old full: candidate spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x73));
    UV_CHECK("nf old full: complete state contains N below seed",
             nullifier_kv_add(progress_store_db(), old_nf,
                              NULLIFIER_POOL_SAPLING, 0));
    UV_CHECK("nf old full: zclassicd-parity duplicate is rejected",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf old full: exact zclassicd status",
             uv_blocker_reason_has("status=shielded_double_spend"));
    UV_CHECK("nf old full: exact zclassicd reject kind",
             uv_blocker_reason_has(
                 "kind=bad-txns-joinsplit-requirements-not-met"));
    UV_CHECK("nf old full: rejected h=1 authored no coins/nullifiers",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 0) == 1);
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_old_truncated_reread_cases(struct synth_chain_uv *sc)
{
    int failures = 0;
    int reads_before_reorg = sc->read_calls;
    UV_CHECK("nf old truncated: same-height new hash rereads and re-gates",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 sc->read_calls == reads_before_reorg + 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf old truncated: replacement remains fail-closed",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0);
    return failures;
}

static int uv_nf_old_truncated_replacement_cases(struct synth_chain_uv *sc)
{
    int failures = 0;
    int reads_before_marker_change = sc->read_calls;
    UV_CHECK("nf old truncated: dependency marker generation changes",
             progress_meta_set(progress_store_db(),
                               "nullifier_kv.activation_cursor", "2", 1));
    UV_CHECK("nf old truncated: changed marker invalidates park",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 sc->read_calls == reads_before_marker_change + 1 &&
                 utxo_apply_stage_cursor() == 1);
    /* Same-height replacement waits for proof+script receipts bound to the
     * replacement hash. While the causal history blocker exists it parks
     * quietly; without that cause, a stale upstream hash is named. */
    sc->bodies[1].header.nTime++;
    sc->blocks[1].nTime = sc->bodies[1].header.nTime;
    block_header_get_hash(&sc->bodies[1].header, &sc->hashes[1]);
    int reads_before_stale_verdicts = sc->read_calls;
    UV_CHECK("nf old truncated: changed hash waits for bound verdicts",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 sc->read_calls == reads_before_stale_verdicts &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf old truncated: causal blocker suppresses symptoms",
             !blocker_exists("utxo_apply.label_splice") &&
                 !blocker_exists(
                     UTXO_APPLY_STALE_UPSTREAM_HASH_BLOCKER_ID));
    blocker_clear(UTXO_APPLY_NF_GAP_BLOCKER_ID);
    UV_CHECK("nf old truncated: stale proof is named without cause",
             utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 sc->read_calls == reads_before_stale_verdicts &&
                 blocker_exists("utxo_apply.label_splice"));
    UV_CHECK("nf old truncated: replacement script is hash-bound",
             seed_script_validate_row(progress_store_db(), 1, 1,
                                      &sc->hashes[1]));
    UV_CHECK("nf old truncated: fresh script cannot authorize stale proof",
             utxo_apply_stage_step_once() == JOB_BLOCKED &&
                 sc->read_calls == reads_before_stale_verdicts &&
                 blocker_exists("utxo_apply.label_splice"));
    UV_CHECK("nf old truncated: hashless proof is an explicit dependency",
             set_proof_validate_hash(progress_store_db(), 1, NULL) &&
                 utxo_apply_stage_step_once() == JOB_IDLE &&
                 sc->read_calls == reads_before_stale_verdicts &&
                 blocker_exists(
                     UTXO_APPLY_STALE_UPSTREAM_HASH_BLOCKER_ID));
    UV_CHECK("nf old truncated: replacement proof is hash-bound",
             seed_proof_validate(progress_store_db(), sc, 2, -1));
    return failures;
}

static int uv_nf_old_truncated_hold_cases(struct synth_chain_uv *sc)
{
    int failures = 0;
    uint32_t nf_fires_before = 0, nf_fires_after = 0;
    UV_CHECK("nf old truncated: causal blocker fire count readable",
             uv_blocker_fire_count(UTXO_APPLY_NF_GAP_BLOCKER_ID,
                                   &nf_fires_before));
    int reads_before_retry = sc->read_calls;
    UV_CHECK("nf old truncated: retry parks JOB_IDLE",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 sc->read_calls == reads_before_retry);
    UV_CHECK("nf old truncated: retry creates no blocker churn",
             uv_blocker_fire_count(UTXO_APPLY_NF_GAP_BLOCKER_ID,
                                   &nf_fires_after) &&
                 nf_fires_after == nf_fires_before &&
                 !blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("nf old truncated: held h=1 authored no coins/nullifiers",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0);
    {
        int row_ok = -1; char status[32]; char kind[32];
        UV_CHECK("nf old truncated: scratch log row rolled back",
                 !log_row_at(progress_store_db(), 1, &row_ok, status,
                             sizeof(status), kind, sizeof(kind)) &&
                     row_ok == -1);
    }
    return failures;
}

static int uv_nf_old_truncated_history_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    UV_CHECK("nf old truncated: setup",
             uv_setup("nf_old_truncated", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x91 };
    uint8_t old_nf[32]; bool found = true;
    uv_nf_bytes(old_nf, tag[0], 0x73);
    UV_CHECK("nf old truncated: candidate spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x73));
    UV_CHECK("nf old truncated: positive history-gap marker",
             progress_meta_set(progress_store_db(),
                               "nullifier_kv.activation_cursor", "1", 1));
    UV_CHECK("nf old truncated: N is absent from partial state",
             nullifier_kv_get(progress_store_db(), old_nf,
                              NULLIFIER_POOL_SAPLING, &found, NULL) &&
                 !found);
    UV_CHECK("nf old truncated: candidate is held fail-closed",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf old truncated: causal permanent blocker remains visible",
             blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID) &&
                 blocker_class_for(UTXO_APPLY_NF_GAP_BLOCKER_ID) ==
                     BLOCKER_PERMANENT);
    UV_CHECK("nf old truncated: no transient peer-invalid blocker",
             !blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("nf old truncated: no peer-invalid reject was counted",
             uv_dump_has("\"shielded_double_spend_total\":0") &&
                 uv_dump_has("\"shielded_anchor_reject_total\":0"));
    failures += uv_nf_old_truncated_hold_cases(&sc);
    failures += uv_nf_old_truncated_replacement_cases(&sc);
    failures += uv_nf_old_truncated_reread_cases(&sc);
    UV_CHECK("nf old truncated: stale receipt blocker heals",
             !blocker_exists("utxo_apply.label_splice") &&
                 !blocker_exists(
                     UTXO_APPLY_STALE_UPSTREAM_HASH_BLOCKER_ID));
    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_absent_marker_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear(UTXO_APPLY_NF_GAP_BLOCKER_ID);
    UV_CHECK("nf absent marker: setup",
             uv_setup("nf_absent_marker", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    UV_CHECK("nf absent marker: table remains precreated",
             nullifier_kv_table_exists(db));
    UV_CHECK("nf absent marker: simulate nonzero cursor",
             exec_sql(db,
                 "INSERT OR REPLACE INTO stage_cursor(name,cursor,updated_at) "
                 "VALUES('utxo_apply',1,1)"));
    UV_CHECK("nf absent marker: simulate old missing marker",
             progress_meta_delete(db,
                                  "nullifier_kv.activation_cursor"));
    UV_CHECK("nf absent marker: restart initializes safely",
             utxo_apply_stage_init(&ms));
    utxo_apply_stage_set_reader(fake_reader, &sc);
    utxo_apply_stage_set_lookup(fake_lookup, &sc);
    UV_CHECK("nf absent marker: cursor stamped positive",
             uv_meta_is(db, "nullifier_kv.activation_cursor", "1"));
    const uint8_t tag[1] = { 0x96 };
    UV_CHECK("nf absent marker: spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x77));
    UV_CHECK("nf absent marker: first spend is held",
             utxo_apply_stage_step_once() == JOB_IDLE &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf absent marker: causal blocker visible",
             blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    UV_CHECK("nf absent marker: no h=1 state authored",
             uv_coin_rows_at(db, 1) == 0 && uv_nf_rows_at(db, 1) == 0);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_adoption_cursor_read_failure_cases(void)
{
    int failures = 0;
    /* A storage/schema failure while reading the adoption cursor must not
     * be reinterpreted as complete genesis history. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("history cursor read error: setup",
             uv_setup("history_cursor_error", 2, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    utxo_apply_stage_shutdown();
    UV_CHECK("history cursor read error: clear old markers",
             exec_sql(db, "DELETE FROM anchor_state") &&
                 progress_meta_delete(
                     db, "nullifier_kv.activation_cursor"));
    UV_CHECK("history cursor read error: break cursor store",
             exec_sql(db, "DROP TABLE stage_cursor"));
    UV_CHECK("history cursor read error: init fails closed",
             !utxo_apply_stage_init(&ms));
    int64_t cursor = -1; bool found = true;
    UV_CHECK("history cursor read error: no anchor completeness stamped",
             anchor_kv_activation_cursor(
                 db, ANCHOR_POOL_SAPLING, &cursor, &found) && !found);
    UV_CHECK("history cursor read error: no nullifier completeness stamped",
             nullifier_kv_activation_cursor(db, &cursor, &found) && !found);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_missing_stage_cursor_cases(void)
{
    int failures = 0;
    /* Missing stage_cursor on a nonempty authority is not a virgin store:
     * derive a positive incomplete boundary from coins_applied_height. */
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("history cursor lost: setup",
             uv_setup("history_cursor_lost", 2, UV_FAIL_NONE, -1,
                      dir, sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    UV_CHECK("history cursor lost: establish nonempty authority",
             utxo_apply_stage_drain(1) == 1 && coins_kv_count(db) > 0);
    utxo_apply_stage_shutdown();
    UV_CHECK("history cursor lost: remove cursor and markers",
             exec_sql(db,
                 "DELETE FROM stage_cursor WHERE name='utxo_apply'") &&
                 exec_sql(db, "DELETE FROM anchor_state") &&
                 progress_meta_delete(
                     db, "nullifier_kv.activation_cursor"));
    UV_CHECK("history cursor lost: init adopts conservative boundary",
             utxo_apply_stage_init(&ms));
    int64_t anchor_cursor = -1; bool anchor_found = false;
    UV_CHECK("history cursor lost: anchor history remains incomplete",
             anchor_kv_activation_cursor(
                 db, ANCHOR_POOL_SAPLING, &anchor_cursor,
                 &anchor_found) && anchor_found && anchor_cursor == 1);
    UV_CHECK("history cursor lost: nullifier history remains incomplete",
             uv_meta_is(db, "nullifier_kv.activation_cursor", "1") &&
                 blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_anchor_gap_sapling_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    UV_CHECK("anchor gap sapling: setup",
             uv_setup("anchor_gap_sapling", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x92 };
    UV_CHECK("anchor gap sapling: spend attaches with empty root",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x74));
    UV_CHECK("anchor gap sapling: mark membership prefix incomplete",
             exec_sql(progress_store_db(),
                      "UPDATE anchor_state SET activation_cursor=1 "
                      "WHERE pool=1"));
    UV_CHECK("anchor gap sapling: spend held",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("anchor gap sapling: causal blocker only",
             blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) &&
                 blocker_class_for(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) ==
                     BLOCKER_PERMANENT &&
                 !blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("anchor gap sapling: security posture exposes gap",
             uv_security_posture_anchor_gap(true, 1));
    UV_CHECK("anchor gap sapling: no peer-invalid reject was counted",
             uv_dump_has("\"shielded_anchor_reject_total\":0"));
    UV_CHECK("anchor gap sapling: authored no h=1 state",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0);
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_anchor_gap_sprout_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    UV_CHECK("anchor gap sprout: setup",
             uv_setup("anchor_gap_sprout", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("anchor gap sprout: JoinSplit attaches with empty root",
             uv_add_joinsplit_nfs(&sc.bodies[1].vtx[1],
                                  0x93, 0x94, 0x75));
    UV_CHECK("anchor gap sprout: mark membership prefix incomplete",
             exec_sql(progress_store_db(),
                      "UPDATE anchor_state SET activation_cursor=1 "
                      "WHERE pool=0"));
    UV_CHECK("anchor gap sprout: JoinSplit held",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("anchor gap sprout: causal blocker only",
             blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) &&
                 blocker_class_for(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) ==
                     BLOCKER_PERMANENT &&
                 !blocker_exists("utxo_apply.apply_failed"));
    UV_CHECK("anchor gap sprout: no peer-invalid reject was counted",
             uv_dump_has("\"shielded_anchor_reject_total\":0"));
    UV_CHECK("anchor gap sprout: authored no h=1 state",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0);
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_import_commit_publish_complete_cases(sqlite3 *db,
                                                    const int64_t boundary)
{
    int failures = 0;
    /* Flip BOTH activation cursors to 0 via the importer's EXACT commit
     * primitives in its EXACT one-transaction sequence, WITHOUT calling
     * the refresh functions yet: proves the still-raised blocker is a
     * stale, live-recheckable cache, not something the commit itself
     * must clear. */
    progress_store_tx_lock();
    UV_CHECK("import continuity: BEGIN IMMEDIATE",
             exec_sql(db, "BEGIN IMMEDIATE"));
    UV_CHECK("import continuity: anchor cursors published complete",
             anchor_kv_publish_full_replay_complete_in_tx(db, boundary));
    UV_CHECK("import continuity: nullifier cursor published complete",
             nullifier_kv_publish_full_replay_complete_in_tx(db,
                                                             boundary));
    UV_CHECK("import continuity: replay markers cancelled",
             shielded_history_cancel_full_replay_in_tx(db));
    UV_CHECK("import continuity: COMMIT", exec_sql(db, "COMMIT"));
    progress_store_tx_unlock();

    int64_t spr_c = -1, sap_c = -1; bool spr_f = false, sap_f = false;
    UV_CHECK("import continuity: both anchor cursors now durably 0",
             anchor_kv_activation_cursor(db, ANCHOR_POOL_SPROUT, &spr_c,
                                         &spr_f) &&
                 anchor_kv_activation_cursor(db, ANCHOR_POOL_SAPLING,
                                             &sap_c, &sap_f) &&
                 spr_f && sap_f && spr_c == 0 && sap_c == 0);
    UV_CHECK("import continuity: nullifier cursor now durably 0",
             uv_meta_is(db, "nullifier_kv.activation_cursor", "0"));
    UV_CHECK("import continuity: blockers still raised pre-refresh "
             "(stale cache, not auto-cleared by the commit)",
             blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) &&
                 blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));
    return failures;
}

static int uv_import_commit_continuity_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.apply_failed");
    blocker_clear(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    blocker_clear(UTXO_APPLY_NF_GAP_BLOCKER_ID);
    UV_CHECK("import continuity: setup",
             uv_setup("import_continuity", 4, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    const uint8_t tag[1] = { 0x97 };
    UV_CHECK("import continuity: h=1 spend attaches (empty-root anchor)",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x78));

    /* Seed the WEDGE: both anchor pools + the nullifier marker at the
     * SAME positive boundary (the importer requires a uniform boundary —
     * shielded_history_import_service.c:shi_read_boundaries refuses a
     * mixed one). */
    const int64_t boundary = 1;
    UV_CHECK("import continuity: wedge both anchor pools positive",
             exec_sql(db, "UPDATE anchor_state SET activation_cursor=1"));
    UV_CHECK("import continuity: wedge nullifier marker positive",
             progress_meta_set(db, "nullifier_kv.activation_cursor",
                               "1", 1));
    utxo_apply_anchor_gap_blocker_refresh(db);
    utxo_apply_nullifier_gap_blocker_refresh(db);
    UV_CHECK("import continuity: anchor gap blocker raised",
             blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID));
    UV_CHECK("import continuity: nullifier gap blocker raised",
             blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));

    /* h=0 (transparent) applies; h=1's spend HOLDs on the wedge — exactly
     * the live stall (JOB_IDLE, cursor pinned at the unresolved height). */
    UV_CHECK("import continuity: h=0 applies, h=1 wedges",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    int32_t applied_before = -1; bool applied_before_found = false;
    UV_CHECK("import continuity: coins_applied_height pinned at wedge",
             coins_kv_get_applied_height(db, &applied_before,
                                         &applied_before_found) &&
                 applied_before_found && applied_before == 1);
    UV_CHECK("import continuity: h=1 authored nothing while wedged",
             uv_coin_rows_at(db, 1) == 0 && uv_nf_rows_at(db, 1) == 0);

    failures += uv_import_commit_publish_complete_cases(db, boundary);

    /* The next reducer tick's refresh re-derives from the LIVE cursor
     * (not a cached snapshot) and clears both. */
    utxo_apply_anchor_gap_blocker_refresh(db);
    utxo_apply_nullifier_gap_blocker_refresh(db);
    UV_CHECK("import continuity: anchor gap blocker refresh clears it",
             !blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID));
    UV_CHECK("import continuity: nullifier gap blocker refresh clears it",
             !blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));

    /* Resume: the SAME held block at h=1 applies (no skip), then h=2,3
     * apply cleanly (no re-wedge) — the cursor reaches the full tip. */
    UV_CHECK("import continuity: fold RESUMES at h=1 (no skip) and "
             "drains the rest (no re-wedge over h=2,3)",
             utxo_apply_stage_drain(100) == 3 &&
                 utxo_apply_stage_cursor() == 4);
    UV_CHECK("import continuity: h=1 spend authored exactly once "
             "(no duplicate)",
             uv_coin_rows_at(db, 1) > 0 && uv_nf_rows_at(db, 1) == 1);
    int32_t applied_after = -1; bool applied_after_found = false;
    UV_CHECK("import continuity: coins_applied_height advances to "
             "hstar+1 (continuity, not skipping)",
             coins_kv_get_applied_height(db, &applied_after,
                                         &applied_after_found) &&
                 applied_after_found && applied_after == 4);
    UV_CHECK("import continuity: no residual gap blocker after resume",
             !blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID) &&
                 !blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID));

    blocker_clear("utxo_apply.apply_failed");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_nf_malformed_marker_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.fatal_store");
    UV_CHECK("nf malformed: setup",
             uv_setup("nf_malformed", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    const uint8_t tag[1] = { 0x95 };
    UV_CHECK("nf malformed: spend attaches",
             uv_add_sapling_spends(&sc.bodies[1].vtx[1], tag, 1, 0x76));
    UV_CHECK("nf malformed: corrupt marker written",
             progress_meta_set(progress_store_db(),
                               "nullifier_kv.activation_cursor",
                               "12x", 3));
    UV_CHECK("nf malformed: transparent h=0 advances then spend is fatal",
             utxo_apply_stage_drain(100) == 1 &&
                 utxo_apply_stage_cursor() == 1);
    UV_CHECK("nf malformed: named permanent store blocker",
             blocker_exists("utxo_apply.fatal_store") &&
                 blocker_class_for("utxo_apply.fatal_store") ==
                     BLOCKER_PERMANENT);
    UV_CHECK("nf malformed: h=1 authored no coins/nullifiers",
             uv_coin_rows_at(progress_store_db(), 1) == 0 &&
                 uv_nf_rows_at(progress_store_db(), 1) == 0);
    uv_teardown(dir, &ms, &sc);
    blocker_clear("utxo_apply.fatal_store");
    return failures;
}

static int uv_fatal_store_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.fatal_store");
    UV_CHECK("fatal_store: setup",
             uv_setup("fatal_store", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    /* Hold the utxo_apply cursor at h=1 (next height to apply), with
     * proof_validate already at 2 so step_apply's pv_cursor guard passes
     * next_h=1 through to the verdict read. proof_validate_log already
     * holds an ok row at h=1 (seeded by uv_setup), so the L400 read does
     * not fatal first. */
    UV_CHECK("fatal_store: hold utxo_apply cursor at h=1",
             exec_sql(progress_store_db(),
                      "INSERT OR REPLACE INTO stage_cursor(name,cursor,"
                      "updated_at) VALUES('utxo_apply',1,1)"));
    /* Corrupt the store: drop script_validate_log so the verdict-read
     * prepare fails (returns < 0), routing step_apply through
     * ua_fatal_permanent_blocker. */
    UV_CHECK("fatal_store: drop script_validate_log (torn store)",
             exec_sql(progress_store_db(),
                      "DROP TABLE script_validate_log"));
    job_result_t r = utxo_apply_stage_step_once();
    UV_CHECK("fatal_store: step returns JOB_FATAL", r == JOB_FATAL);
    UV_CHECK("fatal_store: permanent blocker registered",
             blocker_exists("utxo_apply.fatal_store"));
    UV_CHECK("fatal_store: blocker class is PERMANENT",
             blocker_class_for("utxo_apply.fatal_store") ==
                 BLOCKER_PERMANENT);
    blocker_clear("utxo_apply.fatal_store");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

/* SQL function that fails with SQLITE_BUSY and counts its calls, standing in
 * for a lock-contended script_validate_log verdict read. */
static void uv_busy_fn(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    (void)argc; (void)argv;
    int *calls = sqlite3_user_data(ctx);
    (*calls)++;
    sqlite3_result_error_code(ctx, SQLITE_BUSY);
}

/* A BUSY step error in the verdict read is transient: the stage holds its
 * cursor, returns JOB_IDLE and raises NO permanent blocker (the old path
 * latched utxo_apply dead with an operator blocker on one BUSY). */
static int uv_verdict_busy_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    blocker_clear("utxo_apply.fatal_store");
    UV_CHECK("verdict_busy: setup",
             uv_setup("verdict_busy", 2, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    int calls = 0;
    UV_CHECK("verdict_busy: hold utxo_apply cursor at h=1",
             exec_sql(db, "INSERT OR REPLACE INTO stage_cursor(name,cursor,"
                          "updated_at) VALUES('utxo_apply',1,1)"));
    UV_CHECK("verdict_busy: register BUSY function",
             sqlite3_create_function(db, "uv_busy", 0, SQLITE_UTF8, &calls,
                                     uv_busy_fn, NULL, NULL) == SQLITE_OK);
    UV_CHECK("verdict_busy: script_validate_log reads BUSY",
             exec_sql(db, "DROP TABLE script_validate_log") &&
             exec_sql(db, "CREATE VIEW script_validate_log(height,ok,status,"
                          "block_hash) AS SELECT uv_busy(),1,NULL,NULL"));
    job_result_t r = utxo_apply_stage_step_once();
    UV_CHECK("verdict_busy: the verdict read was reached", calls > 0);
    UV_CHECK("verdict_busy: BUSY holds the cursor with JOB_IDLE",
             r == JOB_IDLE);
    UV_CHECK("verdict_busy: no permanent blocker raised",
             !blocker_exists("utxo_apply.fatal_store"));
    blocker_clear("utxo_apply.fatal_store");
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_prune_decouple_coins_commitment_cases(sqlite3 *db, const int N)
{
    int failures = 0;
    /* Coins commitment is INVARIANT to the prune: all 6 heights applied,
     * every coinbase (50+h) and tx output (900+h) live, exactly 2*N coins.
     * The prune touched only the created_outputs projection. */
    bool coins_ok = coins_kv_count(db) == 2 * N;
    for (int h = 0; h < N && coins_ok; h++) {
        struct uint256 id; int64_t v = -1;
        synthetic_txid(&id, h, 1);
        coins_ok = coins_ok &&
            coins_kv_get(db, id.data, 0, &v, NULL, 0, NULL) && v == 50 + h;
        synthetic_txid(&id, h, 2);
        v = -1;
        coins_ok = coins_ok &&
            coins_kv_get(db, id.data, 0, &v, NULL, 0, NULL) && v == 900 + h;
    }
    UV_CHECK("prune_decouple: coins commitment unchanged by prune", coins_ok);
    return failures;
}

static int uv_prune_decouple_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    const int N = 6;
    UV_CHECK("prune_decouple: setup",
             uv_setup("prune_decouple", N, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    sqlite3 *db = progress_store_db();
    /* retention=2 → after applying to cursor C, prune floor = C-2. */
    utxo_apply_created_outputs_retain_set_for_test(2);
    /* Populate created_outputs for every height exactly as body_persist
     * (the upstream stage) would; 2 outputs per block (coinbase + tx). */
    UV_CHECK("prune_decouple: created_outputs schema",
             created_outputs_index_ensure_schema(db));
    bool seeded_co = true;
    for (int h = 0; h < N; h++)
        seeded_co = seeded_co &&
            created_outputs_index_put_block(db, &sc.bodies[h], h);
    UV_CHECK("prune_decouple: created_outputs seeded 0..5", seeded_co);

    uint64_t runs0 = 0; int64_t floor0 = 0;
    utxo_apply_post_prune_stats(&runs0, &floor0);

    /* Drain the first three heights → cursor=3 → post-commit prune floor=1
     * → created_outputs h<1 pruned (h=0 gone), h>=1 retained. */
    UV_CHECK("prune_decouple: drain 3", utxo_apply_stage_drain(3) == 3);
    UV_CHECK("prune_decouple: cursor at 3", utxo_apply_stage_cursor() == 3);
    uint64_t runs1 = 0; int64_t floor1 = 0;
    utxo_apply_post_prune_stats(&runs1, &floor1);
    UV_CHECK("prune_decouple: post-commit prune ran (own tx)",
             runs1 == runs0 + 1 && floor1 == 1);
    UV_CHECK("prune_decouple: h=0 pruned below floor", co_rows_at(db, 0) == 0);
    UV_CHECK("prune_decouple: h=1,2 retained at/above floor",
             co_rows_at(db, 1) == 2 && co_rows_at(db, 2) == 2);

    /* Simulate a crash that left EXTRA stale rows a completed prune would
     * have removed: re-insert h=0's created_outputs (below the future
     * floor). The next advancing drain's post-commit prune must remove it. */
    UV_CHECK("prune_decouple: re-seed stale h=0 (crash residue)",
             created_outputs_index_put_block(db, &sc.bodies[0], 0) &&
             co_rows_at(db, 0) == 2);

    /* Drain the remaining three heights → cursor=6 → prune floor=4 →
     * created_outputs h<4 pruned (the re-seeded h=0 residue + 1,2,3 gone),
     * h>=4 retained. Extra rows pruned on the NEXT drain — convergence. */
    UV_CHECK("prune_decouple: drain rest", utxo_apply_stage_drain(100) == 3);
    UV_CHECK("prune_decouple: cursor at 6", utxo_apply_stage_cursor() == 6);
    uint64_t runs2 = 0; int64_t floor2 = 0;
    utxo_apply_post_prune_stats(&runs2, &floor2);
    UV_CHECK("prune_decouple: second post-commit prune ran",
             runs2 == runs1 + 1 && floor2 == 4);
    UV_CHECK("prune_decouple: crash-residue h=0 pruned on next drain",
             co_rows_at(db, 0) == 0);
    UV_CHECK("prune_decouple: h=1,2,3 pruned below floor",
             co_rows_at(db, 1) == 0 && co_rows_at(db, 2) == 0 &&
             co_rows_at(db, 3) == 0);
    UV_CHECK("prune_decouple: h=4,5 retained at/above floor",
             co_rows_at(db, 4) == 2 && co_rows_at(db, 5) == 2);

    failures += uv_prune_decouple_coins_commitment_cases(db, N);

    utxo_apply_created_outputs_retain_set_for_test(-1);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_batch_commit_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    const int N = 5;
    UV_CHECK("batch_commit: setup",
             uv_setup("batch_commit", N, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);

    /* Deterministic starting point: zero every rolling-stats field so
     * this block's assertions are exact, not "increased by at least". */
    utxo_apply_batch_commit_reset_for_test();

    struct json_value idle;
    json_init(&idle);
    UV_CHECK("batch_commit: idle dump before any commit",
             utxo_apply_batch_commit_dump_state_json(&idle, NULL));
    UV_CHECK("batch_commit: idle total_commits == 0",
             json_get_int(json_get(&idle, "total_commits")) == 0);
    UV_CHECK("batch_commit: idle ring_samples == 0",
             json_get_int(json_get(&idle, "ring_samples")) == 0);
    UV_CHECK("batch_commit: idle post-commit samples == 0",
             json_get_int(json_get(&idle, "total_post_commits")) == 0);
    json_free(&idle);

    /* Drain all N heights in one call -> exactly one outer-batch COMMIT,
     * so this is the simplest possible "a commit records a sample"
     * proof: the drive itself calls utxo_apply_batch_commit_record()
     * from inside utxo_apply_stage_drain() on the committed path. */
    UV_CHECK("batch_commit: drain all N heights in one batch",
             utxo_apply_stage_drain(100) == N);

    struct json_value after1;
    json_init(&after1);
    UV_CHECK("batch_commit: dump after first drain",
             utxo_apply_batch_commit_dump_state_json(&after1, NULL));
    UV_CHECK("batch_commit: total_commits == 1 after one drain",
             json_get_int(json_get(&after1, "total_commits")) == 1);
    UV_CHECK("batch_commit: ring_samples == 1 after one drain",
             json_get_int(json_get(&after1, "ring_samples")) == 1);
    UV_CHECK("batch_commit: prune sample recorded after advancing drain",
             json_get_int(json_get(&after1,
                                   "total_post_commits")) == 1);
    /* Heights are 0-indexed (h=0..N-1) and g_ua_last_advance_height
     * starts at -1 (fresh init), so a first-ever batch that folds all N
     * heights reports the range 0..N-1. */
    UV_CHECK("batch_commit: last_height_lo == 0, last_height_hi == N-1",
             json_get_int(json_get(&after1, "last_height_lo")) == 0 &&
             json_get_int(json_get(&after1, "last_height_hi")) == N - 1);
    UV_CHECK("batch_commit: last_rows == N",
             json_get_int(json_get(&after1, "last_rows")) == N);
    int64_t first_us = json_get_int(json_get(&after1, "last_commit_us"));
    UV_CHECK("batch_commit: last_commit_us >= 1 (floored, never 0)",
             first_us >= 1);
    UV_CHECK("batch_commit: commit_us_ewma == first sample "
             "(EWMA seeds from the first sample)",
             json_get_int(json_get(&after1, "commit_us_ewma")) == first_us);
    UV_CHECK("batch_commit: commit_us_max == first sample",
             json_get_int(json_get(&after1, "commit_us_max")) == first_us);
    UV_CHECK("batch_commit: ring_avg_us == first sample",
             json_get_int(json_get(&after1, "ring_avg_us")) == first_us);
    json_free(&after1);
    UV_CHECK("batch_commit: drain returns 0 at tip (no further commit)",
             utxo_apply_stage_drain(100) == 0);

    /* No further heights to fold, so no second outer-batch COMMIT is
     * issued (a drain with advanced==0 and no dirty non-advancing work
     * never opens/COMMITs a batch) -> total_commits stays 1. Exercise
     * the ring/EWMA math directly instead, over a synthetic sequence
     * with a known closed form, decoupled from real fold timing. */
    utxo_apply_batch_commit_reset_for_test();
    int64_t samples[] = { 100, 200, 300, 400 };
    int64_t ewma = 0;
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
        /* height_before_batch = i*10, rows=1 -> folded height i*10+1. */
        utxo_apply_batch_commit_record((int64_t)(i * 10), 1, samples[i]);
        ewma = (i == 0) ? samples[i] : ewma + (samples[i] - ewma) / 16;
    }
    utxo_apply_batch_post_commit_record(500, true);
    utxo_apply_batch_post_commit_record(660, true);
    struct json_value synth;
    json_init(&synth);
    UV_CHECK("batch_commit: synthetic dump",
             utxo_apply_batch_commit_dump_state_json(&synth, NULL));
    UV_CHECK("batch_commit: synthetic total_commits == 4",
             json_get_int(json_get(&synth, "total_commits")) == 4);
    UV_CHECK("batch_commit: synthetic ring_samples == 4",
             json_get_int(json_get(&synth, "ring_samples")) == 4);
    UV_CHECK("batch_commit: synthetic commit_us_ewma matches closed form",
             json_get_int(json_get(&synth, "commit_us_ewma")) == ewma);
    UV_CHECK("batch_commit: synthetic commit_us_max == 400 (running max)",
             json_get_int(json_get(&synth, "commit_us_max")) == 400);
    UV_CHECK("batch_commit: synthetic ring_avg_us == mean(100,200,300,400)",
             json_get_int(json_get(&synth, "ring_avg_us")) == 250);
    UV_CHECK("batch_commit: synthetic prune EWMA and max",
             json_get_int(json_get(&synth,
                                   "total_prune_runs")) == 2 &&
             json_get_int(json_get(&synth, "last_prune_us")) == 660 &&
             json_get_int(json_get(&synth, "prune_us_ewma")) == 510 &&
             json_get_int(json_get(&synth, "prune_us_max")) == 660);
    UV_CHECK("batch_commit: synthetic last_height_lo/hi == last record's "
             "folded height (30+1)",
             json_get_int(json_get(&synth, "last_height_lo")) == 31 &&
             json_get_int(json_get(&synth, "last_height_hi")) == 31);
    json_free(&synth);

    utxo_apply_batch_commit_reset_for_test();
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_batch_commit_resume_cases(void)
{
    int failures = 0;
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    UV_CHECK("batch_commit resume: setup",
             uv_setup("batch_commit_resume", 5, UV_FAIL_NONE, -1, dir,
                      sizeof(dir), &ms, &sc) == 0);
    UV_CHECK("batch_commit resume: establish durable prefix",
             utxo_apply_stage_drain(3) == 3 &&
             utxo_apply_stage_cursor() == 3);
    utxo_apply_stage_shutdown();
    UV_CHECK("batch_commit resume: reinitialize stage",
             utxo_apply_stage_init(&ms));
    utxo_apply_stage_set_reader(fake_reader, &sc);
    utxo_apply_stage_set_lookup(fake_lookup, &sc);
    utxo_apply_batch_commit_reset_for_test();
    UV_CHECK("batch_commit resume: fold remaining suffix",
             utxo_apply_stage_drain(100) == 2);
    struct json_value resumed;
    json_init(&resumed);
    UV_CHECK("batch_commit resume: dump",
             utxo_apply_batch_commit_dump_state_json(&resumed, NULL));
    UV_CHECK("batch_commit resume: absolute range is 3..4",
             json_get_int(json_get(&resumed, "last_height_lo")) == 3 &&
             json_get_int(json_get(&resumed, "last_height_hi")) == 4);
    json_free(&resumed);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

static int uv_apply_candidate_anomaly_cases(void)
{
    int failures = 0;
    blocker_clear("utxo_apply.apply_candidate_anomaly");

    /* Each anomaly reason must raise the typed blocker. */
    enum utxo_apply_select_idle_reason anomalies[] = {
        UA_SELECT_IDLE_INDEXED_BODY_READ_FAILED,
        UA_SELECT_IDLE_INDEXED_BODY_HASH_MISMATCH,
        UA_SELECT_IDLE_BLOCK_MAP_MISS,
        UA_SELECT_IDLE_HEIGHT_MISMATCH,
        UA_SELECT_IDLE_PARENT_MISMATCH,
    };
    bool all_anom_raise = true;
    for (size_t i = 0; i < sizeof(anomalies) / sizeof(anomalies[0]); i++) {
        blocker_clear("utxo_apply.apply_candidate_anomaly");
        utxo_apply_select_idle_note(4242 + (int)i, anomalies[i], NULL);
        struct blocker_snapshot sn[32];
        int nn = blocker_snapshot_all(sn, 32);
        bool found = false;
        for (int k = 0; k < nn; k++) {
            if (strcmp(sn[k].id, "utxo_apply.apply_candidate_anomaly") == 0) {
                char needle[32];
                snprintf(needle, sizeof(needle), "height=%d", 4242 + (int)i);
                found = sn[k].class == BLOCKER_TRANSIENT &&
                        strstr(sn[k].reason, needle) != NULL &&
                        strstr(sn[k].reason,
                               utxo_apply_select_idle_reason_name(
                                   anomalies[i])) != NULL;
                break;
            }
        }
        if (!found) all_anom_raise = false;
    }
    UV_CHECK("candidate_anomaly: every anomaly reason names the typed "
             "TRANSIENT blocker with height + reason", all_anom_raise);

    /* A legitimate wait-reason clears it (a just-resolved anomaly must not
     * leave a stale claim behind). */
    utxo_apply_select_idle_note(4242, UA_SELECT_IDLE_ACTIVE_CHAIN_MISSING,
                                NULL);
    UV_CHECK("candidate_anomaly: window-lag wait clears the blocker",
             !blocker_exists("utxo_apply.apply_candidate_anomaly"));

    /* The explicit clear helper (called on the success paths in
     * utxo_apply_select_apply_block) is a no-op-safe clear. */
    utxo_apply_select_idle_note(4242, UA_SELECT_IDLE_BLOCK_MAP_MISS, NULL);
    UV_CHECK("candidate_anomaly: re-raised before clear helper",
             blocker_exists("utxo_apply.apply_candidate_anomaly"));
    utxo_apply_select_idle_blocker_clear();
    UV_CHECK("candidate_anomaly: clear helper removes it",
             !blocker_exists("utxo_apply.apply_candidate_anomaly"));

    /* The LIVE hold accessor recovery Conditions read (tip_fork_stale's
     * corroborated fast path). It must report the held height only while the
     * hold is live, and -1 the instant it ends — the last-observed
     * select_idle_height, which survives the hold, is not good enough. */
    UV_CHECK("anomaly_hold: -1 once the hold is cleared",
             utxo_apply_stage_candidate_anomaly_hold_height() == -1);
    utxo_apply_select_idle_note(3195364, UA_SELECT_IDLE_PARENT_MISMATCH,
                                NULL);
    UV_CHECK("anomaly_hold: reports the held height while live "
             "(incident shape: parent_mismatch at tip+1)",
             utxo_apply_stage_candidate_anomaly_hold_height() == 3195364);
    /* A legitimate wait-reason ends the hold; the stale last-observed height
     * must not keep the accessor reporting a wedge. */
    utxo_apply_select_idle_note(3195364, UA_SELECT_IDLE_NO_SCRIPT_HASH,
                                NULL);
    UV_CHECK("anomaly_hold: -1 when the hold resolves to a plain wait, "
             "even at the same height",
             utxo_apply_stage_candidate_anomaly_hold_height() == -1 &&
             utxo_apply_stage_select_idle_height() == 3195364);
    return failures;
}
/* Production registers a chain authority (tip_finalize_stage), so
 * active_chain_height/tip answer from it and never reach the progress-store
 * SQL fallback. These tests register none, so asking is_initial_block_download
 * with the store open would take cs_main and then tx_lock, the reverse of the
 * stage's tx_lock then cs_main order (seal_candidate_hook_in_tx). Answer the
 * question through a stub authority at the applied height, as production
 * does, so the reverse edge is never taken. */
static int64_t g_stub_auth_height;
static int64_t stub_auth_get_height(void) { return g_stub_auth_height; }
static bool stub_auth_is_authoritative(void) { return true; }

static bool not_ibd_via_stub_authority(struct main_state *ms, int64_t height)
{
    struct active_chain_authority auth = {
        .get_height = stub_auth_get_height,
        .is_authoritative = stub_auth_is_authoritative,
    };
    g_stub_auth_height = height;
    active_chain_register_authority(&auth);
    bool not_ibd = !is_initial_block_download(ms);
    struct active_chain_authority none = {0};
    active_chain_register_authority(&none);
    return not_ibd;
}



/* ── Seal key height through the production apply step ────────────────
 * ua_commit_applied_frontier hands seal_candidate_hook_in_tx the height of the
 * block it just applied (w->next_h), NOT the next cursor. Block 999's apply
 * must therefore leave no seal; block 1000's apply seals key 1000 over the
 * set that INCLUDES block 1000 and the hash of block 1000. The original
 * cursor_in + 1 argument sealed during block 999's apply (set through 999). */
static int uv_seal_key_height_cases(void)
{
    int failures = 0;
    enum { G = 1000 };
    char dir[256]; struct main_state ms; struct synth_chain_uv sc;
    int rc = uv_setup("seal_key", G + 1, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc);
    UV_CHECK("seal key: setup", rc == 0);
    if (rc != 0) {
        if (rc >= 2) uv_teardown(dir, &ms, &sc);
        else { SetDataDir(""); ClearDataDirCache(); test_cleanup_tmpdir(dir); }
        return failures;
    }
    /* Make the published tip look synced so the hook's IBD gate lets it emit. */
    struct block_index *tip = &sc.blocks[G];
    memset(&tip->nChainWork, 0xFF, sizeof(tip->nChainWork));
    tip->nTime = (uint32_t)GetTime() + 3600u;
    tip->hashBlock = sc.hashes[G]; /* the seal reads the stored hash */
    UV_CHECK("seal key: tip is past IBD", not_ibd_via_stub_authority(&ms, G));

    sqlite3 *db = progress_store_db();
    struct seal_record r;
    bool found = true;
    memset(&r, 0, sizeof(r));
    UV_CHECK("seal key: drain applies blocks 0..G-1",
             utxo_apply_stage_drain(G) == G);
    UV_CHECK("seal key: cursor at G", utxo_apply_stage_cursor() == G);
    UV_CHECK("seal key: no seal keyed G after block G-1 applied",
             seal_kv_newest(db, &r, &found) && (!found || r.height < G));

    uint8_t through_prev[32] = { 0 }, through_g[32] = { 0 };
    UV_CHECK("seal key: commitment through G-1",
             coins_kv_commitment(db, through_prev) == 0);
    UV_CHECK("seal key: step applies block G",
             utxo_apply_stage_step_once() == JOB_ADVANCED);
    UV_CHECK("seal key: commitment through G",
             coins_kv_commitment(db, through_g) == 0);
    UV_CHECK("seal key: sets through G-1 and G differ",
             memcmp(through_prev, through_g, 32) != 0);

    memset(&r, 0, sizeof(r));
    found = false;
    UV_CHECK("seal key: seal stored", seal_kv_newest(db, &r, &found) && found);
    UV_CHECK("seal key: seal height == applied height G", r.height == G);
    UV_CHECK("seal key: block_hash == hash of block G",
             memcmp(r.block_hash, sc.hashes[G].data, 32) == 0);
    UV_CHECK("seal key: commitment == set THROUGH G",
             memcmp(r.coins_sha3, through_g, 32) == 0);
    uv_teardown(dir, &ms, &sc);
    return failures;
}
static int64_t g_uv_budget_clock;
static int64_t g_uv_budget_wall;

static int64_t uv_budget_mono(void *user)
{
    (void)user;
    g_uv_budget_clock += 2000000;
    return g_uv_budget_clock;
}

static int64_t uv_budget_wall(void *user)
{
    (void)user;
    return g_uv_budget_wall;
}

/* A multi-height drain must drop progress_store_tx_lock after one second
 * of steps instead of holding it for the whole batch. */
static int uv_drain_lock_budget_cases(void)
{
    int failures = 0;
    char dir[256];
    struct main_state ms;
    struct synth_chain_uv sc;
    struct platform_clock_source src = {
        .monotonic_us = uv_budget_mono,
        .wall_unix = uv_budget_wall,
        .user = NULL,
    };
    bool free_lock = false;
    g_uv_budget_clock = 0;
    g_uv_budget_wall = platform_time_wall_unix();
    UV_CHECK("lock budget: setup",
             uv_setup("lock_budget", 3, UV_FAIL_NONE, -1, dir, sizeof(dir),
                      &ms, &sc) == 0);
    platform_clock_set_source(&src);
    int first = utxo_apply_stage_drain(100);
    free_lock = progress_store_tx_trylock();
    if (free_lock)
        progress_store_tx_unlock();
    platform_clock_clear_source();
    UV_CHECK("lock budget: one step then yield", first == 1);
    UV_CHECK("lock budget: progress_store_tx_lock released", free_lock);
    UV_CHECK("lock budget: cursor held after the slice",
             utxo_apply_stage_cursor() == 1);
    UV_CHECK("lock budget: the next drain finishes the chain",
             utxo_apply_stage_drain(100) == 2);
    UV_CHECK("lock budget: cursor reaches the tip",
             utxo_apply_stage_cursor() == 3);
    uv_teardown(dir, &ms, &sc);
    return failures;
}

int test_utxo_apply_stage(void);
int test_utxo_apply_stage(void)
{
    printf("\n=== utxo_apply_stage tests ===\n");
    int failures = 0;

    blocker_module_init();
    failures += uv_lock_order_cases();

    failures += uv_happy_path_cases();
    failures += uv_drain_lock_budget_cases();

    /* lane/stall-taxonomy audit: stage_body_read_hold. proof_validate /
     * script_validate already verified this body's hash+merkle root (they
     * co-sign height+hash before utxo_apply ever reads it), so a
     * stage_read_block() failure here is on-disk damage, not a normal
     * wait — it must name a typed TRANSIENT blocker
     * "utxo_apply.body_read_failed" immediately, exactly like the sibling
     * script_validate / proof_validate stages, instead of holding on only
     * the WARN-throttled utxo_apply_select_idle_note diagnostic. */
    failures += uv_body_read_failed_cases();

    failures += uv_label_splice_verdict_gate_cases();

    failures += uv_hash_fallback_cases();

    failures += uv_hash_fallback_stale_data_bit_cases();

    failures += uv_hash_fallback_durable_parent_cases();

    failures += uv_hash_fallback_trusted_base_cases();

    run_fail_case(&failures, UV_FAIL_UNKNOWN, "spend_unknown_utxo",
                  utxo_apply_stage_spend_unknown_total);
    run_fail_case(&failures, UV_FAIL_COLLISION, "utxo_collision",
                  utxo_apply_stage_utxo_collision_total);
    run_fail_case(&failures, UV_FAIL_OVERFLOW, "value_overflow",
                  utxo_apply_stage_value_overflow_total);

    failures += uv_upstream_failed_cases();

    /* CS-F4 memo lifecycle: a held reject ticks without inflating its
     * counter; once the cause heals, the SAME height applies and the stage
     * resumes (JOB_ADVANCED clears the memo, so the dedup never wedges
     * recovery and a later reject counts as a new block). */
    failures += uv_memo_dedup_cases();

    failures += uv_idle_cases();

    failures += uv_uninitialised_guard_cases();

    failures += uv_dump_cases();

    /* ── Shielded-nullifier double-spend gate (C-3) ─────────────────────
     * zclassicd rejects a tx revealing an already-seen nullifier
     * (bad-txns-joinsplit-requirements-not-met, main.cpp:2627). The stage
     * enforces it via nullifier_kv check-then-insert inside the apply txn. */

    /* (a)+(e) Sapling cross-block double-spend: h=1 reveals N, h=2 reveals
     * a FRESH nullifier X then N again -> h=2 rejected, cursor held, and
     * ZERO rows inserted for h=2 (two-pass: X must not leak). */
    failures += uv_nf_sapling_cross_block_cases();

    /* (b) Sprout variant: a JoinSplit at h=2 re-reveals one of h=1's two
     * Sprout nullifiers (its other nullifier is fresh) -> rejected. */
    failures += uv_nf_sprout_cross_block_cases();

    /* (c) INTRA-BLOCK cross-tx duplicate: two txs of the SAME block reveal
     * the same Sapling nullifier -> the block is rejected (zclassicd's
     * per-tx check-then-set order catches the second tx). Regression lock:
     * the durable set alone cannot see this case. */
    failures += uv_nf_intra_block_cases();

    /* (c2) Same rule with a larger earlier-tx accumulator. This catches
     * regressions where the fast lookup table is built at the wrong boundary
     * or misses entries beyond the tiny one-nullifier case above. */
    failures += uv_nf_intra_block_many_cases();

    /* (d) CROSS-POOL byte-reuse is LEGAL: the same 32 bytes revealed as a
     * Sapling nullifier at h=1 and a Sprout nullifier at h=2 must BOTH apply
     * (zclassicd keeps separate per-pool maps, coins.cpp:166-180 — a single
     * shared namespace would fork the other way). */
    failures += uv_nf_cross_pool_cases();

    /* (d2) TG-F6 INTRA-BLOCK cross-pool byte-reuse is LEGAL: the same 32
     * bytes revealed as a Sapling nullifier (tx1) and a Sprout nullifier
     * (tx2) in ONE block must apply — nf_seen's accumulator keys on
     * (pool, bytes); dropping the pool term would false-reject this block
     * (an opposite-direction fork). Neither (c) (same-pool intra-block) nor
     * (d) (cross-pool but cross-block) covers it. */
    failures += uv_nf_cross_pool_intra_block_cases();

    /* (d3) TG-F6 mirror reject: two Sprout txs of the SAME block revealing
     * the same Sprout nullifier must be rejected — the (c) regression lock
     * for the Sprout side of the accumulator. */
    failures += uv_nf_sprout_intra_block_cases();

    /* (f) REWIND INVARIANT: after a 3-pass utxo_apply_delete_rows_above
     * rewind (inverse deltas + log/delta/NULLIFIER deletes + cursor), the
     * SAME blocks re-apply with no false shielded_double_spend. */
    failures += uv_nf_rewind_cases();

    /* Ironwood's opaque v6 image uses checked core views for the same bounded
     * lifecycle. These bodies are injected below admission deliberately: this
     * unit proves nullifier persistence and duplicates, not action validity. */
    failures += uv_nf_ironwood_cross_block_cases();
    failures += uv_nf_ironwood_intra_block_cases();
    failures += uv_nf_ironwood_duplicate_action_cases();
    failures += uv_nf_ironwood_cross_pool_cases();
    failures += uv_nf_ironwood_malformed_cases();
    failures += uv_nf_ironwood_mixed_v6_cases();
    failures += uv_nf_ironwood_wrong_group_cases();
    failures += uv_nf_ironwood_non_overwintered_cases();
    failures += uv_nf_ironwood_rewind_cases();
    failures += uv_ironwood_pool_rewind_cases();
    failures += uv_ironwood_nonvirgin_coin_cases();
    failures += uv_ironwood_reject_status_cases();
    failures += uv_ironwood_negative_parent_cases();
    failures += uv_ironwood_v6_turnstile_cases();

    /* A past cursor-only repair could leave shielded kernel rows at future
     * heights. Restart must remove that suffix before the next block fold,
     * while preserving rows below the exact cursor/coin frontier. */
    failures += uv_suffix_reconcile_cases();

    /* A cursor-only repair can also leave the actual transparent coin rows
     * from an unapplied suffix.  Remove them only after canonical body bytes
     * prove that every spendable output matches one future-height coin
     * exactly. */
    failures += uv_coin_suffix_reconcile_cases();

    /* A proved suffix may contain transparent spends.  Reconstruct each
     * missing pre-suffix coin from created_outputs plus its canonical creator
     * block, in the same transaction that removes the future outputs. */
    failures += uv_coin_suffix_spend_restore_cases();

    /* A crash may persist suffix outputs before spending every input.  An
     * already-live pre-suffix input is the desired rolled-back state, but its
     * complete coin record must still match the canonical creator exactly. */
    failures += uv_partial_coin_suffix_cases();

    /* The authoritative frontier may precede the first contradictory coin
     * row.  Prove that gapped creator from its canonical body, but do not
     * restore it before the reducer has applied the intervening block. */
    failures += uv_gapped_coin_suffix_cases();

    /* The same repair must fail closed when the canonical suffix contains a
     * transparent input whose creator proof is unavailable.  The failed
     * restart leaves both rows intact. */
    failures += uv_coin_suffix_spend_refusal_cases();

    /* (g) C-3 ACTIVATION GAP blocker: a marker > 0 (table first created on
     * a datadir with already-applied history) must surface the PERMANENT
     * utxo_apply.nullifier_backfill_gap blocker; only explicit 0 (a
     * from-genesis or fully backfilled store) may clear it. Drives the refresh
     * directly against the live registry. */
    failures += uv_nf_activation_gap_cases();

    /* (h) OLD-NULLIFIER PARITY CONTROL.  These paired fixtures model the same
     * candidate spend against (1) zclassicd/full history, where its below-seed
     * nullifier N is present, and (2) a truncated snapshot store, where N is
     * absent but the positive activation marker truthfully records that gap.
     * The full view must produce zclassicd's exact duplicate verdict; the
     * truncated view must HOLD rather than falsely accept. */
    failures += uv_nf_old_full_history_cases();
    failures += uv_nf_old_truncated_history_cases();

    /* (h2) Old crash-window regression: a precreated empty nullifier table
     * with no marker at a nonzero reducer cursor must be adopted as incomplete.
     * Stage restart atomically stamps the cursor and holds the first spend. */
    failures += uv_nf_absent_marker_cases();

    failures += uv_adoption_cursor_read_failure_cases();

    failures += uv_missing_stage_cursor_cases();

    /* (i) Relevant anchor adoption gaps are also unconditional spend holds.
     * Empty roots would otherwise resolve as protocol-defined FOUND, so these
     * cases prove the preflight checks completeness, not only point lookup. */
    failures += uv_anchor_gap_sapling_cases();
    failures += uv_anchor_gap_sprout_cases();

    /* (i2) IMPORT-COMMIT CONTINUITY: after shielded_history_import_service.c's
     * exact commit sequence (anchor_kv_publish_full_replay_complete_in_tx +
     * nullifier_kv_publish_full_replay_complete_in_tx +
     * shielded_history_cancel_full_replay_in_tx, one BEGIN IMMEDIATE/COMMIT)
     * flips both anchor pools + the nullifier marker from a positive wedge
     * boundary to durably 0, the blocker refresh must RE-DERIVE from the live
     * cursor (not a stale cached verdict) and the reducer must RESUME folding
     * the SAME held block at the SAME height — no skip, no duplicate write,
     * no re-wedge on the following heights. This is the live H*=wedge shape
     * (docs/agent/HANDOFF.md: utxo_apply.anchor_backfill_gap + the nullifier
     * history dependency raised together) taken all the way through cursor
     * flip -> blocker clear -> forward fold. */
    failures += uv_import_commit_continuity_cases();

    /* (j) Malformed durable completeness evidence is a store-fatal hold, not a
     * value that strtoll silently converts to the complete marker 0. */
    failures += uv_nf_malformed_marker_cases();

    /* FIX C regression pin (job-fatal-blocker, utxo_apply_stage.c step_apply
     * ua_fatal_permanent_blocker): a genuine permanent store-corruption /
     * unrecoverable-read site inside step_apply must surface a NAMED PERMANENT
     * typed blocker (utxo_apply.fatal_store) AND return JOB_FATAL, never
     * crash-loop with an anonymous halt. Without the blocker,
     * wd_deterministic_stall_cause() finds no PERMANENT blocker on a torn
     * store and the chain_tip_watchdog burns its restart budget power-cycling
     * the same wedge; the blocker is re-derived on the first tick of every
     * boot so the stall is immediately classified "permanent_blocker_active"
     * and the node stays up degraded with a halt an operator can see via
     * `z23 blockers`.
     *
     * The site exercised is the script_validate_log verdict read
     * (script_validate_log_verdict_at < 0 → ua_fatal_permanent_blocker): a
     * small positive utxo_apply cursor (1) below the proof_validate cursor (2,
     * seeded by uv_setup) with a proof_validate_log row at h=1 reaches the
     * verdict read; dropping the script_validate_log table makes its prepare
     * fail (SQLite error), so step_apply routes through the permanent blocker
     * before the JOB_FATAL return. (The ~L350 negative-persisted-cursor site
     * is defense-in-depth inside step_apply but is currently shadowed by
     * utxo_apply_reorg_unwind_if_needed's own `cursor > INT32_MAX` guard,
     * which intercepts a huge cursor earlier in utxo_apply_stage_step_once and
     * returns JOB_FATAL without the blocker — a separate gap; this test pins
     * the step_apply permanent-blocker mechanism at a site that IS reachable
     * through the public entry point.) */
    failures += uv_fatal_store_cases();
    failures += uv_verdict_busy_cases();

    /* ── Lane A1: created_outputs prune DECOUPLED from the kernel co-commit ──
     * The prune now runs post-commit in its OWN tx from utxo_apply_stage_drain,
     * computed from the final committed cursor. Proves: (1) a crash between the
     * kernel commit and the prune leaves extra created_outputs rows that are
     * harmless and get pruned on the NEXT advancing drain; (2) the coins
     * commitment is invariant to the prune (no consensus value in it). Uses the
     * test-only retention override so the prune fires over a 6-block chain. */
    failures += uv_prune_decouple_cases();

    /* ── H2: batch-commit telemetry (ring/EWMA math + a commit records it) ── */
    failures += uv_batch_commit_cases();

    /* A resumed stage must seed its observer from the durable cursor before
     * the first drain. Otherwise the first real post-checkpoint commit is
     * falsely logged as heights 0..N even though state advances at C+1. */
    failures += uv_batch_commit_resume_cases();

    /* Task A #1 — apply-candidate anomaly is split from legitimate window lag.
     * utxo_apply_select_apply_block returning NULL used to fold BOTH classes
     * into one silent JOB_IDLE with no typed blocker. Now a REAL anomaly
     * (block map / durable-or-visible parent / on-disk body disagreeing with
     * the ok-bound verdict) names "utxo_apply.apply_candidate_anomaly"
     * (TRANSIENT, height in reason) so the safety net keyed off the blocker
     * registry sees it; a legitimate wait clears the blocker. Exercised
     * directly against utxo_apply_select_idle_note (the classification), which
     * is what every NULL-return in select_apply_block routes through. */
    failures += uv_apply_candidate_anomaly_cases();

    failures += uv_seal_key_height_cases();

    failures += inverse_order_cases();

    printf("utxo_apply_stage tests: %s\n", failures ? "FAILED" : "PASSED");
    return failures;
}
