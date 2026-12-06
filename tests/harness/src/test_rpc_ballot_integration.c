/* purpose: Check ballot RPC phases against disk blocks and hash-bound validation fixtures. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Exercise the registered ballot RPC against isolated synthetic evidence. */
#if !defined(_WIN32)
#include "base/hex.h"
#include "chain/chainparams.h"
#include "controllers/blockchain_controller.h"
#include "jobs/reducer_frontier.h"
#include "models/database.h"
#include "services/miner_signal_catalog_pin.h"
#include "services/research_rules.h"
#include "primitives/block.h"
#include "script/script.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "test/test_core.h"
#include "validation/main_state.h"
#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct ballot_fixture {
    char dir[256], blocks[512];
    char raw_schedule[96], catalog_hex[65];
    struct main_state ms;
    struct block block;
    struct block_index index[4];
    struct block_index side_index;
    struct block_index side_tail[2];
    struct uint256 hash[4];
    struct disk_block_pos pos;
    struct rpc_table table;
    struct miner_signal_catalog_pin pin;
    sqlite3 *db;
    bool ms_ready, store_open;
};

static const char fixture_catalog[] =
    "[\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",1,1,"
    "[[\"1111111111111111111111111111111111111111111111111111111111111111\",4],"
    "[\"2222222222222222222222222222222222222222222222222222222222222222\",5],"
    "[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",6]],0]";

static bool bf_sql(sqlite3 *db, const char *s)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, s, NULL, NULL, &err);
    if (err) {
        fprintf(stderr, "ballot fixture SQL: %s\n", err);
        sqlite3_free(err);
    }
    return rc == SQLITE_OK;
}

static bool bf_hash_row(sqlite3 *db, const char *sql, int h, const struct uint256 *hash)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_bind_int(st, 1, h) == SQLITE_OK &&
              sqlite3_bind_blob(st, 2, hash->data, 32, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

static bool bf_required_matches(const struct json_value *result, const char *phase)
{
    int expected = !strcmp(phase, "scheduled") ? 19 : 1;
    return json_get_int(json_get(result, "required_votes")) == expected;
}

static bool bf_revision_matches(const struct json_value *result, const char *source)
{
    const struct json_value *revision = json_get(result, "rule_revision");
    if (!strcmp(source, "raw_parameters")) return revision == NULL;
    return revision && revision->type == JSON_STR && !strcmp(json_get_str(revision),
        "1111111111111111111111111111111111111111111111111111111111111111");
}

static bool bf_status_matches(struct ballot_fixture *f, const struct json_value *result,
                              const char *source, const char *phase, int votes)
{
    const char *actual = json_get_str(json_get(result, "phase_of_next_block"));
    const char *basis = json_get_str(json_get(result, "schedule_source"));
    const char *digest = json_get_str(json_get(result, "catalog"));
    return actual && !strcmp(actual, phase) && basis && !strcmp(basis, source) &&
        json_get(result, "rules_bound") && !json_get_bool(json_get(result, "rules_bound")) &&
        digest && !strcmp(digest, f->catalog_hex) &&
        json_get_int(json_get(result, "votes")) == votes &&
        bf_required_matches(result, phase) && bf_revision_matches(result, source);
}

static bool bf_status(struct ballot_fixture *f, const char *raw, const char *source,
                      const char *phase, int votes)
{
    struct json_value params = {0}, result = {0};
    bool parsed = json_read(&params, raw, strlen(raw));
    bool ok = parsed && rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    bool pass = parsed && (phase ? ok && bf_status_matches(f, &result, source, phase, votes) : !ok);
    if (!pass) {
        const char *actual = json_get_str(json_get(&result, "phase_of_next_block"));
        fprintf(stderr, "ballot RPC expected %s, got %s (ok=%d)\n", phase ? phase : "refusal",
                actual ? actual : "none", ok);
    }
    json_free(&params);
    json_free(&result);
    return pass;
}

static bool bf_call(struct ballot_fixture *f, const char *phase, int votes)
{
    return bf_status(f, fixture_catalog, "supplied_catalog", phase, votes) &&
           bf_status(f, f->raw_schedule, "raw_parameters", phase, votes) &&
           bf_status(f, "[0]", "pinned_catalog", phase, votes);
}

static bool bf_catalog(struct ballot_fixture *f, uint8_t digest[32])
{
    struct json_value params = {0}, result = {0};
    bool ok = json_read(&params, fixture_catalog, sizeof(fixture_catalog) - 1) &&
              rpc_table_execute(&f->table, "getballotcatalog", &params, &result);
    const char *hex = json_get_str(json_get(&result, "catalog"));
    ok = ok && hex && zcl_hex_decode(hex, digest, 32);
    if (ok) {
        zcl_hex_encode(digest, 32, f->catalog_hex);
        snprintf(f->raw_schedule, sizeof(f->raw_schedule), "[1,1,4,3,0,\"%s\"]", f->catalog_hex);
        ok = miner_signal_catalog_pin_parse(json_at(&params, 0), json_at(&params, 1),
              json_at(&params, 2), json_at(&params, 3),
              chain_params_get()->consensus.hashGenesisBlock.data, &f->pin).ok;
        if (ok) rpc_blockchain_set_ballot_catalog_pin(&f->pin);
    }
    json_free(&params);
    json_free(&result);
    return ok;
}

static bool bf_schema(struct ballot_fixture *f)
{
    return bf_sql(
        f->db, "CREATE TABLE tip_finalize_log(height INTEGER PRIMARY KEY,status TEXT,ok "
               "INTEGER,tip_hash BLOB);"
               "CREATE TABLE script_validate_log(height INTEGER PRIMARY KEY,status TEXT,ok "
               "INTEGER,block_hash BLOB);"
               "CREATE TABLE proof_validate_log(height INTEGER PRIMARY KEY,status TEXT,ok "
               "INTEGER,block_hash BLOB);"
               "CREATE TABLE header_admit_log(height INTEGER PRIMARY KEY,hash BLOB);"
               "CREATE TABLE validate_headers_log(height INTEGER PRIMARY KEY,ok INTEGER,hash BLOB);"
               "CREATE TABLE utxo_apply_log(height INTEGER PRIMARY KEY,ok INTEGER,status TEXT);"
               "CREATE TABLE utxo_apply_delta(height INTEGER PRIMARY KEY,branch_hash BLOB);");
}

static bool bf_body(struct ballot_fixture *f)
{
    struct block *b = &f->block;
    f->hash[0] = chain_params_get()->consensus.hashGenesisBlock;
    b->header.nVersion = 4;
    b->header.nTime = 1234;
    b->header.nBits = 0x2000ffff;
    b->header.hashPrevBlock = f->hash[0];
    b->num_vtx = 1;
    b->vtx = calloc(1, sizeof(*b->vtx));
    if (!b->vtx)
        return false;
    transaction_init(&b->vtx[0]);
    if (!transaction_alloc(&b->vtx[0], 1, 1))
        return false;
    outpoint_set_null(&b->vtx[0].vin[0].prevout);
    b->vtx[0].vin[0].sequence = 0xffffffff;
    b->vtx[0].vout[0].value = 0;
    unsigned char payload[69] = {'Z', '2', '3', 'V', 1};
    if (!bf_catalog(f, payload + 5))
        return false;
    payload[37] = 5;
    struct script *sp = &b->vtx[0].vout[0].script_pub_key;
    if (!script_push_op(sp, OP_RETURN) || !script_push_data(sp, payload, sizeof(payload)))
        return false;
    transaction_compute_hash(&b->vtx[0]);
    b->header.hashMerkleRoot = b->vtx[0].hash;
    b->header.hashFinalSaplingRoot.data[0] = 0x13;
    b->header.hashFinalSaplingRoot.data[31] = 0xa2;
    block_header_get_hash(&b->header, &f->hash[1]);
    f->hash[2].data[0] = 19;
    f->hash[3].data[0] = 20;
    disk_block_pos_init(&f->pos);
    return write_block_to_disk(b, &f->pos, f->dir, chain_params_get()->pchMessageStart);
}

static bool bf_index(struct ballot_fixture *f)
{
    for (int h = 0; h < 4; h++) {
        block_index_init(&f->index[h]);
        f->index[h].nHeight = h;
        f->index[h].hashBlock = f->hash[h];
        f->index[h].phashBlock = &f->index[h].hashBlock;
        f->index[h].pprev = h ? &f->index[h - 1] : NULL;
        if (!block_map_insert(&f->ms.map_block_index, f->index[h].phashBlock, &f->index[h]) ||
            !bf_hash_row(
                f->db,
                "INSERT INTO tip_finalize_log(height,status,ok,tip_hash) VALUES(?,'anchor',1,?)", h,
                &f->hash[h]))
            return false;
    }
    f->index[1].hashFinalSaplingRoot = f->block.header.hashFinalSaplingRoot;
    block_index_disk_pos_store(&f->index[1], f->pos.nFile, f->pos.nPos);
    block_index_status_fetch_or(&f->index[1], BLOCK_HAVE_DATA);
    return true;
}

static bool bf_receipts(struct ballot_fixture *f)
{
    sqlite3 *db = f->db;
    const struct uint256 *hash = &f->hash[1];
    return bf_hash_row(db, "INSERT INTO header_admit_log VALUES(?,?)", 1, hash) &&
           bf_hash_row(db, "INSERT INTO validate_headers_log(height,ok,hash) VALUES(?,1,?)", 1,
                       hash) &&
           bf_hash_row(db, "INSERT INTO utxo_apply_delta VALUES(?,?)", 1, hash) &&
           bf_hash_row(db,
                       "INSERT INTO script_validate_log(height,status,ok,block_hash) "
                       "VALUES(?,'verified',1,?)",
                       1, hash) &&
           bf_hash_row(db,
                       "INSERT INTO proof_validate_log(height,status,ok,block_hash) "
                       "VALUES(?,'verified',1,?)",
                       1, hash) &&
           bf_sql(db, "INSERT INTO utxo_apply_log VALUES(1,1,'verified'); INSERT OR REPLACE INTO "
                      "stage_cursor(name,cursor,updated_at) VALUES('tip_finalize',1,1);");
}

static bool bf_setup(struct ballot_fixture *f, bool research)
{
    block_init(&f->block);
    if (progress_store_db())
        return false;
    test_make_tmpdir(f->dir, sizeof(f->dir), "ballot_rpc", "integration");
    snprintf(f->blocks, sizeof(f->blocks), "%s/blocks", f->dir);
    if (mkdir(f->blocks, 0700) || !progress_store_open(f->dir))
        return false;
    f->store_open = true;
    f->db = progress_store_db();
    if (research) {
        if (!chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) return false;
    } else {
        chain_params_select(CHAIN_REGTEST);
    }
    main_state_init(&f->ms);
    f->ms_ready = true;
    rpc_table_init(&f->table);
    register_blockchain_rpc_commands(&f->table);
    set_rpc_warmup_finished();
    rpc_blockchain_set_state(&f->ms, NULL, f->dir);
    return f->db && bf_schema(f) && bf_body(f) && bf_index(f) && bf_receipts(f);
}

static bool bf_advance(struct ballot_fixture *f, int height)
{
    if (!active_chain_move_window_tip(&f->ms.chain_active, &f->index[height]))
        return false;
    reducer_frontier_provable_tip_set(height);
    char sql[128];
    snprintf(sql, sizeof(sql), "UPDATE stage_cursor SET cursor=%d WHERE name='tip_finalize'",
             height ? height : 1);
    return bf_sql(f->db, sql);
}

static bool bf_positive_cases(struct ballot_fixture *f)
{
    char scheduled[96];
    snprintf(scheduled, sizeof(scheduled), "[8,20,30,3,0,\"%s\"]", f->catalog_hex);
    if (!bf_advance(f, 0) || !bf_status(f, scheduled, "raw_parameters", "scheduled", 0) || !bf_call(f, "voting", 0) || !bf_advance(f, 1) ||
        !bf_call(f, "locked_in", 1))
        return false;
    /* A finalized row at h0 witnesses h1, not genesis. */
    if (!bf_hash_row(f->db,
                     "UPDATE tip_finalize_log SET status='finalized',tip_hash=?2 WHERE height=?1",
                     0, &f->hash[1]) ||
        !bf_call(f, "locked_in", 1))
        return false;
    return bf_advance(f, 2) && bf_call(f, "locked_in", 1) && bf_advance(f, 3) &&
           bf_call(f, "active", 1);
}

/* Both catalog forms must identify the selected sorted slot, in lowercase. */
static bool bf_selected_revision(struct ballot_fixture *f, const char *raw)
{
    struct json_value params = {0}, result = {0};
    bool ok = json_read(&params, raw, strlen(raw)) &&
        rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    const struct json_value *v = json_get(&result, "rule_revision");
    ok = ok && v && v->type == JSON_STR && !strcmp(json_get_str(v),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") &&
        json_get_int(json_get(&result, "slot")) == 2;
    json_free(&params); json_free(&result);
    return ok;
}

static bool bf_selected_revisions(struct ballot_fixture *f)
{
    char supplied[sizeof fixture_catalog];
    memcpy(supplied, fixture_catalog, sizeof supplied);
    char *last = strrchr(supplied, ',');
    if (!last || strcmp(last, ",0]")) return false;
    last[1] = '2';
    return bf_selected_revision(f, supplied) && bf_selected_revision(f, "[2]");
}

static bool bf_catalog_row_check(const struct json_value *rows, size_t i)
{
    const struct json_value *row = json_at(rows, i);
    const char *phase = json_get_str(json_get(row, "phase_of_next_block"));
    const char *revision = json_get_str(json_get(row, "rule_revision"));
    char expected_revision[65];
    memset(expected_revision, i == 2 ? 'a' : (int)('1' + i), 64);
    expected_revision[64] = '\0';
    return revision && !strcmp(revision, expected_revision) &&
        json_get_int(json_get(row, "slot")) == (int64_t)i &&
        json_get_int(json_get(row, "activation")) == (int64_t)(4 + i) &&
        json_get_int(json_get(row, "votes")) == (i == 1 ? 0 : 1) && phase &&
        !strcmp(phase, i == 0 ? "active" : i == 1 ? "expired" : "locked_in");
}

static bool bf_catalog_status(struct ballot_fixture *f, bool expected)
{
    struct json_value params = {0}, result = {0};
    json_set_array(&params);
    bool ok = rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    bool pass = ok == expected;
    if (expected && ok) {
        const struct json_value *rows = json_get(&result, "proposals");
        pass = rows && json_size(rows) == 3 &&
            json_get(&result, "rules_bound") && !json_get_bool(json_get(&result, "rules_bound")) &&
            json_get_int(json_get(&result, "parent_height")) == 3 &&
            json_get_int(json_get(&result, "next_height")) == 4 &&
            json_get(&result, "required_votes") &&
            json_get_int(json_get(&result, "required_votes")) == 1 &&
            !strcmp(json_get_str(json_get(&result, "catalog")), f->catalog_hex);
        for (size_t i = 0; pass && i < 3; i++)
            pass = bf_catalog_row_check(rows, i);
    }
    json_free(&params); json_free(&result);
    return pass;
}

static bool bf_catalog_limit(struct ballot_fixture *f)
{
    struct miner_signal_catalog_pin pin = f->pin;
    pin.count = 256;
    for (size_t i = 0; i < pin.count; i++) {
        memset(pin.entries[i].rule_revision, 0, 32);
        pin.entries[i].rule_revision[0] = (uint8_t)i;
        pin.entries[i].activation = 4;
    }
    struct miner_signal_catalog catalog = {
        .start = pin.start, .window = pin.window, .count = pin.count, .entries = pin.entries
    };
    memcpy(catalog.network_id, pin.network_id, 32);
    memcpy(catalog.genesis, pin.genesis, 32);
    struct miner_signal_schedule schedule;
    if (!miner_signal_catalog_select(&catalog, 0, &schedule).ok) return false;
    memcpy(pin.digest, schedule.catalog, 32);
    rpc_blockchain_set_ballot_catalog_pin(&pin);
    struct json_value params = {0}, result = {0};
    json_set_array(&params);
    bool ok = rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    const struct json_value *rows = json_get(&result, "proposals");
    ok = ok && json_get(&result, "required_votes") &&
        json_get_int(json_get(&result, "required_votes")) == 1 && rows && json_size(rows) == 256 &&
        json_get_int(json_get(json_at(rows, 255), "slot")) == 255;
    json_free(&result);
    pin.digest[0] ^= 1;
    ok = ok && !rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    pin.count = 257;
    ok = ok && !rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    json_free(&params); json_free(&result);
    rpc_blockchain_set_ballot_catalog_pin(&f->pin);
    return ok;
}

/* A self-consistent pin from a different chain must never select a slot. */
static bool bf_foreign_pin(struct ballot_fixture *f)
{
    struct json_value params = {0};
    struct miner_signal_catalog_pin foreign = {0};
    chain_params_select(CHAIN_TESTNET);
    bool ok = json_read(&params, fixture_catalog, sizeof(fixture_catalog) - 1) &&
        miner_signal_catalog_pin_parse(json_at(&params, 0), json_at(&params, 1),
            json_at(&params, 2), json_at(&params, 3),
            chain_params_get()->consensus.hashGenesisBlock.data, &foreign).ok;
    chain_params_select(CHAIN_REGTEST);
    struct miner_signal_schedule selected;
    ok = ok && miner_signal_catalog_pin_select(&foreign, 0, &selected).ok &&
        memcmp(foreign.genesis, chain_params_get()->consensus.hashGenesisBlock.data, 32);
    rpc_blockchain_set_ballot_catalog_pin(&foreign);
    ok = ok && bf_catalog_status(f, false) && bf_status(f, "[0]", NULL, NULL, 0) &&
        bf_status(f, fixture_catalog, "supplied_catalog", "active", 1) &&
        bf_status(f, f->raw_schedule, "raw_parameters", "active", 1);
    rpc_blockchain_set_ballot_catalog_pin(&f->pin);
    json_free(&params);
    return ok;
}

static bool bf_negative_cases(struct ballot_fixture *f)
{
    sqlite3 *db = f->db;
    if (!bf_sql(db, "UPDATE proof_validate_log SET block_hash=zeroblob(32) WHERE height=1") ||
        !bf_call(f, NULL, 0) || !bf_catalog_status(f, false) ||
        !bf_hash_row(db, "UPDATE proof_validate_log SET block_hash=?2 WHERE height=?1", 1,
                     &f->hash[1]) ||
        !bf_sql(db, "DELETE FROM script_validate_log WHERE height=1") ||
        !bf_call(f, NULL, 0) ||
        !bf_hash_row(
            db,
            "INSERT INTO script_validate_log(height,status,ok,block_hash) VALUES(?,'verified',1,?)",
            1, &f->hash[1]))
        return false;
    block_index_disk_pos_store(&f->index[1], 999999, 8);
    if (!bf_call(f, NULL, 0) || !bf_catalog_status(f, false))
        return false;
    block_index_disk_pos_store(&f->index[1], f->pos.nFile, f->pos.nPos + 1);
    return bf_call(f, NULL, 0);
}

/* Query the registered RPCs, not the formatter in isolation. */
static bool bf_membership_rpc(struct ballot_fixture *f, const char *method,
                              const struct uint256 *hash, int confirmations,
                              const struct uint256 *successor)
{
    char hex[65], next_hex[65];
    uint256_get_hex(hash, hex);
    struct json_value params = {0}, arg = {0}, result = {0};
    json_set_array(&params);
    json_set_str(&arg, hex);
    bool ok = json_push_back(&params, &arg) &&
              rpc_table_execute(&f->table, method, &params, &result);
    const char *root = json_get_str(json_get(&result, "finalsaplingroot"));
    const char *want_root = uint256_eq(hash, &f->hash[1])
        ? "a200000000000000000000000000000000000000000000000000000000000013"
        : "a200000000000000000000000000000000000000000000000000000000000014";
    ok = ok && !strcmp(root, want_root);
    const struct json_value *count = json_get(&result, "confirmations");
    const struct json_value *next_value = json_get(&result, "nextblockhash");
    ok = ok && count && count->type == JSON_INT && json_get_int(count) == confirmations;
    if (successor) {
        uint256_get_hex(successor, next_hex);
        ok = ok && next_value && next_value->type == JSON_STR &&
             !strcmp(json_get_str(next_value), next_hex);
    } else {
        ok = ok && !next_value;
    }
    json_free(&result); json_free(&arg); json_free(&params);
    return ok;
}

static bool bf_nested_transaction(const struct json_value *tx)
{
    return tx->type == JSON_OBJ && !json_get(tx, "confirmations") &&
           !json_get(tx, "blockhash") && json_size(json_get(tx, "vin")) == 1 &&
           json_size(json_get(tx, "vout")) == 1;
}

static bool bf_block_transactions(struct ballot_fixture *f, const struct uint256 *hash)
{
    char block_hex[65], tx_hex[65];
    uint256_get_hex(hash, block_hex);
    uint256_get_hex(&f->block.vtx[0].hash, tx_hex);
    for (int verbosity = 1; verbosity <= 2; verbosity++) {
        struct json_value params = {0}, arg = {0}, result = {0};
        json_set_array(&params);
        json_set_str(&arg, block_hex);
        bool ok = json_push_back(&params, &arg);
        json_set_int(&arg, verbosity);
        ok = ok && json_push_back(&params, &arg) &&
             rpc_table_execute(&f->table, "getblock", &params, &result);
        const struct json_value *rows = json_get(&result, "tx");
        const struct json_value *tx = json_at(rows, 0);
        ok = ok && json_size(rows) == 1 && tx;
        if (ok && verbosity == 2) {
            ok = bf_nested_transaction(tx);
            tx = json_get(tx, "txid");
        }
        ok = ok && tx && tx->type == JSON_STR && !strcmp(json_get_str(tx), tx_hex);
        json_free(&result); json_free(&arg); json_free(&params);
        if (!ok) return false;
    }
    return true;
}

static bool bf_membership_pair(struct ballot_fixture *f, const struct uint256 *hash,
                               int confirmations, const struct uint256 *successor)
{
    return bf_membership_rpc(f, "getblockheader", hash, confirmations, NULL) &&
           bf_membership_rpc(f, "getblock", hash, confirmations, successor) &&
           bf_block_transactions(f, hash);
}

static bool bf_membership_cases(struct ballot_fixture *f)
{
    /* Two distinct height-1 bodies share genesis; the finalized tip extends
     * f->index[1], not the side block. Both bodies are locally readable. */
    struct block side = f->block;
    side.header.nTime++;
    side.header.hashFinalSaplingRoot.data[0] = 0x14;
    struct uint256 side_hash;
    block_header_get_hash(&side.header, &side_hash);
    struct disk_block_pos pos;
    struct disk_block_pos original = f->pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(&side, &pos, f->dir, chain_params_get()->pchMessageStart)) return false;
    if (f->pos.nFile != original.nFile || f->pos.nPos != original.nPos ||
        (pos.nFile == original.nFile && pos.nPos == original.nPos)) return false;
    block_index_init(&f->side_index);
    f->side_index.nHeight = 1;
    f->side_index.hashBlock = side_hash;
    f->side_index.hashFinalSaplingRoot = side.header.hashFinalSaplingRoot;
    f->side_index.phashBlock = &f->side_index.hashBlock;
    f->side_index.pprev = &f->index[0];
    block_index_disk_pos_store(&f->side_index, pos.nFile, pos.nPos);
    block_index_status_fetch_or(&f->side_index, BLOCK_HAVE_DATA);
    if (!block_map_insert(&f->ms.map_block_index, &side_hash, &f->side_index) ||
        !bf_advance(f, 3)) return false;
    if (!bf_membership_pair(f, &f->hash[1], 3, &f->hash[2]) ||
        !bf_membership_pair(f, &side_hash, -1, NULL)) return false;
    /* No finalized witness means unknown, not a side-chain assertion. */
    if (!bf_sql(f->db, "DELETE FROM tip_finalize_log WHERE height=3") ||
        !bf_membership_pair(f, &f->hash[1], 0, NULL) ||
        !bf_hash_row(f->db, "INSERT INTO tip_finalize_log(height,status,ok,tip_hash) "
                    "VALUES(?,'anchor',1,?)", 3, &f->hash[3])) return false;
    /* A sparse ancestor chain also stays unknown, with no guessed successor. */
    f->index[2].pprev = NULL;
    bool sparse_ok = bf_membership_pair(f, &f->hash[1], 0, NULL);
    f->index[2].pprev = &f->index[1];
    return sparse_ok;
}

/* A different parent branch has been published after the voting window.
 * The old window's receipts and body still agree with each other. */
static bool bf_window_branch(struct ballot_fixture *f)
{
    const char *update = "UPDATE tip_finalize_log SET tip_hash=?2 WHERE height=?1";
    struct block_index *prev = &f->side_index;
    for (int h = 2; h <= 3; h++) {
        struct block_index *entry = &f->side_tail[h - 2];
        block_index_init(entry);
        entry->nHeight = h;
        entry->hashBlock.data[0] = (uint8_t)(40 + h);
        entry->phashBlock = &entry->hashBlock;
        entry->pprev = prev;
        if (!block_map_insert(&f->ms.map_block_index, entry->phashBlock, entry) ||
            !bf_hash_row(f->db, update, h, entry->phashBlock)) return false;
        prev = entry;
    }
    if (!active_chain_move_window_tip(&f->ms.chain_active, prev)) return false;
    bool single_refused = bf_call(f, NULL, 0);
    bool batch_refused = bf_catalog_status(f, false);
    if (!single_refused || !batch_refused)
        fprintf(stderr, "wrong branch window: single refused=%d, catalog refused=%d\n",
                single_refused, batch_refused);
    for (int h = 2; h <= 3; h++)
        if (!bf_hash_row(f->db, update, h, &f->hash[h])) return false;
    return bf_advance(f, 3) && single_refused && batch_refused;
}

/* getblock verbosity wider than int must be refused as a parameter error.
 * Narrowing 64 bits with (int) wraps modulo 2^32: 2^32 selects raw mode and
 * 2^32+2 selects tx-detail mode, so a wrapped call answers a different
 * question than the caller asked. */
static bool bf_getblock_verbosity_refusal(struct ballot_fixture *f)
{
    static const long long wrap[] = { 2147483648LL, 4294967296LL, 4294967298LL };
    char hash_hex[65];
    uint256_get_hex(&f->hash[1], hash_hex);
    bool ok = true;
    for (size_t i = 0; i < sizeof(wrap) / sizeof(wrap[0]); i++) {
        char raw[160];
        if (snprintf(raw, sizeof(raw), "[\"%s\", %lld]", hash_hex, wrap[i]) >= (int)sizeof(raw))
            return false;
        struct json_value params = {0}, result = {0};
        bool parsed = json_read(&params, raw, strlen(raw));
        bool called = parsed && rpc_table_execute(&f->table, "getblock", &params, &result);
        const char *error = result.type == JSON_STR ? json_get_str(&result) : NULL;
        bool pass = !called && error && strstr(error, "out of integer range") != NULL;
        if (!pass)
            fprintf(stderr, "ballot RPC: getblock verbosity %lld not refused (called=%d)\n",
                    wrap[i], called);
        ok = ok && pass;
        json_free(&result);
        json_free(&params);
    }
    return ok;
}

/* rebuildsaplingtree must mark the in-memory tree loaded only when the
 * persisted node_state["sapling_tree"] blob parses completely. A corrupt
 * or truncated blob left the tree half-parsed but flagged loaded. */
static bool bf_rebuildsaplingtree_load_guard(struct ballot_fixture *f)
{
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    if (!node_db_open(&ndb, ":memory:"))
        return false;
    rpc_blockchain_set_node_db(&ndb);

    bool ok = true;
    struct json_value params = {0}, result = {0};
    json_init(&params);
    json_set_array(&params);

    /* One discriminant byte claiming a left hash that never arrives:
     * the deserializer must refuse it. */
    const uint8_t truncated[1] = { 0x01 };
    bool seeded = node_db_state_set(&ndb, "sapling_tree", truncated, sizeof(truncated));
    bool called = rpc_table_execute(&f->table, "rebuildsaplingtree", &params, &result);
    bool corrupt_refused = seeded && called && !f->ms.sapling_tree_loaded;
    if (!corrupt_refused)
        fprintf(stderr, "ballot RPC: corrupt sapling_tree blob still marked tree loaded\n");
    ok = ok && corrupt_refused;
    json_free(&result);

    /* Positive control: a complete (empty) tree serialization loads. */
    struct incremental_merkle_tree tree;
    sapling_tree_init(&tree);
    struct byte_stream blob;
    stream_init(&blob, 256);
    bool valid_seeded = incremental_tree_serialize(&tree, &blob) &&
          node_db_state_set(&ndb, "sapling_tree", blob.data, blob.size);
    json_init(&result);
    called = rpc_table_execute(&f->table, "rebuildsaplingtree", &params, &result);
    bool valid_loaded = valid_seeded && called && f->ms.sapling_tree_loaded;
    if (!valid_loaded)
        fprintf(stderr, "ballot RPC: valid sapling_tree blob did not load\n");
    ok = ok && valid_loaded;
    stream_free(&blob);
    json_free(&result);
    json_free(&params);

    rpc_blockchain_set_node_db(NULL);
    node_db_close(&ndb);
    return ok;
}

/* Both input-hardening guards, always executed: one refusal must never
 * mask the other's verdict. */
static bool bf_input_hardening_cases(struct ballot_fixture *f)
{
    bool verbosity = bf_getblock_verbosity_refusal(f);
    bool load_guard = bf_rebuildsaplingtree_load_guard(f);
    return verbosity && load_guard;
}

static bool bf_rules_bound(struct ballot_fixture *f, const char *raw, bool expected)
{
    struct json_value params = {0}, result = {0};
    bool ok = json_read(&params, raw, strlen(raw)) &&
        rpc_table_execute(&f->table, "getballotstatus", &params, &result);
    const struct json_value *bound = json_get(&result, "rules_bound");
    ok = ok && bound && bound->type == JSON_BOOL && json_get_bool(bound) == expected;
    json_free(&result);
    json_free(&params);
    return ok;
}

static bool bf_bound_status(struct ballot_fixture *f)
{
    return bf_advance(f, 3) &&
        bf_rules_bound(f, "[]", false) && bf_rules_bound(f, "[0]", false) &&
        research_rules_install(chain_params_get(), &f->pin) &&
        bf_rules_bound(f, "[]", true) && bf_rules_bound(f, "[0]", true);
}

static bool bf_cleanup(struct ballot_fixture *f)
{
    rpc_blockchain_set_ballot_catalog_pin(NULL);
    rpc_blockchain_set_state(NULL, NULL, NULL);
    if (f->ms_ready)
        main_state_free(&f->ms);
    if (f->store_open)
        progress_store_close();
    block_free(&f->block);
    bool ok = true;
    if (f->blocks[0]) {
        char path[600];
        snprintf(path, sizeof(path), "%s/blk00000.dat", f->blocks);
        if (unlink(path) && errno != ENOENT)
            ok = false;
        if (rmdir(f->blocks) && errno != ENOENT)
            ok = false;
    }
    if (f->dir[0])
        test_cleanup_tmpdir(f->dir);
    return ok;
}

bool rpc_ironwood_body_case(struct main_state *, struct rpc_table *, struct block_index *, const char *, bool);

static int ballot_integration_child(bool research)
{
    static struct ballot_fixture f;
    bool ok = bf_setup(&f, research);
    if (research)
        ok = ok && bf_bound_status(&f);
    else {
        ok = ok && bf_positive_cases(&f) && bf_membership_cases(&f) &&
              bf_window_branch(&f) && bf_selected_revisions(&f) && bf_catalog_status(&f, true) &&
              bf_catalog_limit(&f) && bf_foreign_pin(&f) &&
              bf_negative_cases(&f);
        ok = bf_input_hardening_cases(&f) && ok;
    }
    static struct block_index stored;
    ok = ok && rpc_ironwood_body_case(&f.ms, &f.table, &stored, f.blocks, research);
    if (!bf_cleanup(&f))
        ok = false;
    return ok ? 0 : 1;
}

int test_rpc_ballot_integration(void)
{
    for (int research = 0; research < 2; ++research) {
    pid_t child = fork();
    if (child < 0) {
        perror("ballot integration fork");
        return 1;
    }
    if (child == 0)
        _exit(ballot_integration_child(research != 0) == 0 ? 0 : 1);
    int status = 0;
    if (waitpid(child, &status, 0) != child)
        return 1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 1;
    }
    return 0;
}
#else
#include <stdio.h>
int test_rpc_ballot_integration(void)
{
    fprintf(stderr, "ballot RPC integration fixture: SKIP (requires fork)\n");
    return 0;
}
#endif
