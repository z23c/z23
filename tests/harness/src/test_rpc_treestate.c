/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * z_gettreestate coverage, called from test_rpc_chaininfo_nodb. Every block,
 * Sapling frontier and store row is a local fixture in an isolated tmpdir:
 * a testnet-shaped chain (Sapling active from height 20) whose provable tip
 * sits below the window tip, reducer anchor rows for two roots, one node.db
 * frontier copy, one root held nowhere and one side-chain block. */

#include "test/test_core.h"

#include "../../../engine/controllers/src/blockchain_controller_treestate.h"
#include "base/hex.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "controllers/blockchain_controller.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "jobs/reducer_frontier.h"
#include "json/json.h"
#include "models/database.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "sapling/incremental_merkle_tree.h"
#include "storage/anchor_kv.h"
#include "storage/progress_store.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RTS_CHECK(name, expr) do {                              \
    printf("rpc_treestate: %s... ", (name));                    \
    if (expr) { printf("OK\n"); }                               \
    else { printf("FAIL\n"); failures++; }                      \
} while (0)

#define RTS_BLOCKS 26
#define RTS_HSTAR 24

struct rts_fixture {
    char dir[256];
    struct main_state ms;
    struct node_db ndb;
    struct rpc_table table;
    struct uint256 hashes[RTS_BLOCKS + 1];
    struct block_index *b[RTS_BLOCKS];
    struct block_index *side;
    struct uint256 empty_root;
    bool ms_ready, ndb_ready;
};

/* `count` distinct small leaf commitments. */
static void rts_tree(struct incremental_merkle_tree *t, int count)
{
    sapling_tree_init(t);
    for (int i = 0; i < count; i++) {
        struct uint256 cm = {{(uint8_t)(i + 1), 0x37}};
        incremental_tree_append(t, &cm);
    }
}

static struct uint256 rts_root(int count)
{
    struct incremental_merkle_tree t;
    struct uint256 root;
    rts_tree(&t, count);
    incremental_tree_root(&t, &root);
    return root;
}

static struct block_index *rts_insert(struct rts_fixture *f, int slot,
                                      int height, struct block_index *prev,
                                      uint8_t tag)
{
    struct uint256 *hash = &f->hashes[slot];
    memset(hash, 0, sizeof(*hash));
    hash->data[0] = (uint8_t)height;
    hash->data[1] = tag;
    hash->data[31] = 0x5a;
    struct block_index *bi =
        chainstate_insert_block_index((struct chainstate *)&f->ms, hash);
    if (!bi || !bi->phashBlock)
        return NULL;
    bi->nHeight = height;
    bi->nTime = 1700000000u + (uint32_t)height * 150u;
    bi->nStatus = BLOCK_HAVE_DATA | BLOCK_VALID_SCRIPTS;
    bi->pprev = prev;
    return bi;
}

/* Header roots: zero before Sapling; 20 and 21 share the 2-leaf root, then
 * 3, 4, 5 and 6 leaves. The side block at 22 carries the 3-leaf root. */
static bool rts_build_chain(struct rts_fixture *f)
{
    static const int leaves[RTS_BLOCKS - 20] = { 2, 2, 3, 4, 5, 6 };
    main_state_init(&f->ms);
    f->ms_ready = true;
    struct block_index *prev = NULL;
    for (int h = 0; h < RTS_BLOCKS; h++) {
        f->b[h] = rts_insert(f, h, h, prev, 0x54);
        if (!f->b[h])
            return false;
        if (h >= 20)
            f->b[h]->hashFinalSaplingRoot = rts_root(leaves[h - 20]);
        prev = f->b[h];
    }
    f->side = rts_insert(f, RTS_BLOCKS, 22, f->b[21], 0x53);
    if (!f->side)
        return false;
    f->side->hashFinalSaplingRoot = rts_root(3);
    f->ms.pindex_best_header = f->b[RTS_BLOCKS - 1];
    return active_chain_move_window_tip(&f->ms.chain_active,
                                        f->b[RTS_BLOCKS - 1]);
}

static bool rts_set_copy_bytes(struct rts_fixture *f, const void *data,
                               size_t len)
{
    return node_db_state_set(&f->ndb, "sapling_tree", data, len);
}

static bool rts_set_copy_tree(struct rts_fixture *f, int count)
{
    struct incremental_merkle_tree t;
    struct byte_stream s;
    rts_tree(&t, count);
    stream_init(&s, 2048);
    bool ok = incremental_tree_serialize(&t, &s) &&
              rts_set_copy_bytes(f, s.data, s.size);
    stream_free(&s);
    return ok;
}

/* Anchor rows for the 2- and 3-leaf roots; the 4-leaf frontier lives only
 * in node.db; the 5-leaf root (height 24) is held nowhere. */
static bool rts_build_stores(struct rts_fixture *f)
{
    struct incremental_merkle_tree t2, t3;
    rts_tree(&t2, 2);
    rts_tree(&t3, 3);
    progress_store_close();
    if (!progress_store_open(f->dir))
        return false;
    sqlite3 *db = progress_store_db();
    bool ok = db && anchor_kv_ensure_schema(db) &&
              anchor_kv_initialize_history(db, 0) &&
              anchor_kv_add_tree(db, ANCHOR_POOL_SAPLING, &t2, 20) &&
              anchor_kv_add_tree(db, ANCHOR_POOL_SAPLING, &t3, 22);
    f->ndb_ready = ok && node_db_open(&f->ndb, ":memory:");
    return f->ndb_ready && rts_set_copy_tree(f, 4);
}

static bool rts_setup(struct rts_fixture *f)
{
    memset(f, 0, sizeof(*f));
    test_reset_shared_globals();
    test_make_tmpdir(f->dir, sizeof(f->dir), "rpc_treestate", "anchors");
    chain_params_select(CHAIN_TESTNET);
    struct incremental_merkle_tree empty;
    sapling_tree_init(&empty);
    incremental_tree_root(&empty, &f->empty_root);
    if (!rts_build_chain(f) || !rts_build_stores(f))
        return false;
    reducer_frontier_provable_tip_set(RTS_HSTAR);
    rpc_blockchain_set_state(&f->ms, NULL, NULL);
    rpc_blockchain_set_node_db(&f->ndb);
    rpc_table_init(&f->table);
    register_blockchain_rpc_commands(&f->table);
    set_rpc_warmup_finished();
    return true;
}

static void rts_teardown(struct rts_fixture *f)
{
    rpc_blockchain_set_node_db(NULL);
    rpc_blockchain_set_state(NULL, NULL, NULL);
    progress_store_close();
    if (f->ndb_ready)
        node_db_close(&f->ndb);
    if (f->ms_ready)
        main_state_free(&f->ms);
    reducer_frontier_provable_tip_reset();
    chain_params_select(CHAIN_MAIN);
    test_cleanup_tmpdir(f->dir);
    test_reset_shared_globals();
}

/* -- Calls ------------------------------------------------ */

static bool rts_exec(struct rts_fixture *f, const struct json_value *params,
                     struct json_value *res)
{
    json_init(res);
    return rpc_table_execute(&f->table, "z_gettreestate", params, res);
}

/* One-element params; kind 'i' = JSON int, 's' = JSON string. */
static bool rts_call1(struct rts_fixture *f, char kind, int64_t i,
                      const char *s, struct json_value *res)
{
    struct json_value params, arg;
    json_init(&params);
    json_init(&arg);
    json_set_array(&params);
    if (kind == 'i')
        json_set_int(&arg, i);
    else
        json_set_str(&arg, s);
    bool pushed = json_push_back(&params, &arg);
    bool ok = pushed && rts_exec(f, &params, res);
    json_free(&arg);
    json_free(&params);
    return ok;
}

static bool rts_str_is(const struct json_value *v, const char *want)
{
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return s && strcmp(s, want) == 0;
}

static bool rts_int_is(const struct json_value *v, int64_t want)
{
    return v && v->type == JSON_INT && json_get_int(v) == want;
}

/* finalState decodes exactly to a Sapling tree whose root is `root`. */
static bool rts_state_has_root(const char *hex, const struct uint256 *root)
{
    uint8_t bytes[ZCL_TREESTATE_MAX_STATE_BYTES];
    size_t n = hex ? strlen(hex) : 0;
    if (n == 0 || n % 2 || n / 2 > sizeof(bytes) ||
        !zcl_hex_decode_lower(hex, bytes, n / 2))
        return false;
    struct incremental_merkle_tree t;
    struct byte_stream s;
    struct uint256 got;
    sapling_tree_init(&t);
    stream_init_from_data(&s, bytes, n / 2);
    if (!incremental_tree_deserialize(&t, &s) || stream_remaining(&s) != 0)
        return false;
    incremental_tree_root(&t, &got);
    return uint256_eq(&got, root);
}

static bool rts_reply_matches(const struct json_value *res,
                              const struct block_index *bi,
                              const struct uint256 *root)
{
    char hash_hex[65], root_hex[65];
    uint256_get_hex(bi->phashBlock, hash_hex);
    uint256_get_hex(root, root_hex);
    const struct json_value *sap = json_get(res, "sapling");
    const struct json_value *c = sap ? json_get(sap, "commitments") : NULL;
    const struct json_value *state = c ? json_get(c, "finalState") : NULL;
    return c && rts_str_is(json_get(res, "network"), "test") &&
           rts_int_is(json_get(res, "height"), bi->nHeight) &&
           rts_str_is(json_get(res, "hash"), hash_hex) &&
           rts_int_is(json_get(res, "time"), (int64_t)bi->nTime) &&
           rts_str_is(json_get(c, "finalRoot"), root_hex) &&
           state && state->type == JSON_STR &&
           rts_state_has_root(json_get_str(state), root);
}

static bool rts_served(struct rts_fixture *f, char kind, int64_t i,
                       const char *s, int height, const struct uint256 *root)
{
    struct json_value res;
    bool ok = rts_call1(f, kind, i, s, &res) &&
              rts_reply_matches(&res, f->b[height], root);
    json_free(&res);
    return ok;
}

static bool rts_error_is(bool ok, const struct json_value *res, int code,
                         const char *needle)
{
    const struct json_value *msg = json_get(res, "message");
    const char *m = msg && msg->type == JSON_STR ? json_get_str(msg) : NULL;
    return !ok && res->type == JSON_OBJ &&
           rts_int_is(json_get(res, "code"), code) &&
           !json_get(res, "sapling") && m && (!needle || strstr(m, needle));
}

static bool rts_refused(struct rts_fixture *f, char kind, int64_t i,
                        const char *s, int code, const char *needle)
{
    struct json_value res;
    bool ok = rts_call1(f, kind, i, s, &res);
    bool match = rts_error_is(ok, &res, code, needle);
    json_free(&res);
    return match;
}

static bool rts_refused_raw(struct rts_fixture *f,
                            const struct json_value *params, int code)
{
    struct json_value res;
    bool ok = rts_exec(f, params, &res);
    bool match = rts_error_is(ok, &res, code, NULL);
    json_free(&res);
    return match;
}

/* -- Cases ------------------------------------------------ */

static int rts_case_served(struct rts_fixture *f)
{
    int failures = 0;
    char hex22[65], hex23[65];
    struct uint256 r2 = rts_root(2), r3 = rts_root(3), r4 = rts_root(4);
    uint256_get_hex(f->b[22]->phashBlock, hex22);
    uint256_get_hex(f->b[23]->phashBlock, hex23);
    const struct rpc_command *cmd = rpc_table_find(&f->table, "z_gettreestate");
    RTS_CHECK("registered read-only (safe mode)", cmd && cmd->ok_safe_mode);
    int64_t changes = sqlite3_total_changes64(f->ndb.db);
    RTS_CHECK("JSON int height 20 serves anchor frontier",
              rts_served(f, 'i', 20, NULL, 20, &r2));
    RTS_CHECK("decimal string height \"21\" serves shared root",
              rts_served(f, 's', 0, "21", 21, &r2));
    RTS_CHECK("64-hex hash serves block 22 frontier",
              rts_served(f, 's', 0, hex22, 22, &r3));
    RTS_CHECK("hash of block 23 serves verified node.db copy",
              rts_served(f, 's', 0, hex23, 23, &r4));
    RTS_CHECK("pre-Sapling height 10 serves empty tree",
              rts_served(f, 'i', 10, NULL, 10, &f->empty_root));
    RTS_CHECK("genesis \"0\" serves empty tree",
              rts_served(f, 's', 0, "0", 0, &f->empty_root));
    int64_t rows = -1;
    RTS_CHECK("reads mutate neither node.db nor anchor rows",
              sqlite3_total_changes64(f->ndb.db) == changes &&
              anchor_kv_row_count(progress_store_db(), ANCHOR_POOL_SAPLING,
                                  &rows) && rows == 2);
    return failures;
}

static int rts_case_empty_state(struct rts_fixture *f)
{
    int failures = 0;
    struct json_value res;
    bool ok = rts_call1(f, 'i', 19, NULL, &res);
    const struct json_value *sap = ok ? json_get(&res, "sapling") : NULL;
    const struct json_value *c = sap ? json_get(sap, "commitments") : NULL;
    RTS_CHECK("pre-Sapling finalState is exactly 000000",
              c && rts_str_is(json_get(c, "finalState"), "000000"));
    json_free(&res);
    ok = rpc_z_gettreestate(NULL, true, &res);
    RTS_CHECK("help names the method", ok && res.type == JSON_STR &&
              strstr(json_get_str(&res), "z_gettreestate") != NULL);
    json_free(&res);
    return failures;
}

static int rts_case_bad_text(struct rts_fixture *f)
{
    static char nonhex64[65], long65[66];
    memset(nonhex64, '0', 64);
    nonhex64[0] = 'z';
    memset(long65, '1', 65);
    const char *bad[] = {
        "", "-1", "+20", " 20", "20 ", "abc", "0x14", "1e3", "20.0",
        "99999999999999999999999", nonhex64, long65,
    };
    int failures = 0;
    bool all = true;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        bool r = rts_refused(f, 's', 0, bad[i], RPC_INVALID_PARAMS, NULL);
        if (!r)
            printf("rpc_treestate: refused text %zu not INVALID_PARAMS\n", i);
        all = all && r;
    }
    RTS_CHECK("malformed text parameters refused INVALID_PARAMS", all);
    RTS_CHECK("negative JSON int refused INVALID_PARAMS",
              rts_refused(f, 'i', -1, NULL, RPC_INVALID_PARAMS,
                          "non-negative"));
    return failures;
}

static int rts_case_bad_shape(struct rts_fixture *f)
{
    int failures = 0;
    struct json_value params, a, b;
    json_init(&params);
    json_init(&a);
    json_init(&b);
    json_set_array(&params);
    RTS_CHECK("missing parameter refused",
              rts_refused_raw(f, &params, RPC_INVALID_PARAMS));
    json_set_bool(&a, true);
    json_push_back(&params, &a);
    RTS_CHECK("JSON bool refused", rts_refused_raw(f, &params, RPC_INVALID_PARAMS));
    json_free(&params);
    json_init(&params);
    json_set_array(&params);
    json_set_real(&b, 20.5);
    json_push_back(&params, &b);
    RTS_CHECK("JSON real refused", rts_refused_raw(f, &params, RPC_INVALID_PARAMS));
    json_push_back(&params, &b);
    RTS_CHECK("two parameters refused",
              rts_refused_raw(f, &params, RPC_INVALID_PARAMS));
    json_free(&params);
    json_free(&a);
    json_free(&b);
    return failures;
}

static int rts_case_unknown(struct rts_fixture *f)
{
    int failures = 0;
    char above[65], side[65];
    uint256_get_hex(f->b[RTS_HSTAR + 1]->phashBlock, above);
    uint256_get_hex(f->side->phashBlock, side);
    RTS_CHECK("height above provable tip refused",
              rts_refused(f, 'i', RTS_HSTAR + 1, NULL, RPC_INVALID_PARAMS,
                          "out of range"));
    RTS_CHECK("string height above provable tip refused",
              rts_refused(f, 's', 0, "25", RPC_INVALID_PARAMS, "out of range"));
    RTS_CHECK("INT64_MAX height refused",
              rts_refused(f, 'i', INT64_MAX, NULL, RPC_INVALID_PARAMS, NULL));
    RTS_CHECK("hash above provable tip refused",
              rts_refused(f, 's', 0, above, RPC_INVALID_ADDRESS_OR_KEY,
                          "not found"));
    RTS_CHECK("side-chain hash refused",
              rts_refused(f, 's', 0, side, RPC_INVALID_ADDRESS_OR_KEY,
                          "not found"));
    char unknown[65];
    memset(unknown, 'e', 64);
    unknown[64] = '\0';
    RTS_CHECK("unknown hash refused",
              rts_refused(f, 's', 0, unknown, RPC_INVALID_ADDRESS_OR_KEY,
                          "not found"));
    return failures;
}

static int rts_case_unverifiable(struct rts_fixture *f)
{
    int failures = 0;
    RTS_CHECK("historical frontier held nowhere fails closed",
              rts_refused(f, 'i', 24, NULL, RPC_DATABASE_ERROR, "not held"));
    struct uint256 saved = f->b[21]->hashFinalSaplingRoot;
    memset(&f->b[21]->hashFinalSaplingRoot, 0, sizeof(saved));
    RTS_CHECK("post-Sapling zero header root fails closed",
              rts_refused(f, 'i', 21, NULL, RPC_DATABASE_ERROR,
                          "unavailable"));
    f->b[21]->hashFinalSaplingRoot = saved;
    f->b[10]->hashFinalSaplingRoot = rts_root(2);
    RTS_CHECK("pre-Sapling non-empty header root fails closed",
              rts_refused(f, 'i', 10, NULL, RPC_DATABASE_ERROR, "non-empty"));
    memset(&f->b[10]->hashFinalSaplingRoot, 0, sizeof(saved));
    static const uint8_t junk[] = { 0x01, 0x02 };
    RTS_CHECK("undecodable node.db copy fails closed",
              rts_set_copy_bytes(f, junk, sizeof(junk)) &&
              rts_refused(f, 'i', 23, NULL, RPC_DATABASE_ERROR, "not held"));
    return failures;
}

static bool rts_tamper_row(const struct uint256 *key, const void *blob,
                           int len)
{
    sqlite3_stmt *st = NULL;
    sqlite3 *db = progress_store_db();
    bool ok = db && sqlite3_prepare_v2(db,
        "UPDATE sapling_anchors SET tree=? WHERE anchor=?", -1, &st,
        NULL) == SQLITE_OK &&
        sqlite3_bind_blob(st, 1, blob, len, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_blob(st, 2, key->data, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(st);
    return ok;
}

/* A row whose blob is another root's verified frontier passes the anchor
 * store's blob memo; the handler's own root check must still refuse it. */
static int rts_case_corrupt_row(struct rts_fixture *f)
{
    int failures = 0;
    struct incremental_merkle_tree t2;
    struct byte_stream s;
    struct uint256 r2 = rts_root(2), r3 = rts_root(3);
    rts_tree(&t2, 2);
    stream_init(&s, 2048);
    bool enc = incremental_tree_serialize(&t2, &s);
    RTS_CHECK("2-leaf frontier verified before tamper",
              enc && rts_served(f, 'i', 20, NULL, 20, &r2));
    RTS_CHECK("swapped frontier row fails closed on root mismatch",
              rts_tamper_row(&r3, s.data, (int)s.size) &&
              rts_refused(f, 'i', 22, NULL, RPC_DATABASE_ERROR,
                          "does not match"));
    static const uint8_t junk[] = { 0x01, 0xff };
    RTS_CHECK("undecodable frontier row fails closed",
              rts_tamper_row(&r3, junk, (int)sizeof(junk)) &&
              rts_refused(f, 'i', 22, NULL, RPC_DATABASE_ERROR, "corrupt"));
    stream_free(&s);
    return failures;
}

int run_rpc_treestate_checks(void);
int run_rpc_treestate_checks(void)
{
    printf("\n=== z_gettreestate Sapling frontier RPC ===\n");
    int failures = 0;
    static struct rts_fixture f;
    bool up = rts_setup(&f);
    RTS_CHECK("fixture: chain, anchor rows and node.db copy", up);
    if (up) {
        failures += rts_case_served(&f);
        failures += rts_case_empty_state(&f);
        failures += rts_case_bad_text(&f);
        failures += rts_case_bad_shape(&f);
        failures += rts_case_unknown(&f);
        failures += rts_case_unverifiable(&f);
        failures += rts_case_corrupt_row(&f);
    }
    rts_teardown(&f);
    return failures;
}
