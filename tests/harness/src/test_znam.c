/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for ZCL Names (ZNAM) — parser, builder, validator, DB persistence,
 * and the name_update/name_transfer/name_renew/name_set_record/
 * name_set_text RPC write surface (engine/controllers/src/name_controller.c). */

#include "test/test_core.h"
#include "models/database.h"
#include "models/znam.h"
#include "overlay/overlay_codec.h"
#include "controllers/name_controller.h"
#include "rpc/server.h"
#include "json/json.h"
#include "wallet/wallet.h"
#include "services/zslp_command_service.h"
#include "script/standard.h"
#include "chain/chainparams.h"
#include "keys/key_io.h"
#include "validation/txmempool.h"
#include "validation/main_state.h"
#include "coins/coins_view.h"
#include "platform/clock.h"
#include <inttypes.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

static bool znam_text_refusal(struct node_db *ndb, const char *name,
                              const char *key, const char *value,
                              const char *diagnostic)
{
    FILE *capture = tmpfile();
    if (!capture) return false;
    int saved = dup(STDERR_FILENO);
    if (saved < 0) { fclose(capture); return false; }
    bool ok = false;
    if (fflush(stderr) == 0 && dup2(fileno(capture), STDERR_FILENO) >= 0) {
        bool refused = !db_znam_text_save(ndb, name, key, value);
        int flushed = fflush(stderr);
        int restored = dup2(saved, STDERR_FILENO);
        char log[512] = {0};
        if (fseek(capture, 0, SEEK_SET) == 0) {
            size_t n = fread(log, 1, sizeof(log) - 1, capture);
            log[n] = '\0';
            ok = refused && flushed == 0 && restored >= 0 &&
                 !ferror(capture) && strstr(log, diagnostic) != NULL;
        }
    }
    if (close(saved) != 0) ok = false;
    if (fclose(capture) != 0) ok = false;
    return ok;
}

static bool znam_text_input_bounds(struct node_db *ndb)
{
    char name[ZNAM_NAME_MAX + 2], key[ZNAM_TEXT_KEY_MAX + 2];
    char value[ZNAM_TEXT_VAL_MAX + 2], out[ZNAM_TEXT_VAL_MAX + 1];
    memset(name, 'a', sizeof(name) - 1); name[sizeof(name) - 1] = '\0';
    memset(key, 'k', sizeof(key) - 1); key[sizeof(key) - 1] = '\0';
    memset(value, 'v', sizeof(value) - 1); value[sizeof(value) - 1] = '\0';
    const char *diagnostics[] = {
        "db_znam_text_save: name exceeds ZNAM_NAME_MAX",
        "db_znam_text_save: key exceeds ZNAM_TEXT_KEY_MAX",
        "db_znam_text_save: value exceeds ZNAM_TEXT_VAL_MAX"
    };
    for (size_t i = 0; i < 3; ++i) {
        name[ZNAM_NAME_MAX] = '\0';
        key[ZNAM_TEXT_KEY_MAX] = '\0';
        value[ZNAM_TEXT_VAL_MAX] = '\0';
        if (!db_znam_text_save(ndb, name, key, "old")) return false;
        if (i == 0) name[ZNAM_NAME_MAX] = 'a';
        if (i == 1) key[ZNAM_TEXT_KEY_MAX] = 'k';
        if (i == 2) value[ZNAM_TEXT_VAL_MAX] = 'v';
        bool refused = znam_text_refusal(ndb, name, key, value, diagnostics[i]);
        name[ZNAM_NAME_MAX] = '\0';
        key[ZNAM_TEXT_KEY_MAX] = '\0';
        if (!refused) return false;
        if (!db_znam_text_get(ndb, name, key, out, sizeof(out))) return false;
        if (strcmp(out, "old") != 0) return false;
    }
    value[ZNAM_TEXT_VAL_MAX] = '\0';
    const char *accepted[] = { value, NULL, "" };
    const char *expected[] = { value, "", "" };
    for (size_t i = 0; i < 3; ++i) {
        if (!db_znam_text_save(ndb, name, key, accepted[i])) return false;
        if (!db_znam_text_get(ndb, name, key, out, sizeof(out))) return false;
        if (strcmp(out, expected[i]) != 0) return false;
    }
    return true;
}

static int znam_text_save_bounds(void);

static int znam_text_input_bounds_report(struct node_db *ndb)
{
    bool ok = znam_text_input_bounds(ndb);
    printf("znam DB text input bounds and unchanged prefix row... %s\n",
           ok ? "OK" : "FAIL");
    return !ok + znam_text_save_bounds();
}

static int znam_count_step_interrupted(void *stmt)
{
    (void)stmt;
    return SQLITE_INTERRUPT;
}

/* Deliberately corrupt a saved fixture row: the C-string save API cannot
 * create these stored values. Keep explicit TEXT extents for embedded NUL. */
static int znam_addr_get_invalid_cases(struct node_db *ndb)
{
    static const struct {
        const char *value;
        int bytes;
        size_t max;
    } cases[] = {
        {"a\0b", 3, 2},
        {"a\0b", 3, 8},
        {"\xc0\xaf", 2, 8},
        {NULL, 0, 8},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        sqlite3_stmt *s = NULL;
        int rc = sqlite3_prepare_v2(ndb->db,
            "UPDATE znam_addr_records SET address=? WHERE name='addr-bounds'",
            -1, &s, NULL);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(s, 1, cases[i].value, cases[i].bytes,
                                   SQLITE_STATIC);
        if (rc == SQLITE_OK) rc = sqlite3_step(s);
        int final_rc = sqlite3_finalize(s);
        if (rc != SQLITE_DONE || final_rc != SQLITE_OK ||
            sqlite3_changes(ndb->db) != 1) {
            printf("znam DB addr invalid fixture %zu... FAIL\n", i);
            failures++;
            continue;
        }
        char out[8], expected[8];
        memset(out, '!', sizeof(out));
        memset(expected, '!', sizeof(expected));
        bool got = db_znam_addr_get(ndb, "addr-bounds", ZNAM_TYPE_BTC,
                                    out, cases[i].max);
        bool ok = !got && memcmp(out, expected, sizeof(out)) == 0 &&
                  sqlite3_next_stmt(ndb->db, NULL) == NULL;
        printf("znam DB addr invalid %zu... %s\n", i, ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int znam_addr_get_capacity_cases(struct node_db *ndb)
{
    static const struct {
        const char *name;
        size_t max;
        bool expected;
    } cases[] = {
        {"addr-bounds", 4, false},
        {"addr-bounds", 8, true},
        {"addr-bounds", 1, false},
        {"addr-bounds", 0, false},
        {"addr-missing", 8, false},
    };
    int failures = 0;
    if (!db_znam_addr_save(ndb, "addr-bounds", ZNAM_TYPE_BTC, "1abcdef")) {
        printf("znam DB addr capacity fixture... FAIL\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char out[8];
        memset(out, '!', sizeof(out));
        char expected[8];
        memset(expected, '!', sizeof(expected));
        if (cases[i].expected) memcpy(expected, "1abcdef", sizeof(expected));
        bool got = db_znam_addr_get(ndb, cases[i].name, ZNAM_TYPE_BTC,
                                    out, cases[i].max);
        printf("znam DB addr capacity %zu (%s)... ", cases[i].max, cases[i].name);
        if (got == cases[i].expected && memcmp(out, expected, sizeof(out)) == 0) {
            printf("OK\n");
        } else {
            printf("FAIL (get=%d expected=%d)\n", got, cases[i].expected);
            failures++;
        }
    }
    failures += znam_addr_get_invalid_cases(ndb);
    if (sqlite3_exec(ndb->db,
                     "DELETE FROM znam_addr_records WHERE name='addr-bounds'",
                     NULL, NULL, NULL) != SQLITE_OK) {
        printf("znam DB addr capacity cleanup... FAIL\n");
        failures++;
    }
    return failures;
}

static bool znam_list_payload_matches(const struct znam_entry *rows, int count,
                                      const struct znam_entry *expected)
{
    return count == 1 &&
        memcmp(rows[0].name, expected->name, sizeof(expected->name)) == 0 &&
        memcmp(rows[0].owner_address, expected->owner_address,
               sizeof(expected->owner_address)) == 0 &&
        rows[0].target_type == expected->target_type &&
        memcmp(rows[0].target_value, expected->target_value,
               sizeof(expected->target_value)) == 0 &&
        memcmp(rows[0].reg_txid, expected->reg_txid,
               sizeof(expected->reg_txid)) == 0 &&
        rows[0].reg_height == expected->reg_height &&
        memcmp(rows[0].last_update_txid, expected->last_update_txid,
               sizeof(expected->last_update_txid)) == 0 &&
        rows[0].expiry_height == expected->expiry_height;
}

static bool znam_text_list_payload_matches(const struct znam_text_record *rows,
                                           int count)
{
    return count == 2 &&
        strncmp(rows[0].name, "alice", sizeof(rows[0].name)) == 0 &&
        strncmp(rows[0].key, "email", sizeof(rows[0].key)) == 0 &&
        strncmp(rows[0].value, "a@b.com", sizeof(rows[0].value)) == 0 &&
        strncmp(rows[1].name, "alice", sizeof(rows[1].name)) == 0 &&
        strncmp(rows[1].key, "url", sizeof(rows[1].key)) == 0 &&
        strncmp(rows[1].value, "https://x.com", sizeof(rows[1].value)) == 0;
}

/* ── Test helpers for the RPC write surface ────────────────────────
 *
 * Mirrors the fixture test_api.c already uses for name_list/name_register
 * (in-memory sqlite + rpc_table_init/register_name_rpc_commands/
 * rpc_table_find), factored here since the new commands need it five
 * times over for positive + negative coverage. */

static bool open_test_names_db(sqlite3 **db_out, struct node_db *ndb_out)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return false;
    sqlite3_exec(db,
        "CREATE TABLE znam_names("
        "name TEXT PRIMARY KEY, owner_address TEXT,"
        "target_type INTEGER, target_value TEXT,"
        "reg_txid BLOB, reg_height INTEGER,"
        "last_update_txid BLOB,"
        "expiry_height INTEGER NOT NULL DEFAULT 0)",
        NULL, NULL, NULL);
    sqlite3_exec(db,
        "CREATE TABLE znam_text_records("
        "name TEXT, key TEXT, value TEXT,"
        "PRIMARY KEY(name,key))", NULL, NULL, NULL);
    sqlite3_exec(db,
        "CREATE TABLE znam_addr_records("
        "name TEXT, coin_type INTEGER, address TEXT,"
        "PRIMARY KEY(name,coin_type))", NULL, NULL, NULL);
    *db_out = db;
    ndb_out->db = db;
    ndb_out->open = true;
    /* Both registered znam RPC fixture paths propagate this failure. */
    if (znam_addr_get_capacity_cases(ndb_out) != 0) {
        sqlite3_close(db);
        *db_out = NULL;
        memset(ndb_out, 0, sizeof(*ndb_out));
        return false;
    }
    return true;
}

/* Original text arguments must fit before persistence can copy them. */
static int znam_text_save_bounds(void)
{
    sqlite3 *db = NULL;
    struct node_db ndb = {0};
    printf("znam DB text save rejects original overlong arguments... ");
    if (!open_test_names_db(&db, &ndb)) {
        if (db) sqlite3_close(db);
        printf("FAIL (fixture)\n");
        return 1;
    }
    char name[ZNAM_NAME_MAX + 2], key[ZNAM_TEXT_KEY_MAX + 2];
    char value[ZNAM_TEXT_VAL_MAX + 2], out[ZNAM_TEXT_VAL_MAX + 1] = {0};
    memset(name, 'a', sizeof(name)); name[sizeof(name) - 1] = '\0';
    memset(key, 'k', sizeof(key)); key[sizeof(key) - 1] = '\0';
    memset(value, 'v', sizeof(value)); value[sizeof(value) - 1] = '\0';
    name[ZNAM_NAME_MAX] = '\0';
    key[ZNAM_TEXT_KEY_MAX] = '\0';
    bool ok = db_znam_text_save(&ndb, name, "email", "old");
    ok &= db_znam_text_save(&ndb, "alice", key, "old");
    name[ZNAM_NAME_MAX] = 'a';
    key[ZNAM_TEXT_KEY_MAX] = 'k';
    ok &= !db_znam_text_save(&ndb, name, "email", "new");
    ok &= !db_znam_text_save(&ndb, "alice", key, "new");
    ok &= !db_znam_text_save(&ndb, "alice", "url", value);
    ok &= db_znam_text_count(&ndb, name) == 0;
    name[ZNAM_NAME_MAX] = '\0';
    key[ZNAM_TEXT_KEY_MAX] = '\0';
    ok &= db_znam_text_get(&ndb, name, "email", out, sizeof(out));
    ok &= strcmp(out, "old") == 0;
    ok &= db_znam_text_get(&ndb, "alice", key, out, sizeof(out));
    ok &= strcmp(out, "old") == 0;
    ok &= db_znam_text_count(&ndb, name) == 1;
    ok &= db_znam_text_count(&ndb, "alice") == 1;
    value[ZNAM_TEXT_VAL_MAX] = '\0';
    ok &= db_znam_text_save(&ndb, name, key, value);
    ok &= db_znam_text_get(&ndb, name, key, out, sizeof(out));
    ok &= strcmp(out, value) == 0;
    ok &= db_znam_text_save(&ndb, name, key, "");
    ok &= db_znam_text_get(&ndb, name, key, out, sizeof(out));
    ok &= out[0] == '\0';
    sqlite3_close(db);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok ? 0 : 1;
}

static int znam_addr_save_bounds(void)
{
    printf("znam DB addr save refuses truncation... ");
    sqlite3 *db = NULL;
    struct node_db ndb = {0};
    if (!open_test_names_db(&db, &ndb)) {
        printf("FAIL (open)\n");
        if (db) sqlite3_close(db);
        return 1;
    }
    char name[ZNAM_NAME_MAX + 1], long_name[ZNAM_NAME_MAX + 2];
    char address[ZNAM_VALUE_MAX + 1], long_address[ZNAM_VALUE_MAX + 2];
    memset(name, 'a', sizeof(name) - 1); name[sizeof(name) - 1] = '\0';
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    memset(address, 'x', sizeof(address) - 1);
    address[sizeof(address) - 1] = '\0';
    memset(long_address, 'x', sizeof(long_address) - 1);
    long_address[sizeof(long_address) - 1] = '\0';
    bool ok = db_znam_addr_save(&ndb, name, ZNAM_TYPE_BTC, "1old");
    ok &= db_znam_addr_save(&ndb, "alice", ZNAM_TYPE_BTC, "1old");
    ok &= !db_znam_addr_save(&ndb, long_name, ZNAM_TYPE_BTC, "1new");
    ok &= !db_znam_addr_save(&ndb, "alice", ZNAM_TYPE_BTC, long_address);
    ok &= !db_znam_addr_save(&ndb, "bob", ZNAM_TYPE_BTC, long_address);
    char out[ZNAM_VALUE_MAX + 1] = {0};
    ok &= db_znam_addr_get(&ndb, name, ZNAM_TYPE_BTC, out, sizeof(out));
    ok &= strcmp(out, "1old") == 0;
    ok &= db_znam_addr_get(&ndb, "alice", ZNAM_TYPE_BTC, out, sizeof(out));
    ok &= strcmp(out, "1old") == 0;
    ok &= db_znam_addr_count(&ndb, long_name) == 0;
    ok &= db_znam_addr_count(&ndb, "bob") == 0;
    ok &= db_znam_addr_count(&ndb, name) == 1;
    ok &= db_znam_addr_count(&ndb, "alice") == 1;
    ok &= db_znam_addr_save(&ndb, name, ZNAM_TYPE_BTC, address);
    ok &= db_znam_addr_get(&ndb, name, ZNAM_TYPE_BTC, out, sizeof(out));
    ok &= strcmp(out, address) == 0;
    sqlite3_close(db);
    if (ok) { printf("OK\n"); return 0; }
    printf("FAIL (refusal, unchanged rows or exact maximum)\n");
    return 1;
}

/* Call a registered name_* RPC with 0-3 string args. has_a2 distinguishes
 * "no 3rd arg" from "3rd arg is an explicit empty string" (name_set_text's
 * optional value). Frees params; leaves *result for the caller to inspect
 * and free. */
static bool call_name_rpc(struct rpc_table *t, const char *method,
                          const char *a0, const char *a1,
                          bool has_a2, const char *a2,
                          struct json_value *result)
{
    const struct rpc_command *cmd = rpc_table_find(t, method);
    if (!cmd) return false;
    struct json_value params = {0}, v = {0};
    json_set_array(&params);
    /* json_set_str() internally json_free()s v's PREVIOUS contents before
     * overwriting (platform/modules/json/src/json.c) — an extra manual json_free(&v)
     * between pushes double-frees v.val.s on the next json_set_str call.
     * One json_free(&v) after the last json_set_str is correct and
     * sufficient; json_push_back() deep-copies into params so v's storage
     * is independent of the array from that point on. */
    if (a0) { json_set_str(&v, a0); json_push_back(&params, &v); }
    if (a1) { json_set_str(&v, a1); json_push_back(&params, &v); }
    if (has_a2) { json_set_str(&v, a2 ? a2 : ""); json_push_back(&params, &v); }
    json_free(&v);
    bool ok = cmd->actor(&params, false, result);
    json_free(&params);
    return ok;
}

/* Fund a wallet-owned P2PKH coin so wallet_available_coins()/
 * zslp_command_build_owner_base_tx() can select it (confirms>=1, not
 * coinbase — see wallet_available_coins in contexts/wallet/modules/wallet/src/wallet.c). */

/* wallet_get_new_address() on a plain (non-HD) wallet_init()'d wallet
 * refuses every key with "no persisted keypool entry available" — the
 * legacy key-pool path only hands out entries a durability flush has
 * marked persisted (see wallet_key_pool_mark_persisted_through, which a
 * bare unit test never calls). An HD wallet has no such gate — an
 * address is always re-derivable from the seed — so seed it instead;
 * distinct seed_byte values give distinct wallets provably different
 * addresses, as the "not the owner" tests below require. */
static void init_hd_wallet(struct wallet *w, uint8_t seed_byte)
{
    uint8_t seed[32];
    memset(seed, seed_byte, sizeof(seed));
    wallet_init(w);
    wallet_init_hd(w, seed, sizeof(seed));
}

static bool fund_wallet_key(struct wallet *w, const struct key_id *kid,
                            int64_t value)
{
    struct wallet_tx wtx;
    memset(&wtx, 0, sizeof(wtx));
    transaction_init(&wtx.tx);
    if (!transaction_alloc(&wtx.tx, 0, 1)) return false;
    struct tx_destination dest;
    memset(&dest, 0, sizeof(dest));
    dest.type = DEST_KEY_ID;
    dest.id.key = *kid;
    script_for_destination(&wtx.tx.vout[0].script_pub_key, &dest);
    wtx.tx.vout[0].value = value;
    transaction_compute_hash(&wtx.tx);
    wtx.confirms = 10;
    bool ok = wallet_add_to_wallet(w, &wtx);
    transaction_free(&wtx.tx);
    return ok;
}

/* ── Wallet-wide name sweep ────────────────────────────────────────────
 *
 * db_znam_list_by_owner answers for ONE owner address the caller already
 * knows. The wallet-wide sweep answers "which names does this node own" by
 * deriving that owner set from the wallet itself — wallet_keys encoded as
 * this chain's P2PKH addresses plus wallet_watch_only's stored text. The
 * cases that matter: a keyless wallet (empty, not an error), a name owned
 * by a wallet key, a name owned by a stranger (excluded), a name owned by
 * a watch-only address, and the same address reachable twice (listed once). */

static void znam_test_p2pkh(const uint8_t hash160[20], char out[64])
{
    const struct chain_params *cp = chain_params_get();
    size_t pk_len = 0, sc_len = 0;
    const unsigned char *pk_pfx =
        chain_params_base58_prefix(cp, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *sc_pfx =
        chain_params_base58_prefix(cp, B58_SCRIPT_ADDRESS, &sc_len);
    struct tx_destination dest;
    memset(&dest, 0, sizeof(dest));
    dest.type = DEST_KEY_ID;
    memcpy(dest.id.key.id.data, hash160, 20);
    out[0] = 0;
    (void)encode_destination(&dest, pk_pfx, pk_len, sc_pfx, sc_len, out, 64);
}

static void znam_test_ins_key(struct node_db *ndb, const uint8_t hash160[20])
{
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "INSERT OR REPLACE INTO wallet_keys"
        "(pubkey_hash,pubkey,privkey,compressed,created_at)"
        " VALUES(?,zeroblob(33),zeroblob(32),1,0)", -1, &s, NULL);
    sqlite3_bind_blob(s, 1, hash160, 20, SQLITE_STATIC);
    sqlite3_step(s);  // raw-sql-ok:test-fixture-insert
    sqlite3_finalize(s);
}

static void znam_test_ins_watch(struct node_db *ndb, const uint8_t hash160[20],
                                const char *address)
{
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "INSERT OR REPLACE INTO wallet_watch_only"
        "(address_hash,address,created_at) VALUES(?,?,0)", -1, &s, NULL);
    sqlite3_bind_blob(s, 1, hash160, 20, SQLITE_STATIC);
    sqlite3_bind_text(s, 2, address, -1, SQLITE_STATIC);
    sqlite3_step(s);  // raw-sql-ok:test-fixture-insert
    sqlite3_finalize(s);
}

static bool znam_test_register(struct node_db *ndb, const char *name,
                               const char *owner, int32_t reg_height)
{
    struct znam_entry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.name, sizeof(e.name), "%s", name);
    snprintf(e.owner_address, sizeof(e.owner_address), "%s", owner);
    e.target_type = ZNAM_TYPE_ONION;
    snprintf(e.target_value, sizeof(e.target_value), "%s.onion", name);
    memset(e.reg_txid, 0x5A, sizeof(e.reg_txid));
    memset(e.last_update_txid, 0x5A, sizeof(e.last_update_txid));
    e.reg_height = reg_height;
    e.expiry_height = reg_height + 1000;
    return db_znam_save(ndb, &e);
}

static int znam_test_wallet_seed_names(struct node_db *ndb,
                                       const char *mine_addr,
                                       const char *watched_addr,
                                       const char *stranger_addr)
{
    int failures = 0;

    bool seeded = znam_test_register(ndb, "mine", mine_addr, 100) &&
                  znam_test_register(ndb, "watched", watched_addr, 200) &&
                  znam_test_register(ndb, "notmine", stranger_addr, 300);
    printf("znam wallet: seeded three registered names... ");
    if (seeded) printf("OK\n"); else { printf("FAIL\n"); failures++; }

    return failures;
}

static int znam_test_wallet_no_keys(struct node_db *ndb,
                                    struct znam_entry *owned)
{
    int failures = 0;

    printf("znam wallet: a wallet with no keys owns 0 names "
           "(empty, not an error)... ");
    { int n = db_znam_list_wallet_owned(ndb, owned, 8);
      int a = db_znam_wallet_address_count(ndb);
      int all = db_znam_list(ndb, owned, 8);
      if (n == 0 && a == 0 && all == 3) printf("OK\n");
      else { printf("FAIL (owned=%d addrs=%d registry=%d)\n", n, a, all);
             failures++; } }

    return failures;
}

static int znam_test_wallet_key_claims(struct node_db *ndb,
                                       struct znam_entry *owned,
                                       const char *mine_addr)
{
    int failures = 0;

    printf("znam wallet: a wallet key claims its own name and not the "
           "stranger's... ");
    { int n = db_znam_list_wallet_owned(ndb, owned, 8);
      if (n == 1 && strcmp(owned[0].name, "mine") == 0 &&
          strcmp(owned[0].owner_address, mine_addr) == 0 &&
          owned[0].reg_height == 100 && owned[0].expiry_height == 1100)
          printf("OK\n");
      else { printf("FAIL (n=%d name=%s expiry=%d)\n", n,
                    n > 0 ? owned[0].name : "-",
                    n > 0 ? owned[0].expiry_height : -1); failures++; } }

    printf("znam wallet: the wallet-wide answer matches the per-owner one... ");
    { struct znam_entry by_owner[8];
      int a = db_znam_list_wallet_owned(ndb, owned, 8);
      int b = db_znam_list_by_owner(ndb, mine_addr, by_owner, 8);
      if (a == b && a == 1 && strcmp(owned[0].name, by_owner[0].name) == 0)
          printf("OK\n");
      else { printf("FAIL (wallet=%d owner=%d)\n", a, b); failures++; } }

    return failures;
}

static int znam_test_wallet_watch_only(struct node_db *ndb,
                                       struct znam_entry *owned)
{
    int failures = 0;

    printf("znam wallet: a watch-only address adds its name (2 owned, "
           "stranger still excluded)... ");
    { int n = db_znam_list_wallet_owned(ndb, owned, 8);
      int a = db_znam_wallet_address_count(ndb);
      bool saw_stranger = false;
      for (int i = 0; i < n; i++)
          if (strcmp(owned[i].name, "notmine") == 0) saw_stranger = true;
      if (n == 2 && a == 2 && !saw_stranger) printf("OK\n");
      else { printf("FAIL (owned=%d addrs=%d stranger=%d)\n", n, a,
                    (int)saw_stranger); failures++; } }

    return failures;
}

static int znam_test_wallet_folded_zero(struct node_db *ndb,
                                        struct znam_entry *owned)
{
    int failures = 0;

    printf("znam wallet: an address reachable through both tables is folded "
           "once... ");
    { int n = db_znam_list_wallet_owned(ndb, owned, 8);
      int a = db_znam_wallet_address_count(ndb);
      if (n == 2 && a == 2) printf("OK\n");
      else { printf("FAIL (owned=%d addrs=%d)\n", n, a); failures++; } }

    printf("znam wallet: a zero-capacity sweep writes nothing and "
           "returns 0... ");
    { int n = db_znam_list_wallet_owned(ndb, owned, 0);
      if (n == 0) printf("OK\n"); else { printf("FAIL (%d)\n", n); failures++; } }

    return failures;
}

static int test_znam_wallet_sweep(void)
{
    int failures = 0;
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));

    printf("znam wallet: open in-memory node.db... ");
    if (node_db_open(&ndb, ":memory:") && ndb.open) printf("OK\n");
    else { printf("FAIL\n"); return 1; }

    uint8_t mine[20], watched[20], stranger[20];
    memset(mine, 0xC1, sizeof(mine));
    memset(watched, 0xC2, sizeof(watched));
    memset(stranger, 0xC3, sizeof(stranger));

    char mine_addr[64], watched_addr[64], stranger_addr[64];
    znam_test_p2pkh(mine, mine_addr);
    znam_test_p2pkh(watched, watched_addr);
    znam_test_p2pkh(stranger, stranger_addr);

    failures += znam_test_wallet_seed_names(&ndb, mine_addr, watched_addr,
                                            stranger_addr);

    struct znam_entry owned[8];

    failures += znam_test_wallet_no_keys(&ndb, owned);

    znam_test_ins_key(&ndb, mine);

    failures += znam_test_wallet_key_claims(&ndb, owned, mine_addr);

    znam_test_ins_watch(&ndb, watched, watched_addr);

    failures += znam_test_wallet_watch_only(&ndb, owned);

    /* Importing your own key as watch-only is the ordinary way one address
     * becomes reachable twice; the name must still be listed once. */
    znam_test_ins_watch(&ndb, mine, mine_addr);

    failures += znam_test_wallet_folded_zero(&ndb, owned);

    node_db_close(&ndb);
    return failures;
}

/* ── Commit failure surfaces as the RPC's error reply ──────────────────
 *
 * The owner wallet holds the owner key and a funded coin, so the owner tx
 * builds. That coin is not in the zeroed-tip coins view, so mempool
 * admission refuses the commit. Every write RPC must then return the error
 * reply (false + message) and never a success object carrying a txid or a
 * "broadcast" status. Nothing reaches the network: the mempool refused it. */

struct name_commit_case {
    const char *method;
    const char *a0;
    const char *a1;
    bool has_a2;
    const char *a2;
};

static const struct name_commit_case name_commit_cases[] = {
    { "name_register",    "bob",   "taddr", true,  "t1bob" },
    { "name_update",      "alice", "btc",   true,  "1x" },
    { "name_transfer",    "alice", "t1attacker", false, NULL },
    { "name_set_record",  "alice", "btc",   true,  "1x" },
    { "name_set_text",    "alice", "email", true,  "a@b.com" },
};

static int znam_commit_failure_surfaces_error(void)
{
    int failures = 0;
    printf("\n=== ZNAM RPC commit failure: error reply, not broadcast ===\n");

    sqlite3 *db = NULL;
    struct node_db ndb = {0};
    bool opened = open_test_names_db(&db, &ndb);
    static struct wallet owner_w;
    static struct tx_mempool mp;
    static struct main_state ms;
    static struct coins_view null_view;
    static struct coins_view_cache cv;
    init_hd_wallet(&owner_w, 0x77);
    char owner_addr[128] = {0};
    struct key_id kid;
    bool got_addr = opened &&
        wallet_get_new_address_with_key_id(&owner_w, owner_addr,
                                           sizeof(owner_addr), &kid);
    bool funded = got_addr && fund_wallet_key(&owner_w, &kid, 20000) &&
        wallet_top_up_key_pool(&owner_w, 2) &&
        wallet_readiness_initialize(&owner_w, WALLET_READINESS_READY, false, 0);
    if (!funded) {
        printf("znam commit-failure fixture: FAIL (setup)\n");
        failures++;
        if (opened) sqlite3_close(db);
        return failures;
    }
    /* name_register's genesis tx draws its change key from the persisted key
     * pool; mark the fixture pool durable as a flush would, so it builds. */
    wallet_key_pool_mark_persisted_through(
        &owner_w, wallet_key_pool_generation_ceiling(&owner_w));

    struct znam_entry alice = {0};
    snprintf(alice.name, sizeof(alice.name), "alice");
    snprintf(alice.owner_address, sizeof(alice.owner_address), "%s", owner_addr);
    alice.target_type = ZNAM_TYPE_TADDR;
    snprintf(alice.target_value, sizeof(alice.target_value), "t1original");
    memset(alice.reg_txid, 0xEE, 32);
    alice.reg_height = 700;
    alice.expiry_height = 700 + ZNAM_REGISTRATION_TERM_BLOCKS;
    db_znam_save(&ndb, &alice);

    memset(&mp, 0, sizeof(mp));
    tx_mempool_init(&mp, 0);
    main_state_init(&ms);
    memset(&null_view, 0, sizeof(null_view));
    coins_view_cache_init(&cv, &null_view);

    rpc_name_set_state(&ndb);
    rpc_name_set_wallet(&owner_w, &mp, &ms, &cv);

    struct rpc_table t;
    rpc_table_init(&t);
    register_name_rpc_commands(&t);

    size_t n = sizeof(name_commit_cases) / sizeof(name_commit_cases[0]);
    for (size_t i = 0; i < n; i++) {
        const struct name_commit_case *c = &name_commit_cases[i];
        struct json_value r = {0};
        printf("%s: commit refusal is an error reply... ", c->method);
        bool ok = call_name_rpc(&t, c->method, c->a0, c->a1,
                                c->has_a2, c->a2, &r);
        const char *msg = json_get_str(&r);
        if (!ok && strstr(msg, "commit_with_op_return") != NULL)
            printf("OK\n");
        else {
            printf("FAIL (ok=%d msg=%s)\n", ok, msg);
            failures++;
        }
        json_free(&r);
    }

    rpc_name_set_wallet(NULL, NULL, NULL, NULL);
    rpc_name_set_state(NULL);
    coins_view_cache_free(&cv);
    main_state_free(&ms);
    tx_mempool_free(&mp);
    if (opened) sqlite3_close(db);
    return failures;
}

static int znam_test_validate_name_accepts_rejects(void)
{
    int failures = 0;

    printf("znam_validate_name: valid lowercase alpha... ");
    if (znam_validate_name("alice")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: valid alphanumeric... ");
    if (znam_validate_name("node42")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: valid with hyphens... ");
    if (znam_validate_name("my-node-1")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject NULL... ");
    if (!znam_validate_name(NULL)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject empty... ");
    if (!znam_validate_name("")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject uppercase... ");
    if (!znam_validate_name("Alice")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject leading hyphen... ");
    if (!znam_validate_name("-alice")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject trailing hyphen... ");
    if (!znam_validate_name("alice-")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject special chars... ");
    if (!znam_validate_name("alice@bob")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject spaces... ");
    if (!znam_validate_name("alice bob")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: single char... ");
    if (znam_validate_name("a")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    return failures;
}

static int znam_test_validate_name_bounds_and_digits(void)
{
    int failures = 0;

    printf("znam_validate_name: max length (63 chars)... ");
    {
        char name64[64];
        memset(name64, 'a', 63);
        name64[63] = '\0';
        if (znam_validate_name(name64)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_validate_name: too long (64 chars)... ");
    {
        char name65[65];
        memset(name65, 'a', 64);
        name65[64] = '\0';
        if (!znam_validate_name(name65)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_validate_name: reject dots... ");
    if (!znam_validate_name("alice.bob")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: reject underscore... ");
    if (!znam_validate_name("alice_bob")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    printf("znam_validate_name: all digits... ");
    if (znam_validate_name("12345")) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    return failures;
}

static int znam_test_roundtrip_register(void)
{
    int failures = 0;

    /* ── Build + Parse roundtrip: REGISTER ────────────────────── */

    printf("znam build+parse REGISTER roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "mynode", ZNAM_TYPE_TADDR,
                                         "t1abc123");
        if (len == 0) { printf("FAIL (build)\n"); failures++; }
        else {
            struct znam_message msg;
            bool ok = znam_parse(buf, len, &msg);
            if (ok && msg.command == ZNAM_CMD_REGISTER &&
                strcmp(msg.name, "mynode") == 0 &&
                msg.target_type == ZNAM_TYPE_TADDR &&
                strcmp(msg.target_value, "t1abc123") == 0) {
                printf("OK\n");
            } else {
                printf("FAIL (parse: ok=%d cmd=%d name=%s type=%d val=%s)\n",
                       ok, msg.command, msg.name, msg.target_type,
                       msg.target_value);
                failures++;
            }
        }
    }

    return failures;
}

static int znam_test_roundtrip_update_transfer(void)
{
    int failures = 0;

    /* ── Build + Parse roundtrip: UPDATE ──────────────────────── */

    printf("znam build+parse UPDATE roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_update(buf, sizeof(buf),
                                       "mynode", ZNAM_TYPE_ONION,
                                       "abc123.onion");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        if (ok && msg.command == ZNAM_CMD_UPDATE &&
            strcmp(msg.name, "mynode") == 0 &&
            msg.target_type == ZNAM_TYPE_ONION &&
            strcmp(msg.target_value, "abc123.onion") == 0) {
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    /* ── Build + Parse roundtrip: TRANSFER ────────────────────── */

    printf("znam build+parse TRANSFER roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_transfer(buf, sizeof(buf),
                                         "mynode", "t1newowner");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        if (ok && msg.command == ZNAM_CMD_TRANSFER &&
            strcmp(msg.name, "mynode") == 0 &&
            strcmp(msg.new_owner, "t1newowner") == 0) {
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_roundtrip_renew_set_record(void)
{
    int failures = 0;

    /* ── Build + Parse roundtrip: RENEW ───────────────────────── */

    printf("znam build+parse RENEW roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_renew(buf, sizeof(buf), "mynode");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        if (ok && msg.command == ZNAM_CMD_RENEW &&
            strcmp(msg.name, "mynode") == 0) {
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    /* ── Build + Parse roundtrip: SET_RECORD ──────────────────── */

    printf("znam build+parse SET_RECORD roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_set_record(buf, sizeof(buf),
                                           "mynode", ZNAM_TYPE_BTC,
                                           "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        if (ok && msg.command == ZNAM_CMD_SET_RECORD &&
            strcmp(msg.name, "mynode") == 0 &&
            msg.target_type == ZNAM_TYPE_BTC &&
            strcmp(msg.target_value, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == 0) {
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_roundtrip_set_text(void)
{
    int failures = 0;

    /* ── Build + Parse roundtrip: SET_TEXT ─────────────────────── */

    printf("znam build+parse SET_TEXT roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_set_text(buf, sizeof(buf),
                                         "mynode", "email",
                                         "user@example.com");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        if (ok && msg.command == ZNAM_CMD_SET_TEXT &&
            strcmp(msg.name, "mynode") == 0 &&
            strcmp(msg.text_key, "email") == 0 &&
            strcmp(msg.text_value, "user@example.com") == 0) {
            printf("OK\n");
        } else { printf("FAIL\n"); failures++; }
    }

    /* ── SET_TEXT with empty value ─────────────────────────────── */

    printf("znam build+parse SET_TEXT empty value roundtrip... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_set_text(buf, sizeof(buf),
                                         "mynode", "avatar", "");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg);
        ok = ok && msg.command == ZNAM_CMD_SET_TEXT;
        ok = ok && strcmp(msg.name, "mynode") == 0;
        ok = ok && strcmp(msg.text_key, "avatar") == 0;
        ok = ok && msg.text_value[0] == '\0';
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_parse_rejects(void)
{
    int failures = 0;

    /* ── Parser edge cases ────────────────────────────────────── */

    printf("znam_parse: reject empty script... ");
    {
        struct znam_message msg;
        if (!znam_parse(NULL, 0, &msg)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_parse: reject null output message... ");
    {
        uint8_t script[] = {0x6a};
        if (!znam_parse(script, sizeof(script), NULL)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_parse: reject non-OP_RETURN... ");
    {
        uint8_t bad[] = {0x76, 0x04, 'Z', 'N', 'A', 'M'};
        struct znam_message msg;
        if (!znam_parse(bad, sizeof(bad), &msg)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_parse: reject wrong lokad ID... ");
    {
        uint8_t bad[] = {0x6a, 0x04, 'Z', 'S', 'L', 'P', 0x01, 0x01, 0x01, 0x01, 0x05, 'h', 'e', 'l', 'l', 'o'};
        struct znam_message msg;
        if (!znam_parse(bad, sizeof(bad), &msg)) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_builder_reject_inputs(void)
{
    int failures = 0;

    /* ── Builder validation ───────────────────────────────────── */

    printf("znam_build_register: reject invalid name... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "INVALID", ZNAM_TYPE_TADDR, "t1abc");
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_build_register: reject invalid target_type... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "valid", 0, "t1abc");
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_builder_accept_register_types(void)
{
    int failures = 0;

    /* ── REGISTER/UPDATE accept multi-coin types (parser parity) ── */

    printf("znam_build_register: accepts ZNAM_TYPE_BTC... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "alice", ZNAM_TYPE_BTC,
                                         "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg) &&
                  msg.command == ZNAM_CMD_REGISTER &&
                  msg.target_type == ZNAM_TYPE_BTC;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    printf("znam_build_register: accepts ZNAM_TYPE_LTC... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "bob", ZNAM_TYPE_LTC,
                                         "LcHKJaR1U8nzzcRhMqg9PbM9Nqv9UJbJKV");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg) &&
                  msg.target_type == ZNAM_TYPE_LTC;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    printf("znam_build_register: accepts ZNAM_TYPE_DOGE... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "carol", ZNAM_TYPE_DOGE,
                                         "DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg) &&
                  msg.target_type == ZNAM_TYPE_DOGE;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    printf("znam_build_register: accepts ZNAM_TYPE_CONTENT... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "dave", ZNAM_TYPE_CONTENT,
                                         "a1b2c3d4e5f6");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg) &&
                  msg.target_type == ZNAM_TYPE_CONTENT;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    return failures;
}

static int znam_test_builder_accept_update_btc(void)
{
    int failures = 0;

    printf("znam_build_update: accepts ZNAM_TYPE_BTC... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_update(buf, sizeof(buf),
                                       "alice", ZNAM_TYPE_BTC,
                                       "1NewAddress");
        struct znam_message msg;
        bool ok = len > 0 && znam_parse(buf, len, &msg) &&
                  msg.command == ZNAM_CMD_UPDATE &&
                  msg.target_type == ZNAM_TYPE_BTC;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    return failures;
}

static int znam_test_builder_reject_types_values(void)
{
    int failures = 0;

    printf("znam_build_register: rejects type > ZNAM_TYPE_CONTENT... ");
    {
        uint8_t buf[256];
        /* 8 is above ZNAM_TYPE_CONTENT (7) — still out of spec. */
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "eve", 8, "value");
        if (len == 0) printf("OK\n");
        else { printf("FAIL (accepted type=8)\n"); failures++; }
    }

    printf("znam_build_update: rejects type > ZNAM_TYPE_CONTENT... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_update(buf, sizeof(buf),
                                       "eve", 255, "value");
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_build_register: reject null value... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_register(buf, sizeof(buf),
                                         "valid", ZNAM_TYPE_TADDR, NULL);
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("znam_build_set_text: reject empty key... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_set_text(buf, sizeof(buf),
                                         "valid", "", "val");
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_builder_relay_cap(void)
{
    int failures = 0;

    /* ── Standard-relay cap (MAX_OP_RETURN_RELAY) ──────────────────
     *
     * A builder that emits more than 223 bytes has produced a NON-STANDARD
     * OP_RETURN that will not relay, i.e. a transaction that can never
     * confirm. SET_TEXT is the reachable case: 63-char name + 32-char key +
     * 128-char value encodes to 237 bytes. It must return 0, not a script. */

    printf("znam_build_set_text: max-length record refused (over 223 cap)... ");
    {
        char name[ZNAM_NAME_MAX + 1];
        char key[ZNAM_TEXT_KEY_MAX + 1];
        char val[ZNAM_TEXT_VAL_MAX + 1];
        memset(name, 'a', ZNAM_NAME_MAX); name[ZNAM_NAME_MAX] = '\0';
        memset(key, 'k', ZNAM_TEXT_KEY_MAX); key[ZNAM_TEXT_KEY_MAX] = '\0';
        memset(val, 'v', ZNAM_TEXT_VAL_MAX); val[ZNAM_TEXT_VAL_MAX] = '\0';

        uint8_t buf[512];
        size_t len = znam_build_set_text(buf, sizeof(buf), name, key, val);
        if (len == 0) printf("OK\n");
        else { printf("FAIL (emitted %zu bytes)\n", len); failures++; }
    }

    printf("znam_build_set_text: shortened record still builds at/under cap... ");
    {
        char name[ZNAM_NAME_MAX + 1];
        char key[ZNAM_TEXT_KEY_MAX + 1];
        char val[ZNAM_TEXT_VAL_MAX + 1];
        memset(name, 'a', 32); name[32] = '\0';
        memset(key, 'k', 16); key[16] = '\0';
        memset(val, 'v', 100); val[100] = '\0';

        uint8_t buf[512];
        struct znam_message msg;
        size_t len = znam_build_set_text(buf, sizeof(buf), name, key, val);
        if (len > 0 && len <= MAX_OP_RETURN_RELAY &&
            znam_parse(buf, len, &msg) && msg.command == ZNAM_CMD_SET_TEXT)
            printf("OK\n");
        else { printf("FAIL (len=%zu)\n", len); failures++; }
    }

    printf("znam builders: every emitted script fits the 223-byte cap... ");
    {
        char name[ZNAM_NAME_MAX + 1];
        char val[ZNAM_VALUE_MAX + 1];
        char owner[64];
        memset(name, 'a', ZNAM_NAME_MAX); name[ZNAM_NAME_MAX] = '\0';
        memset(val, 'v', ZNAM_VALUE_MAX); val[ZNAM_VALUE_MAX] = '\0';
        memset(owner, 'o', 63); owner[63] = '\0';

        uint8_t buf[512];
        size_t lens[4];
        lens[0] = znam_build_register(buf, sizeof(buf), name,
                                      ZNAM_TYPE_TADDR, val);
        lens[1] = znam_build_update(buf, sizeof(buf), name,
                                    ZNAM_TYPE_TADDR, val);
        lens[2] = znam_build_transfer(buf, sizeof(buf), name, owner);
        lens[3] = znam_build_renew(buf, sizeof(buf), name);

        bool all_ok = true;
        for (int i = 0; i < 4; i++)
            if (lens[i] == 0 || lens[i] > MAX_OP_RETURN_RELAY) all_ok = false;
        if (all_ok) printf("OK\n");
        else {
            printf("FAIL (%zu %zu %zu %zu)\n",
                   lens[0], lens[1], lens[2], lens[3]);
            failures++;
        }
    }

    printf("znam_build_transfer: reject null new_owner... ");
    {
        uint8_t buf[256];
        size_t len = znam_build_transfer(buf, sizeof(buf),
                                         "valid", NULL);
        if (len == 0) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_set_record_all_types(void)
{
    int failures = 0;

    /* ── SET_RECORD with all target types ─────────────────────── */

    printf("znam SET_RECORD all target types roundtrip... ");
    {
        bool all_ok = true;
        for (uint8_t t = 1; t <= ZNAM_TYPE_CONTENT; t++) {
            uint8_t buf[256];
            size_t len = znam_build_set_record(buf, sizeof(buf),
                                               "multi", t, "someaddr");
            struct znam_message msg;
            if (!znam_parse(buf, len, &msg) || msg.target_type != t) {
                all_ok = false;
                break;
            }
        }
        if (all_ok) printf("OK (types 1-%d)\n", ZNAM_TYPE_CONTENT);
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int znam_test_db_save_find_list(struct node_db *ndb,
                                       struct znam_entry *entry)
{
    int failures = 0;

            bool save_ok = db_znam_save(ndb, entry);
            struct znam_entry found = {0};
            bool find_ok = db_znam_find(ndb, "alice", &found);

            struct znam_entry list[10];
            memset(list, 0xA5, sizeof(list));
            int count = db_znam_list(ndb, list, 10);

            if (save_ok && find_ok &&
                strcmp(found.name, "alice") == 0 &&
                strcmp(found.owner_address, "t1owner") == 0 &&
                found.target_type == ZNAM_TYPE_TADDR &&
                strcmp(found.target_value, "t1target") == 0 &&
                found.reg_height == 12345 &&
                found.expiry_height == 12345 + ZNAM_REGISTRATION_TERM_BLOCKS &&
                znam_list_payload_matches(list, count, entry)) {
                printf("OK\n");
            } else {
                printf("FAIL (save=%d find=%d count=%d)\n",
                       save_ok, find_ok, count);
                failures++;
            }

    return failures;
}

static int znam_test_db_text_records(struct node_db *ndb)
{
    int failures = 0;

            /* Text records */
            printf("znam DB text records save+get+list... ");
            bool t_save = db_znam_text_save(ndb, "alice", "email", "a@b.com");
            bool t_save2 = db_znam_text_save(ndb, "alice", "url", "https://x.com");
            char val[256] = {0};
            bool t_get = db_znam_text_get(ndb, "alice", "email", val, sizeof(val));
            struct znam_text_record texts[10];
            memset(texts, 0xA5, sizeof(texts));
            int t_count = db_znam_text_list(ndb, "alice", texts, 10);
            /* The uncapped total behind the window — equal here because
             * nothing was truncated, and zero for a name that has none. */
            int t_total = db_znam_text_count(ndb, "alice");
            int t_total_missing =
                db_znam_text_count(ndb, "nobody-here");

            if (t_save && t_save2 && t_get &&
                strcmp(val, "a@b.com") == 0 &&
                znam_text_list_payload_matches(texts, t_count) &&
                t_total == 2 && t_total_missing == 0) {
                printf("OK\n");
            } else {
                printf("FAIL (save=%d get=%d val=%s count=%d total=%d"
                       " missing=%d)\n",
                       t_save && t_save2, t_get, val, t_count, t_total,
                       t_total_missing);
                failures++;
            }

    return failures;
}

static int znam_test_db_addr_records(struct node_db *ndb)
{
    int failures = 0;

            /* Address records */
            printf("znam DB addr records save+get+list... ");
            bool a_save = db_znam_addr_save(ndb, "alice", ZNAM_TYPE_BTC, "1abc");
            bool a_save2 = db_znam_addr_save(ndb, "alice", ZNAM_TYPE_LTC, "Labc");
            char addr[256] = {0};
            bool a_get = db_znam_addr_get(ndb, "alice", ZNAM_TYPE_BTC, addr, sizeof(addr));
            struct znam_addr_record addrs[10];
            int a_count = db_znam_addr_list(ndb, "alice", addrs, 10);
            int a_total = db_znam_addr_count(ndb, "alice");
            if (a_save && a_save2 && a_get && strcmp(addr, "1abc") == 0 &&
                a_count == 2 && a_total == 2 &&
                addrs[0].coin_type == ZNAM_TYPE_BTC &&
                addrs[1].coin_type == ZNAM_TYPE_LTC &&
                strcmp(addrs[1].address, "Labc") == 0) {
                printf("OK\n");
            } else {
                printf("FAIL (save=%d get=%d count=%d total=%d)\n",
                       a_save && a_save2, a_get, a_count, a_total);
                failures++;
            }

    return failures;
}

static int znam_test_db_count_fail_closed(struct node_db *ndb)
{
    int failures = 0;

            /* A non-row count step is a store failure, never an empty
             * record set. Inject SQLITE_INTERRUPT at the exact seam shared
             * by both helpers, then restore the production reader. */
            printf("znam DB record counts fail closed on interrupt... ");
            db_znam_test_set_count_step(znam_count_step_interrupted);
            int t_interrupted = db_znam_text_count(ndb, "alice");
            int a_interrupted = db_znam_addr_count(ndb, "alice");
            db_znam_test_set_count_step(NULL);
            if (t_interrupted == -1 && a_interrupted == -1) {
                printf("OK\n");
            } else {
                printf("FAIL (text=%d addr=%d)\n",
                       t_interrupted, a_interrupted);
                failures++;
            }

            failures += znam_text_input_bounds_report(ndb);

    return failures;
}

static int znam_test_db_owner_and_missing(struct node_db *ndb,
                                          struct znam_entry *entry)
{
    int failures = 0;

            /* List by owner */
            printf("znam DB list_by_owner... ");
            struct znam_entry by_owner[10];
            int owner_count = db_znam_list_by_owner(ndb, "t1owner", by_owner, 10);
            if (owner_count == 1 && strcmp(by_owner[0].name, "alice") == 0) {
                printf("OK\n");
            } else {
                printf("FAIL (count=%d)\n", owner_count); failures++;
            }

            /* Find non-existent */
            printf("znam DB find non-existent... ");
            struct znam_entry none;
            bool found_none = db_znam_find(ndb, "nonexistent", &none);
            if (!found_none) printf("OK\n");
            else { printf("FAIL\n"); failures++; }

            /* Null DB guard */
            printf("znam DB null guard... ");
            if (!db_znam_save(NULL, entry) &&
                !db_znam_find(NULL, "x", &none)) {
                printf("OK\n");
            } else { printf("FAIL\n"); failures++; }

    return failures;
}

static int znam_test_db_persistence(void)
{
    int failures = 0;

    /* ── SQLite persistence ───────────────────────────────────── */

    printf("znam DB save+find+list roundtrip... ");
    {
        sqlite3 *db = NULL;
        int rc = sqlite3_open(":memory:", &db);
        if (rc != SQLITE_OK) { printf("FAIL (open)\n"); failures++; }
        else {
            /* Create tables */
            sqlite3_exec(db,
                "CREATE TABLE znam_names("
                "name TEXT PRIMARY KEY, owner_address TEXT,"
                "target_type INTEGER, target_value TEXT,"
                "reg_txid BLOB, reg_height INTEGER,"
                "last_update_txid BLOB,"
                "expiry_height INTEGER NOT NULL DEFAULT 0)",
                NULL, NULL, NULL);
            sqlite3_exec(db,
                "CREATE TABLE znam_text_records("
                "name TEXT, key TEXT, value TEXT,"
                "PRIMARY KEY(name,key))", NULL, NULL, NULL);
            sqlite3_exec(db,
                "CREATE TABLE znam_addr_records("
                "name TEXT, coin_type INTEGER, address TEXT,"
                "PRIMARY KEY(name,coin_type))", NULL, NULL, NULL);

            struct node_db ndb = { .db = db, .open = true };

            struct znam_entry entry = {0};
            snprintf(entry.name, sizeof(entry.name), "alice");
            snprintf(entry.owner_address, sizeof(entry.owner_address), "t1owner");
            entry.target_type = ZNAM_TYPE_TADDR;
            snprintf(entry.target_value, sizeof(entry.target_value), "t1target");
            memset(entry.reg_txid, 0xAA, 32);
            entry.reg_height = 12345;
            memset(entry.last_update_txid, 0xBB, 32);
            entry.expiry_height = 12345 + ZNAM_REGISTRATION_TERM_BLOCKS;

            failures += znam_test_db_save_find_list(&ndb, &entry);

            failures += znam_test_db_text_records(&ndb);
            failures += znam_test_db_addr_records(&ndb);

            failures += znam_test_db_count_fail_closed(&ndb);

            failures += znam_test_db_owner_and_missing(&ndb, &entry);

            sqlite3_close(db);
        }
    }

    return failures;
}

static int znam_test_rpc_name_update(struct rpc_table *t,
                                     const char *oversize_value)
{
    int failures = 0;

            /* name_update */
            {
                struct json_value r = {0};
                /* Fewer than 3 args hits the same "< 3" branch as an
                 * explicit help request (matches rpc_name_register's own
                 * shape) — usage text back, not a hard rejection. */
                printf("name_update: too few args returns usage text... ");
                bool ok = call_name_rpc(t, "name_update", "alice", "taddr", false, NULL, &r);
                if (ok && strstr(json_get_str(&r), "name_update") != NULL) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_update: unknown name rejected... ");
                bool ok = call_name_rpc(t, "name_update", "nosuchname", "taddr", true, "t1x", &r);
                if (!ok && strcmp(json_get_str(&r), "Name not found") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_update: oversize value rejected... ");
                bool ok = call_name_rpc(t, "name_update", "alice", "taddr", true, oversize_value, &r);
                if (!ok && strcmp(json_get_str(&r), "Value too long (max 128 chars)") == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_update: valid update (no wallet) returns ready hex... ");
                bool ok = call_name_rpc(t, "name_update", "alice", "btc", true, "1NewBtcAddr", &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "name")), "alice") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0 &&
                    json_get(&r, "op_return_hex") != NULL;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }

    return failures;
}

static int znam_test_rpc_name_transfer(struct rpc_table *t,
                                       const char *oversize_owner)
{
    int failures = 0;

            /* name_transfer */
            {
                struct json_value r = {0};
                printf("name_transfer: too few args returns usage text... ");
                bool ok = call_name_rpc(t, "name_transfer", "alice", NULL, false, NULL, &r);
                if (ok && strstr(json_get_str(&r), "name_transfer") != NULL) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_transfer: oversize new_owner rejected... ");
                bool ok = call_name_rpc(t, "name_transfer", "alice", oversize_owner, false, NULL, &r);
                if (!ok && strcmp(json_get_str(&r), "Invalid new_owner (1-63 chars)") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_transfer: unknown name rejected... ");
                bool ok = call_name_rpc(t, "name_transfer", "nosuchname", "t1newowner", false, NULL, &r);
                if (!ok && strcmp(json_get_str(&r), "Name not found") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_transfer: valid transfer (no wallet) returns ready hex... ");
                bool ok = call_name_rpc(t, "name_transfer", "alice", "t1newowner", false, NULL, &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "new_owner")), "t1newowner") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }

    return failures;
}

static int znam_test_rpc_name_renew(struct rpc_table *t)
{
    int failures = 0;

            /* name_renew */
            {
                struct json_value r = {0};
                printf("name_renew: unknown name rejected... ");
                bool ok = call_name_rpc(t, "name_renew", "nosuchname", NULL, false, NULL, &r);
                if (!ok && strcmp(json_get_str(&r), "Name not found") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_renew: invalid name rejected... ");
                bool ok = call_name_rpc(t, "name_renew", "INVALID", NULL, false, NULL, &r);
                if (!ok) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_renew: valid renew (no wallet) returns ready hex... ");
                bool ok = call_name_rpc(t, "name_renew", "alice", NULL, false, NULL, &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "name")), "alice") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }

    return failures;
}

static int znam_test_rpc_name_set_record(struct rpc_table *t,
                                         const char *oversize_value)
{
    int failures = 0;

            /* name_set_record */
            {
                struct json_value r = {0};
                printf("name_set_record: unknown name rejected... ");
                bool ok = call_name_rpc(t, "name_set_record", "nosuchname", "btc", true, "1abc", &r);
                if (!ok && strcmp(json_get_str(&r), "Name not found") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_record: invalid type rejected... ");
                bool ok = call_name_rpc(t, "name_set_record", "alice", "notacoin", true, "1abc", &r);
                if (!ok) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_record: oversize value rejected... ");
                bool ok = call_name_rpc(t, "name_set_record", "alice", "btc", true, oversize_value, &r);
                if (!ok && strcmp(json_get_str(&r), "Value too long (max 128 chars)") == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_record: valid record (no wallet) returns ready hex... ");
                bool ok = call_name_rpc(t, "name_set_record", "alice", "btc",
                                       true, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "type")), "bitcoin") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }

    return failures;
}

static int znam_test_rpc_name_set_text(struct rpc_table *t,
                                       const char *oversize_key,
                                       const char *oversize_value)
{
    int failures = 0;

            /* name_set_text */
            {
                struct json_value r = {0};
                printf("name_set_text: too few args returns usage text... ");
                bool ok = call_name_rpc(t, "name_set_text", "alice", NULL, false, NULL, &r);
                if (ok && strstr(json_get_str(&r), "name_set_text") != NULL) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: unknown name rejected... ");
                bool ok = call_name_rpc(t, "name_set_text", "nosuchname", "email", true, "a@b.com", &r);
                if (!ok && strcmp(json_get_str(&r), "Name not found") == 0) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: oversize key rejected... ");
                bool ok = call_name_rpc(t, "name_set_text", "alice", oversize_key, true, "v", &r);
                if (!ok) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: oversize value rejected... ");
                bool ok = call_name_rpc(t, "name_set_text", "alice", "bio", true, oversize_value, &r);
                if (!ok) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: valid with omitted value clears the key... ");
                bool ok = call_name_rpc(t, "name_set_text", "alice", "avatar", false, NULL, &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "key")), "avatar") == 0 &&
                    strcmp(json_get_str(json_get(&r, "value")), "") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: valid with value (no wallet) returns ready hex... ");
                bool ok = call_name_rpc(t, "name_set_text", "alice", "email", true, "a@b.com", &r);
                bool pass = ok &&
                    strcmp(json_get_str(json_get(&r, "value")), "a@b.com") == 0 &&
                    strcmp(json_get_str(json_get(&r, "status")), "ready") == 0;
                if (pass) printf("OK\n");
                else { printf("FAIL\n"); failures++; }
                json_free(&r);
            }

    return failures;
}

static int znam_empty_target_rpcs(struct rpc_table *t)
{
    int failures = 0;
    const char *methods[] = {"name_register", "name_update", "name_set_record"};
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++) {
        struct json_value result = {0};
        const char *name = i == 0 ? "unused-empty" : "alice";
        bool ok = call_name_rpc(t, methods[i], name, "btc", true, "", &result);
        const char *message = json_get_str(&result);
        bool refused = !ok && message && strcmp(message, "Failed to build OP_RETURN script") == 0;
        printf("znam empty RPC %s... %s (ok=%d)\n", methods[i], refused ? "OK" : "FAIL", ok);
        if (!refused) failures++;
        json_free(&result);
    }
    return failures;
}

static int znam_test_rpc_write_surface(void)
{
    int failures = 0;

    /* ── RPC write surface: name_update / name_transfer / name_renew /
     * name_set_record / name_set_text ─────────────────────────────
     *
     * No wallet is wired for this section (rpc_name_set_wallet is never
     * called), so every command takes the same "no wallet loaded" hex
     * fallback branch rpc_name_register already has — this exercises
     * arg validation, existence checks, and the OP_RETURN builders'
     * size limits without needing a funded wallet. */

    printf("\n=== ZNAM RPC write surface (no wallet) ===\n");
    {
        sqlite3 *db = NULL;
        struct node_db ndb = {0};
        bool opened = open_test_names_db(&db, &ndb);
        if (!opened) {
            printf("znam RPC fixture: FAIL (could not open in-memory db)\n");
            failures++;
        } else {
            rpc_name_set_state(&ndb);

            struct znam_entry alice = {0};
            snprintf(alice.name, sizeof(alice.name), "alice");
            snprintf(alice.owner_address, sizeof(alice.owner_address), "t1owner");
            alice.target_type = ZNAM_TYPE_TADDR;
            snprintf(alice.target_value, sizeof(alice.target_value), "t1original");
            memset(alice.reg_txid, 0xCC, 32);
            alice.reg_height = 500;
            alice.expiry_height = 500 + ZNAM_REGISTRATION_TERM_BLOCKS;
            db_znam_save(&ndb, &alice);

            struct rpc_table t;
            rpc_table_init(&t);
            register_name_rpc_commands(&t);

            char oversize_value[ZNAM_VALUE_MAX + 32];
            memset(oversize_value, 'x', sizeof(oversize_value) - 1);
            oversize_value[sizeof(oversize_value) - 1] = '\0';
            char oversize_owner[ZNAM_NAME_MAX + 32];
            memset(oversize_owner, 'y', sizeof(oversize_owner) - 1);
            oversize_owner[sizeof(oversize_owner) - 1] = '\0';
            char oversize_key[ZNAM_TEXT_KEY_MAX + 8];
            memset(oversize_key, 'k', sizeof(oversize_key) - 1);
            oversize_key[sizeof(oversize_key) - 1] = '\0';

            failures += znam_empty_target_rpcs(&t);
            failures += znam_test_rpc_name_update(&t, oversize_value);
            failures += znam_test_rpc_name_transfer(&t, oversize_owner);

            failures += znam_test_rpc_name_renew(&t);

            failures += znam_test_rpc_name_set_record(&t, oversize_value);

            failures += znam_test_rpc_name_set_text(&t, oversize_key,
                                                    oversize_value);

            rpc_name_set_state(NULL);
            sqlite3_close(db);
        }
    }

    return failures;
}

static int znam_test_owner_gate_not_p2pkh(void)
{
    int failures = 0;

    printf("build_owner_base_tx: rejects an address that isn't P2PKH... ");
    {
        static struct wallet w;
        wallet_init(&w);
        struct wallet_tx wtx = {0};
        int64_t fee = 0;
        const char *err = NULL;
        struct zcl_result r = zslp_command_build_owner_base_tx(
            &w, "not-a-valid-address", &wtx, &fee, &err);
        if (!r.ok && err && strstr(err, "not a spendable P2PKH") != NULL)
            printf("OK\n");
        else { printf("FAIL (ok=%d err=%s)\n", r.ok, err ? err : "(null)"); failures++; }
    }

    return failures;
}

static int znam_test_owner_gate_wrong_wallet(void)
{
    int failures = 0;

    printf("build_owner_base_tx: rejects a wallet that lacks the owner's key... ");
    {
        static struct wallet owner_w, other_w;
        init_hd_wallet(&owner_w, 0x11);
        init_hd_wallet(&other_w, 0x22);
        char owner_addr[128] = {0};
        bool got_addr = wallet_get_new_address(&owner_w, owner_addr, sizeof(owner_addr));
        struct wallet_tx wtx = {0};
        int64_t fee = 0;
        const char *err = NULL;
        struct zcl_result r = { .ok = false };
        if (got_addr)
            r = zslp_command_build_owner_base_tx(&other_w, owner_addr, &wtx, &fee, &err);
        if (got_addr && !r.ok && err && strstr(err, "does not control") != NULL)
            printf("OK\n");
        else {
            printf("FAIL (got_addr=%d ok=%d err=%s)\n", got_addr, r.ok, err ? err : "(null)");
            failures++;
        }
    }

    return failures;
}

static int znam_test_owner_gate_no_funded_coin(void)
{
    int failures = 0;

    printf("build_owner_base_tx: rejects owner key held but no funded coin... ");
    {
        static struct wallet w;
        init_hd_wallet(&w, 0x33);
        char addr[128] = {0};
        bool got_addr = wallet_get_new_address(&w, addr, sizeof(addr));
        struct wallet_tx wtx = {0};
        int64_t fee = 0;
        const char *err = NULL;
        struct zcl_result r = { .ok = false };
        if (got_addr)
            r = zslp_command_build_owner_base_tx(&w, addr, &wtx, &fee, &err);
        if (got_addr && !r.ok && err && strstr(err, "no spendable coin") != NULL)
            printf("OK\n");
        else {
            printf("FAIL (got_addr=%d ok=%d err=%s)\n", got_addr, r.ok, err ? err : "(null)");
            failures++;
        }
    }

    return failures;
}

static bool znam_test_signed_op_return_matches(struct wallet *w,
                                               struct wallet_tx *wtx,
                                               bool base_ok, bool prepared_ok,
                                               int64_t fee,
                                               const uint8_t *script,
                                               size_t script_len)
{
    return base_ok && prepared_ok && wtx->tx.num_vout == 3 &&
        wtx->tx.vout[0].value == 0 &&
        wtx->tx.vout[0].script_pub_key.size == script_len &&
        memcmp(wtx->tx.vout[0].script_pub_key.data, script, script_len) == 0 &&
        wtx->tx.vout[1].value == 546 &&
        wtx->tx.vout[2].value == (20000 - 546 - fee) &&
        wtx->tx.vin[0].script_sig.size > 0 &&
        !uint256_is_null(&wtx->tx.hash) &&
        wallet_get_tx(w, &wtx->tx.hash) == NULL;
}

static int znam_test_owner_gate_signed_bytes(void)
{
    int failures = 0;

    printf("build_owner_base_tx: prepares exact signed OP_RETURN bytes without broadcast... ");
    {
        static struct wallet w;
        init_hd_wallet(&w, 0x44);
        char addr[128] = {0};
        struct key_id kid;
        bool got_addr = wallet_get_new_address_with_key_id(&w, addr, sizeof(addr), &kid);
        bool funded = got_addr && fund_wallet_key(&w, &kid, 20000);
        struct wallet_tx wtx = {0};
        int64_t fee = 0;
        const char *err = NULL;
        struct zcl_result r = { .ok = false };
        if (funded)
            r = zslp_command_build_owner_base_tx(&w, addr, &wtx, &fee, &err);
        bool base_ok = funded && r.ok && wtx.tx.num_vin == 1 &&
            wtx.tx.num_vout == 2 &&
            wtx.tx.vout[0].value == 546 &&
            wtx.tx.vout[1].value == (20000 - 546 - fee) &&
            fee == w.default_fee;
        uint8_t script[512];
        size_t script_len = base_ok
            ? znam_build_renew(script, sizeof(script), "alice") : 0;
        struct zcl_result prepared = { .ok = false };
        if (script_len > 0)
            prepared = zslp_command_prepare_with_op_return(
                &w, &wtx, script, script_len);
        bool pass = znam_test_signed_op_return_matches(&w, &wtx, base_ok,
                                                       prepared.ok, fee,
                                                       script, script_len);
        if (pass) printf("OK\n");
        else {
            printf("FAIL (got_addr=%d funded=%d base=%d prepared=%d vin=%zu vout=%zu fee=%" PRId64 ")\n",
                   got_addr, funded, base_ok, prepared.ok,
                   wtx.tx.num_vin, wtx.tx.num_vout, fee);
            failures++;
        }
        if (r.ok) transaction_free(&wtx.tx);
    }

    return failures;
}

static int znam_test_rpc_non_owner_rejected(void)
{
    int failures = 0;

    /* RPC-level: a wallet that does not hold the current owner's key is
     * refused a clean error for every owner-restricted command, instead
     * of silently broadcasting a tx the projection will just ignore. */
    printf("\n=== ZNAM RPC write surface: non-owner rejected ===\n");
    {
        sqlite3 *db = NULL;
        struct node_db ndb = {0};
        bool opened = open_test_names_db(&db, &ndb);
        static struct wallet owner_w, attacker_w;
        static struct tx_mempool dummy_mp;
        static struct main_state dummy_ms;
        static struct coins_view_cache dummy_cv;
        memset(&dummy_mp, 0, sizeof(dummy_mp));
        memset(&dummy_ms, 0, sizeof(dummy_ms));
        memset(&dummy_cv, 0, sizeof(dummy_cv));
        init_hd_wallet(&owner_w, 0x55);
        init_hd_wallet(&attacker_w, 0x66);

        char owner_addr[128] = {0};
        bool got_addr = opened && wallet_get_new_address(&owner_w, owner_addr, sizeof(owner_addr));

        if (!got_addr) {
            printf("znam non-owner RPC fixture: FAIL (setup)\n");
            failures++;
        } else {
            struct znam_entry alice = {0};
            snprintf(alice.name, sizeof(alice.name), "alice");
            snprintf(alice.owner_address, sizeof(alice.owner_address), "%s", owner_addr);
            alice.target_type = ZNAM_TYPE_TADDR;
            snprintf(alice.target_value, sizeof(alice.target_value), "t1original");
            memset(alice.reg_txid, 0xDD, 32);
            alice.reg_height = 700;
            alice.expiry_height = 700 + ZNAM_REGISTRATION_TERM_BLOCKS;
            db_znam_save(&ndb, &alice);

            rpc_name_set_state(&ndb);
            /* attacker_w does NOT hold owner_w's key — the only wallet the
             * controller has to sign with. mempool/main_state/coins_tip are
             * unused placeholders: build_owner_base_tx fails (and the RPC
             * returns) before commit_with_op_return ever touches them. */
            rpc_name_set_wallet(&attacker_w, &dummy_mp, &dummy_ms, &dummy_cv);

            struct rpc_table t;
            rpc_table_init(&t);
            register_name_rpc_commands(&t);
            const char *want = "wallet does not control the name owner's private key";

            {
                struct json_value r = {0};
                printf("name_update: non-owner rejected... ");
                bool ok = call_name_rpc(&t, "name_update", "alice", "btc", true, "1x", &r);
                if (!ok && strcmp(json_get_str(&r), want) == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_transfer: non-owner rejected... ");
                bool ok = call_name_rpc(&t, "name_transfer", "alice", "t1attacker", false, NULL, &r);
                if (!ok && strcmp(json_get_str(&r), want) == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_record: non-owner rejected... ");
                bool ok = call_name_rpc(&t, "name_set_record", "alice", "btc", true, "1x", &r);
                if (!ok && strcmp(json_get_str(&r), want) == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }
            {
                struct json_value r = {0};
                printf("name_set_text: non-owner rejected... ");
                bool ok = call_name_rpc(&t, "name_set_text", "alice", "email", true, "a@b.com", &r);
                if (!ok && strcmp(json_get_str(&r), want) == 0) printf("OK\n");
                else { printf("FAIL (ok=%d msg=%s)\n", ok, json_get_str(&r)); failures++; }
                json_free(&r);
            }

            /* Reset the module-global wallet/state BEFORE any other test
             * in this process runs — g_name_wallet etc. are statics in
             * name_controller.c that every other name_* RPC test (in
             * test_api.c) relies on being NULL ("no wallet" branch). */
            rpc_name_set_wallet(NULL, NULL, NULL, NULL);
            rpc_name_set_state(NULL);
        }
        if (opened) sqlite3_close(db);
    }

    return failures;
}

#define ZF_CHECK(label, condition) do { \
    bool passed_ = (condition); \
    printf("znam parser fixture %s... %s\n", label, passed_ ? "OK" : "FAIL"); \
    if (!passed_) failures++; \
} while (0)

static void zf_header(struct overlay_writer *w, uint8_t *buf, size_t cap,
                      uint8_t cmd, const uint8_t *name, size_t name_len)
{
    overlay_writer_begin(w, buf, cap, ZNAM_LOKAD_BYTES);
    overlay_put_u8(w, 1);
    overlay_put_u8(w, cmd);
    overlay_put_field(w, name, name_len);
}

static int zf_trailing_commands(void)
{
    int failures = 0;
    for (uint8_t cmd = 1; cmd <= 6; cmd++) {
        uint8_t buf[512]; struct overlay_writer w;
        zf_header(&w, buf, sizeof buf, cmd, (const uint8_t *)"alice", 5);
        if (cmd == ZNAM_CMD_REGISTER || cmd == ZNAM_CMD_UPDATE || cmd == ZNAM_CMD_SET_RECORD) {
            overlay_put_u8(&w, ZNAM_TYPE_BTC);
            overlay_put_field(&w, (const uint8_t *)"target", 6);
        } else if (cmd == ZNAM_CMD_TRANSFER) {
            overlay_put_field(&w, (const uint8_t *)"owner", 5);
        } else if (cmd == ZNAM_CMD_SET_TEXT) {
            overlay_put_field(&w, (const uint8_t *)"key", 3);
            overlay_put_field(&w, (const uint8_t *)"value", 5);
        }
        size_t n = overlay_writer_finish(&w);
        if (n < sizeof buf) buf[n++] = 0xff;
        struct znam_message msg;
        bool ok = n > 0 && znam_parse(buf, n, &msg);
        ZF_CHECK("all commands accept trailing byte", ok && msg.command == (enum znam_command)cmd && strcmp(msg.name, "alice") == 0);
    }
    return failures;
}

static int zf_embedded_nul(void)
{
    int failures = 0;
    uint8_t buf[512]; struct overlay_writer w;
    const uint8_t name[] = {'a','b',0,'z'}, value[] = {'x',0,'y'};
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, name, sizeof name);
    overlay_put_u8(&w, ZNAM_TYPE_BTC);
    overlay_put_field(&w, value, sizeof value);
    size_t n = overlay_writer_finish(&w); struct znam_message msg;
    bool ok = n && znam_parse(buf, n, &msg);
    ZF_CHECK("name and target retain embedded NUL bytes", ok && memcmp(msg.name, name, sizeof name) == 0 && memcmp(msg.target_value, value, sizeof value) == 0);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, value, sizeof value); overlay_put_field(&w, value, sizeof value);
    n = overlay_writer_finish(&w); ok = n && znam_parse(buf, n, &msg);
    ZF_CHECK("text key and value retain embedded NUL bytes", ok && memcmp(msg.text_key, value, sizeof value) == 0 && memcmp(msg.text_value, value, sizeof value) == 0);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_TRANSFER, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, value, sizeof value);
    n = overlay_writer_finish(&w); ok = n && znam_parse(buf, n, &msg);
    ZF_CHECK("owner retains embedded NUL bytes", ok && memcmp(msg.new_owner, value, sizeof value) == 0);
    return failures;
}

static int zf_partial_fields(void)
{
    int failures = 0; uint8_t buf[512]; struct overlay_writer w; struct znam_message msg;
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, (const uint8_t *)"alice", 5);
    size_t name_end = w.off;
    overlay_put_u8(&w, ZNAM_TYPE_BTC); size_t type_end = w.off;
    overlay_put_field(&w, (const uint8_t *)"target", 6);
    size_t full = overlay_writer_finish(&w);
    bool ok = znam_parse(buf, name_end, &msg);
    ZF_CHECK("missing target type retains command and name", !ok && msg.command == ZNAM_CMD_REGISTER && strcmp(msg.name, "alice") == 0 && msg.target_type == 0);
    ok = znam_parse(buf, type_end, &msg);
    ZF_CHECK("missing target value retains type", !ok && msg.command == ZNAM_CMD_REGISTER && msg.target_type == ZNAM_TYPE_BTC && msg.target_value[0] == 0);
    ok = znam_parse(buf, full - 1, &msg);
    ZF_CHECK("truncated target retains type", !ok && msg.target_type == ZNAM_TYPE_BTC);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, (const uint8_t *)"key", 3); size_t key_end = w.off;
    ok = znam_parse(buf, key_end, &msg);
    ZF_CHECK("missing text value retains key", !ok && msg.command == ZNAM_CMD_SET_TEXT && strcmp(msg.text_key, "key") == 0 && msg.text_value[0] == 0);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_RENEW, (const uint8_t *)"Bad", 3);
    ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("invalid name resets command but retains name", !ok && msg.command == ZNAM_CMD_INVALID && strcmp(msg.name, "Bad") == 0);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_RENEW, NULL, 0);
    ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("empty name retains command", !ok && msg.command == ZNAM_CMD_RENEW && msg.name[0] == 0);
    return failures;
}

static int zf_bounds_and_type(void)
{
    int failures = 0; uint8_t buf[512], name[ZNAM_NAME_MAX + 1], value[ZNAM_VALUE_MAX + 1];
    memset(name, 'a', sizeof name); memset(value, 'v', sizeof value);
    struct overlay_writer w; struct znam_message msg;
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, name, ZNAM_NAME_MAX);
    overlay_put_u8(&w, ZNAM_TYPE_CONTENT); overlay_put_field(&w, value, ZNAM_VALUE_MAX);
    bool ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("maximum name and target accepted", ok && strlen(msg.name) == ZNAM_NAME_MAX && strlen(msg.target_value) == ZNAM_VALUE_MAX);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_RENEW, name, sizeof name);
    ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("overlong name retains command", !ok && msg.command == ZNAM_CMD_RENEW);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, (const uint8_t *)"alice", 5);
    overlay_put_u8(&w, ZNAM_TYPE_CONTENT + 1); overlay_put_field(&w, value, 1);
    ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("invalid type leaves type unset", !ok && msg.command == ZNAM_CMD_REGISTER && msg.target_type == 0);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, (const uint8_t *)"alice", 5);
    overlay_put_u8(&w, ZNAM_TYPE_BTC); overlay_put_field(&w, value, sizeof value);
    ok = znam_parse(buf, overlay_writer_finish(&w), &msg);
    ZF_CHECK("overlong target retains type", !ok && msg.target_type == ZNAM_TYPE_BTC);
    return failures;
}
static bool zf_same_fields(const struct znam_message *a, const struct znam_message *b)
{
    return a->command == b->command && a->target_type == b->target_type &&
        memcmp(a->name, b->name, sizeof a->name) == 0 &&
        memcmp(a->target_value, b->target_value, sizeof a->target_value) == 0 &&
        memcmp(a->new_owner, b->new_owner, sizeof a->new_owner) == 0 &&
        memcmp(a->text_key, b->text_key, sizeof a->text_key) == 0 &&
        memcmp(a->text_value, b->text_value, sizeof a->text_value) == 0;
}

static bool zf_refused_fields(const uint8_t *buf, size_t n, const struct znam_message *expected)
{
    struct znam_message got;
    memset(&got, 0xa5, sizeof got);
    return !znam_parse(buf, n, &got) && zf_same_fields(&got, expected);
}

static int zf_seeded_partial(void)
{
    int failures = 0; uint8_t buf[512]; struct overlay_writer w;
    struct znam_message want = {0};
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_REGISTER, (const uint8_t *)"alice", 5);
    want.command = ZNAM_CMD_REGISTER; memcpy(want.name, "alice", 6);
    ZF_CHECK("missing type clears all later fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_u8(&w, ZNAM_TYPE_BTC); want.target_type = ZNAM_TYPE_BTC;
    ZF_CHECK("missing target clears later fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_field(&w, NULL, 0);
    ZF_CHECK("empty target retains prior fields", zf_refused_fields(buf, w.off, &want));
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_TRANSFER, (const uint8_t *)"alice", 5);
    memset(&want, 0, sizeof want); want.command = ZNAM_CMD_TRANSFER; memcpy(want.name, "alice", 6);
    ZF_CHECK("missing owner clears later fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_field(&w, NULL, 0);
    ZF_CHECK("empty owner retains prior fields", zf_refused_fields(buf, w.off, &want));
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    memset(&want, 0, sizeof want); want.command = ZNAM_CMD_SET_TEXT; memcpy(want.name, "alice", 6);
    ZF_CHECK("missing key clears later fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_field(&w, NULL, 0);
    ZF_CHECK("empty key retains prior fields", zf_refused_fields(buf, w.off, &want));
    return failures;
}

static int zf_seeded_name_and_text(void)
{
    int failures = 0; uint8_t buf[512], field[ZNAM_TEXT_VAL_MAX + 1];
    memset(field, 'x', sizeof field);
    struct overlay_writer w; struct znam_message want = {0};
    overlay_writer_begin(&w, buf, sizeof buf, ZNAM_LOKAD_BYTES); overlay_put_u8(&w, 1); overlay_put_u8(&w, ZNAM_CMD_RENEW);
    want.command = ZNAM_CMD_RENEW;
    ZF_CHECK("missing name retains command and clears fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_field(&w, (const uint8_t *)"alice", 5);
    ZF_CHECK("truncated name retains command and clears fields", zf_refused_fields(buf, w.off - 1, &want));
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, (const uint8_t *)"key", 3);
    memset(&want, 0, sizeof want); want.command = ZNAM_CMD_SET_TEXT; memcpy(want.name, "alice", 6); memcpy(want.text_key, "key", 4);
    ZF_CHECK("missing text value retains key and clears fields", zf_refused_fields(buf, w.off, &want));
    overlay_put_field(&w, field, sizeof field);
    ZF_CHECK("overlong text value retains key and clears fields", zf_refused_fields(buf, w.off, &want));
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_TRANSFER, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, field, sizeof want.new_owner);
    memset(&want, 0, sizeof want); want.command = ZNAM_CMD_TRANSFER; memcpy(want.name, "alice", 6);
    ZF_CHECK("overlong owner retains prior fields", zf_refused_fields(buf, w.off, &want));
    return failures;
}

static int zf_text_owner_limits(void)
{
    int failures = 0; uint8_t buf[512], key[ZNAM_TEXT_KEY_MAX + 1], value[ZNAM_TEXT_VAL_MAX];
    memset(key, 'k', sizeof key); memset(value, 'v', sizeof value);
    struct overlay_writer w; struct znam_message got, want = {0};
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, key, ZNAM_TEXT_KEY_MAX); overlay_put_field(&w, value, sizeof value);
    bool ok = znam_parse(buf, w.off, &got);
    ZF_CHECK("maximum text key and value accepted", ok && strlen(got.text_key) == ZNAM_TEXT_KEY_MAX && strlen(got.text_value) == ZNAM_TEXT_VAL_MAX);
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_SET_TEXT, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, key, sizeof key);
    want.command = ZNAM_CMD_SET_TEXT; memcpy(want.name, "alice", 6);
    ZF_CHECK("overlong key retains prior fields", zf_refused_fields(buf, w.off, &want));
    zf_header(&w, buf, sizeof buf, ZNAM_CMD_TRANSFER, (const uint8_t *)"alice", 5);
    overlay_put_field(&w, value, sizeof got.new_owner - 1);
    ok = znam_parse(buf, w.off, &got);
    ZF_CHECK("maximum owner accepted", ok && strlen(got.new_owner) == sizeof got.new_owner - 1);
    return failures;
}

#undef ZF_CHECK

static int znam_empty_builders(void)
{
    int failures = 0; uint8_t buf[512];
    size_t lengths[] = {
        znam_build_register(buf, sizeof buf, "alice", ZNAM_TYPE_BTC, ""),
        znam_build_update(buf, sizeof buf, "alice", ZNAM_TYPE_BTC, ""),
        znam_build_set_record(buf, sizeof buf, "alice", ZNAM_TYPE_BTC, ""),
        znam_build_transfer(buf, sizeof buf, "alice", ""),
    };
    const char *labels[] = {"register", "update", "set_record", "transfer"};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        printf("znam empty builder %s... %s (length=%zu)\n", labels[i], lengths[i] == 0 ? "OK" : "FAIL", lengths[i]);
        if (lengths[i] != 0) failures++;
    }
    return failures;
}

/* Stored corruption must not be silently shortened into a valid record. */
static bool znam_read_fixture(struct node_db *ndb)
{
    return sqlite3_exec(ndb->db,
        "DELETE FROM znam_names; DELETE FROM znam_text_records;"
        "DELETE FROM znam_addr_records;"
        "INSERT INTO znam_names VALUES('readcase','owner',1,'target',"
        "zeroblob(32),10,zeroblob(32),20);"
        "INSERT INTO znam_text_records VALUES('readcase','key','value');"
        "INSERT INTO znam_addr_records VALUES('readcase',1,'address');",
        NULL, NULL, NULL) == SQLITE_OK;
}

static int znam_text_read_corruption(struct node_db *ndb)
{
    static const char *sql[] = {
        "UPDATE znam_text_records SET value=NULL",
        "UPDATE znam_text_records SET value='12345678'",
        "UPDATE znam_text_records SET value=CAST(X'610062' AS TEXT)",
        "UPDATE znam_text_records SET value=CAST(X'c0af' AS TEXT)"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(sql) / sizeof(sql[0]); ++i) {
        char out[8], untouched[8];
        memset(out, '!', sizeof(out));
        memset(untouched, '!', sizeof(untouched));
        bool seeded = znam_read_fixture(ndb) &&
            sqlite3_exec(ndb->db, sql[i], NULL, NULL, NULL) == SQLITE_OK;
        bool rejected = !db_znam_text_get(ndb, "readcase", "key", out,
                                          sizeof(out));
        bool ok = seeded && rejected &&
            memcmp(out, untouched, sizeof(out)) == 0;
        printf("znam text corrupt read %zu preserves output... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static int znam_name_read_corruption(struct node_db *ndb)
{
    static const char *sql[] = {
        "UPDATE znam_names SET owner_address=printf('%080d',1)",
        "UPDATE znam_names SET target_value=printf('%0300d',1)",
        "UPDATE znam_names SET owner_address=CAST(X'610062' AS TEXT)",
        "UPDATE znam_names SET target_value=CAST(X'c0af' AS TEXT)",
        "UPDATE znam_names SET target_type=256",
        "UPDATE znam_names SET reg_height=4294967296",
        "UPDATE znam_names SET expiry_height=4294967296",
        "UPDATE znam_names SET name=printf('%080d',1)",
        "UPDATE znam_names SET name=CAST(X'72656164636173650078' AS TEXT)"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(sql) / sizeof(sql[0]); ++i) {
        struct znam_entry rows[2];
        bool seeded = znam_read_fixture(ndb) &&
            sqlite3_exec(ndb->db, sql[i], NULL, NULL, NULL) == SQLITE_OK;
        bool found = db_znam_find(ndb, "readcase", rows);
        int count = db_znam_list(ndb, rows, 2);
        int owned = db_znam_list_by_owner(ndb, "owner", rows, 2);
        bool ok = seeded && !found && count == 0 && owned == 0;
        printf("znam corrupt name read %zu omitted... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static int znam_record_list_corruption(struct node_db *ndb)
{
    static const char *sql[] = {
        "UPDATE znam_text_records SET key=printf('%0100d',1)",
        "UPDATE znam_text_records SET value=CAST(X'610062' AS TEXT)",
        "UPDATE znam_addr_records SET address=CAST(X'c0af' AS TEXT)",
        "UPDATE znam_addr_records SET coin_type=256"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(sql) / sizeof(sql[0]); ++i) {
        struct znam_text_record texts[2];
        struct znam_addr_record addrs[2];
        bool seeded = znam_read_fixture(ndb) &&
            sqlite3_exec(ndb->db, sql[i], NULL, NULL, NULL) == SQLITE_OK;
        int count = i < 2 ? db_znam_text_list(ndb, "readcase", texts, 2) :
                            db_znam_addr_list(ndb, "readcase", addrs, 2);
        bool ok = seeded && count == 0;
        printf("znam corrupt record list %zu omitted... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static int znam_list_capacity_overflow(struct node_db *ndb)
{
    struct znam_entry rows[1];
    struct znam_text_record texts[1];
    struct znam_addr_record addrs[1];
    size_t max = (size_t)INT_MAX + 1;
    bool ok = znam_read_fixture(ndb);
    ok &= db_znam_list(ndb, rows, max) == -1;
    ok &= db_znam_list_by_owner(ndb, "owner", rows, max) == -1;
    ok &= db_znam_list_wallet_owned(ndb, rows, max) == -1;
    ok &= db_znam_text_list(ndb, "readcase", texts, max) == -1;
    ok &= db_znam_addr_list(ndb, "readcase", addrs, max) == -1;
    printf("znam list capacity overflow fails closed... %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static int znam_read_interrupt(void *ctx)
{
    (void)ctx;
    return 1;
}

static int znam_list_interruption(struct node_db *ndb)
{
    struct znam_entry rows[2];
    struct znam_text_record texts[2];
    struct znam_addr_record addrs[2];
    bool seeded = znam_read_fixture(ndb);
    sqlite3_progress_handler(ndb->db, 1, znam_read_interrupt, NULL);
    int names = db_znam_list(ndb, rows, 2);
    int owners = db_znam_list_by_owner(ndb, "owner", rows, 2);
    int text = db_znam_text_list(ndb, "readcase", texts, 2);
    int addr = db_znam_addr_list(ndb, "readcase", addrs, 2);
    sqlite3_progress_handler(ndb->db, 0, NULL, NULL);
    bool ok = seeded && names == -1 && owners == -1 &&
              text == -1 && addr == -1;
    printf("znam interrupted lists fail closed... %s\n", ok ? "OK" : "FAIL");
    return !ok;
}

static bool znam_wallet_read_fixture(struct node_db *ndb)
{
    return znam_read_fixture(ndb) && sqlite3_exec(ndb->db,
        "CREATE TABLE IF NOT EXISTS wallet_keys(pubkey_hash BLOB);"
        "CREATE TABLE IF NOT EXISTS wallet_watch_only(address TEXT);"
        "DELETE FROM wallet_keys; DELETE FROM wallet_watch_only;",
        NULL, NULL, NULL) == SQLITE_OK;
}

static int znam_wallet_corrupt_reads(struct node_db *ndb)
{
    static const char *sql[] = {
        "INSERT INTO wallet_watch_only VALUES(printf('%064d',1))",
        "INSERT INTO wallet_watch_only VALUES(CAST(X'610062' AS TEXT))",
        "INSERT INTO wallet_keys VALUES(X'aa')",
        ("INSERT INTO wallet_watch_only VALUES('owner');"
         "UPDATE znam_names SET target_type=256")
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(sql) / sizeof(sql[0]); ++i) {
        struct znam_entry row;
        bool seeded = znam_wallet_read_fixture(ndb) &&
            sqlite3_exec(ndb->db, sql[i], NULL, NULL, NULL) == SQLITE_OK;
        int count = db_znam_list_wallet_owned(ndb, &row, 1);
        bool ok = seeded && count == (i == 3 ? 0 : -1);
        printf("znam wallet malformed row %zu fails closed... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static bool znam_wallet_cross_duplicate(struct node_db *ndb, bool keys)
{
    static const uint8_t hash[] = "00000000000000000001";
    char address[64], sql[384];
    znam_test_p2pkh(hash, address);
    if (!address[0]) return false;
    if (keys) {
        snprintf(sql, sizeof(sql),
            "INSERT INTO wallet_watch_only VALUES('%s')", address);
    } else {
        snprintf(sql, sizeof(sql),
            "UPDATE wallet_watch_only SET address='%s' WHERE address='watch-0001';"
            "INSERT INTO wallet_keys VALUES(CAST('00000000000000000001' AS BLOB))",
            address);
    }
    return sqlite3_exec(ndb->db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int znam_wallet_capacity_case(struct node_db *ndb, bool keys)
{
    const char *seed = keys ?
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n"
        " WHERE x<4096) INSERT INTO wallet_keys"
        " SELECT CAST(printf('%020d',x) AS BLOB) FROM n" :
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n"
        " WHERE x<4096) INSERT INTO wallet_watch_only"
        " SELECT printf('watch-%04d',x) FROM n";
    const char *overflow = keys ?
        "INSERT INTO wallet_keys VALUES(CAST(printf('%020d',4097) AS BLOB))" :
        "INSERT INTO wallet_watch_only VALUES('watch-4097')";
    bool ok = znam_wallet_read_fixture(ndb);
    struct znam_entry row;
    ok &= sqlite3_exec(ndb->db, seed, NULL, NULL, NULL) == SQLITE_OK;
    ok &= db_znam_wallet_address_count(ndb) == 4096;
    ok &= db_znam_list_wallet_owned(ndb, &row, 1) == 0;
    ok &= znam_wallet_cross_duplicate(ndb, keys);
    ok &= db_znam_wallet_address_count(ndb) == 4096;
    ok &= db_znam_list_wallet_owned(ndb, &row, 1) == 0;
    ok &= sqlite3_exec(ndb->db, overflow, NULL, NULL, NULL) == SQLITE_OK;
    ok &= db_znam_wallet_address_count(ndb) == -1;
    ok &= db_znam_list_wallet_owned(ndb, &row, 1) == -1;
    printf("znam wallet %s exact capacity and overflow... %s\n",
           keys ? "keys" : "watch", ok ? "OK" : "FAIL");
    return !ok;
}

static int znam_wallet_interrupted_read(struct node_db *ndb)
{
    bool seeded = znam_wallet_read_fixture(ndb);
    struct znam_entry row;
    sqlite3_progress_handler(ndb->db, 1, znam_read_interrupt, NULL);
    int count = db_znam_wallet_address_count(ndb);
    int listed = db_znam_list_wallet_owned(ndb, &row, 1);
    sqlite3_progress_handler(ndb->db, 0, NULL, NULL);
    bool ok = seeded && count == -1 && listed == -1;
    printf("znam wallet interrupted reads fail closed... %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static int znam_entry_validation_bounds(struct node_db *ndb)
{
    int failures = 0;
    for (int i = 0; i < 6; ++i) {
        struct znam_entry entry;
        bool seeded = znam_read_fixture(ndb) &&
            db_znam_find(ndb, "readcase", &entry);
        if (!seeded) { failures++; continue; }
        entry.reg_txid[0] = 1;
        switch (i) {
        case 0: memset(entry.owner_address, 'x', sizeof(entry.owner_address)); break;
        case 1: entry.target_value[0] = '\0'; break;
        case 2: memset(entry.target_value, 'x', sizeof(entry.target_value)); break;
        case 3: entry.expiry_height = entry.reg_height - 1; break;
        case 4: entry.owner_address[0] = '\0'; break;
        default: entry.expiry_height = 0; break;
        }
        bool saved = db_znam_save(ndb, &entry);
        bool ok = saved == (i == 5);
        printf("znam entry validator boundary %d... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static bool strict_refusal(const uint8_t *wire, size_t n)
{
    struct znam_message msg;
    const uint8_t zero[sizeof(msg)] = {0};
    memset(&msg, 0xa5, sizeof(msg));
    return !znam_parse_strict(wire, n, &msg) && !memcmp(&msg, zero, sizeof(msg));
}

static bool strict_roundtrip(uint8_t *wire, size_t n)
{
    struct znam_message msg;
    if (!n || !znam_parse_strict(wire, n, &msg)) return false;
    for (size_t cut = 0; cut < n; cut++)
        if (!strict_refusal(wire, cut)) return false;
    wire[n] = 0;
    if (!strict_refusal(wire, n + 1)) return false;
    /* Each fixture uses short pushes. Inject a NUL inside each string. */
    for (size_t i = 10; i < n; i += 1 + wire[i]) {
        if (wire[i] < 2) continue;
        uint8_t saved = wire[i + 2];
        wire[i + 2] = 0;
        if (!strict_refusal(wire, n)) return false;
        wire[i + 2] = saved;
    }
    return true;
}

static int znam_strict_wire(void)
{
    uint8_t b[256];
    bool ok = strict_roundtrip(b, znam_build_register(b, sizeof b, "alice", 1, "host"));
    ok &= strict_roundtrip(b, znam_build_update(b, sizeof b, "alice", 1, "host"));
    ok &= strict_roundtrip(b, znam_build_transfer(b, sizeof b, "alice", "owner"));
    ok &= strict_roundtrip(b, znam_build_set_record(b, sizeof b, "alice", 1, "host"));
    ok &= strict_roundtrip(b, znam_build_set_text(b, sizeof b, "alice", "key", "value"));
    size_t n = znam_build_renew(b, sizeof b, "alice");
    if (n != 16) return 1;
    ok &= strict_roundtrip(b, n);
    memmove(b + 11, b + 10, n - 10);
    b[10] = 0x4c;
    ok &= strict_refusal(b, n + 1) && strict_refusal(b, SIZE_MAX);
    ok &= !znam_validate_name("\xd0\xb0lice");
    printf("znam strict wire and labels... %s\n", ok ? "OK" : "FAIL");
    return !ok;
}

static int znam_lookup_baseline(struct node_db *ndb)
{
    enum { rounds = 10000 };
    struct znam_message msg;
    struct znam_entry entry;
    uint8_t b[256];
    size_t n = znam_build_register(b, sizeof b, "readcase", 1, "target");
    if (!znam_read_fixture(ndb)) return 1;
    int64_t start = clock_now_monotonic_ns();
    for (int i = 0; i < rounds; i++)
        if (!znam_validate_name("readcase")) return 1;
    int64_t validated = clock_now_monotonic_ns();
    for (int i = 0; i < rounds; i++)
        if (!znam_parse_strict(b, n, &msg)) return 1;
    int64_t parsed = clock_now_monotonic_ns();
    for (int i = 0; i < rounds; i++)
        if (!db_znam_find(ndb, msg.name, &entry)) return 1;
    int64_t end = clock_now_monotonic_ns();
    double scale = 1000.0 * rounds;
    printf("znam baseline n=%d validate=%.4f strict_parse=%.4f resolve=%.4f us/op\n",
           rounds, (validated-start)/scale, (parsed-validated)/scale, (end-parsed)/scale);
    if (strcmp(entry.target_value, "target")) return 1;
    struct znam_entry before;
    memset(&before, 0xa5, sizeof(before));
    memcpy(&entry, &before, sizeof(entry));
    if (sqlite3_exec(ndb->db, "UPDATE znam_names SET expiry_height=9",
                     NULL, NULL, NULL) != SQLITE_OK) return 1;
    return db_znam_find_read(ndb, "readcase", &entry) != DB_ZNAM_READ_CORRUPT ||
           memcmp(&entry, &before, sizeof(entry)) != 0;
}

static int znam_intent_bad_inputs(struct rpc_table *table)
{
    static const char *bad[] = {
        "[{\"wallet_scope\":\"dev\",\"confirm\":\"true\"}]",
        "[{\"wallet_scope\":\"dev\",\"confirm\":true,\"plan_id\":\"bad\",\"operation\":\"register\"}]",
        "[{\"wallet_scope\":\"dev\",\"plan_id\":\"bad\",\"operation\":\"register\"}]",
        "[{\"wallet_scope\":\"dev\",\"operation\":\"set_text\",\"value\":42}]",
        "[{\"wallet_scope\":\"dev\",\"operation\":\"unknown\"}]",
        "[{\"wallet_scope\":\"dev\",\"operation\":\"register\",\"name\":\"alice\","
        "\"type\":\"taddr\",\"value\":\"target\",\"idempotency_key\":\"test\",\"extra\":true}]",
        "[{\"wallet_scope\":\"dev\",\"operation\":\"renew\",\"name\":\"alice\","
        "\"idempotency_key\":\"test\",\"new_owner\":\"t1newowner\"}]",
        "[{\"wallet_scope\":\"dev\",\"operation\":\"set_text\",\"name\":\"alice\","
        "\"key\":\"avatar\",\"value\":\"\",\"idempotency_key\":\"test\",\"type\":\"taddr\"}]",
        "[{},{}]"
    };
    const struct rpc_command *cmd = rpc_table_find(table, "znam_intent");
    if (!cmd) return 1;
    int failures = 0;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct json_value params = {0}, result = {0};
        bool ok = json_read(&params, bad[i], strlen(bad[i])) &&
                  !cmd->actor(&params, false, &result);
        const char *message = json_get_str(&result);
        ok &= message != NULL &&
              (strstr(message, "Invalid ZNAM intent") || strstr(message, "requires one object"));
        failures += !ok;
        json_free(&params);
        json_free(&result);
    }
    printf("znam malformed intents: %zu cases, %d failures\n",
           sizeof(bad) / sizeof(bad[0]), failures);
    return failures;
}

static int znam_read_fail_closed(void)
{
    sqlite3 *db = NULL;
    struct node_db ndb = {0};
    if (!open_test_names_db(&db, &ndb)) return 1;
    int failures = znam_text_read_corruption(&ndb);
    struct rpc_table table = {0};
    rpc_table_init(&table);
    register_znam_intent_rpc_command(&table);
    failures += znam_intent_bad_inputs(&table);
    failures += znam_lookup_baseline(&ndb);
    failures += znam_strict_wire();
    failures += znam_name_read_corruption(&ndb);
    failures += znam_record_list_corruption(&ndb);
    failures += znam_list_capacity_overflow(&ndb);
    failures += znam_list_interruption(&ndb);
    failures += znam_wallet_corrupt_reads(&ndb);
    failures += znam_wallet_capacity_case(&ndb, false);
    failures += znam_wallet_capacity_case(&ndb, true);
    failures += znam_wallet_interrupted_read(&ndb);
    failures += znam_entry_validation_bounds(&ndb);
    sqlite3_close(db);
    return failures;
}

int test_znam(void)
{
    int failures = 0;
    failures += znam_empty_builders();
    failures += zf_trailing_commands() + zf_embedded_nul() + zf_partial_fields() + zf_bounds_and_type();
    failures += zf_seeded_partial() + zf_seeded_name_and_text() + zf_text_owner_limits();
    failures += znam_addr_save_bounds();
    failures += znam_read_fail_closed();

    /* ── Name validation ──────────────────────────────────────── */

    printf("\n=== ZNAM Tests ===\n");

    failures += znam_test_validate_name_accepts_rejects();
    failures += znam_test_validate_name_bounds_and_digits();

    failures += znam_test_roundtrip_register();
    failures += znam_test_roundtrip_update_transfer();
    failures += znam_test_roundtrip_renew_set_record();
    failures += znam_test_roundtrip_set_text();

    failures += znam_test_parse_rejects();

    failures += znam_test_builder_reject_inputs();
    failures += znam_test_builder_accept_register_types();
    failures += znam_test_builder_accept_update_btc();
    failures += znam_test_builder_reject_types_values();
    failures += znam_test_builder_relay_cap();
    failures += znam_test_set_record_all_types();

    failures += znam_test_db_persistence();

    failures += znam_test_rpc_write_surface();

    /* ── Owner-authorization gate ────────────────────────────────────
     *
     * Exercises zslp_command_build_owner_base_tx directly (the new
     * coin-selection helper the 4 owner-restricted RPCs above use) and
     * the RPC-level "non-owner rejected" path, without needing a full
     * mempool/coins_tip/main_state chain fixture — the ownership check
     * fails (or the coin-selection loop finds nothing) strictly before
     * that plumbing is ever touched. Section 7 of test_simnet.c already
     * proves the consensus-side projection independently re-derives and
     * enforces ownership from the confirmed tx; this section proves the
     * RPC/wallet-layer fail-fast gate in front of it. */

    printf("\n=== ZNAM owner-authorization gate ===\n");
    failures += znam_test_owner_gate_not_p2pkh();
    failures += znam_test_owner_gate_wrong_wallet();
    failures += znam_test_owner_gate_no_funded_coin();
    failures += znam_test_owner_gate_signed_bytes();

    failures += znam_test_rpc_non_owner_rejected();

    failures += znam_commit_failure_surfaces_error();
    failures += test_znam_wallet_sweep();

    printf("\n%d ZNAM test(s) failed\n", failures);
    return failures;
}
