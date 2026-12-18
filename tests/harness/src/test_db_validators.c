/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the database validator registry.  Each of the 19 registered
 * tables gets at least one positive case (a valid row passes) and one
 * negative case (a deliberately-broken row fails with a non-empty error
 * message).  We also test the registry primitives: register/unregister,
 * duplicate replacement, unknown-table pass-through, NULL handling,
 * EV_MODEL_VALIDATION_FAILED emission.
 *
 * SQLite model regressions use isolated in-memory or temporary databases.
 */

#include "test/test_core.h"
#include "models/database_validators.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "models/database_owner_lease.h"
#include "models/database_progress.h"
#include "platform/environment_compat.h"
#include "models/block.h"
#include "models/contact.h"
#include "models/file_service.h"
#include "models/mempool_entry.h"
#include "models/onion_announcement.h"
#include "models/peer.h"
#include "models/store.h"
#include "models/tx_index.h"
#include "models/utxo.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "models/zslp.h"
#include "event/event.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <limits.h>

/* ── Fixture helpers ────────────────────────────────────────── *
 *
 * Each `valid_<model>` helper returns a zeroed-out struct with the
 * minimum set of fields populated so that the model's `_validate()`
 * returns true.  Tests mutate one field to produce the negative case.
 */

static void fill_hash(uint8_t *h, size_t n, uint8_t seed)
{
    for (size_t i = 0; i < n; i++) h[i] = (uint8_t)(seed + i);
}

static struct db_block valid_block(void)
{
    struct db_block b = {0};
    fill_hash(b.hash, 32, 1);
    fill_hash(b.prev_hash, 32, 2);
    fill_hash(b.merkle_root, 32, 3);
    b.height = 100;
    b.time = 1700000000;
    b.bits = 0x1d00ffff;
    b.num_tx = 1;
    return b;
}

static struct db_peer valid_peer(void)
{
    struct db_peer p = {0};
    fill_hash(p.ip, 16, 1);
    p.port = 8033;
    p.last_seen = 1700000000;
    return p;
}

static struct db_file_service valid_file_service(void)
{
    struct db_file_service fs = {0};
    fill_hash(fs.ip, 16, 1);
    fs.port = 8033;
    fs.last_seen = 1700000000;
    return fs;
}

static struct db_tx_index valid_tx_index(void)
{
    struct db_tx_index t = {0};
    fill_hash(t.txid, 32, 1);
    fill_hash(t.block_hash, 32, 2);
    t.block_height = 100;
    return t;
}

static struct db_utxo valid_utxo(void)
{
    struct db_utxo u = {0};
    fill_hash(u.txid, 32, 1);
    u.value = 100000000;
    u.height = 50;
    u.script_len = 25;
    u.script_type = SCRIPT_P2PKH;
    static uint8_t script[32] = {0};
    u.script = script;
    u.has_address = true;
    return u;
}

static struct db_mempool_entry valid_mempool_entry(void)
{
    struct db_mempool_entry e = {0};
    fill_hash(e.txid, 32, 1);
    e.size = 250;
    e.fee = 1000;
    e.time_added = 1700000000;
    e.height_added = 100;
    static uint8_t raw[32] = {0};
    e.raw_tx = raw;
    e.raw_tx_len = 32;
    return e;
}

static struct db_onion_announcement valid_onion(void)
{
    struct db_onion_announcement a = {0};
    snprintf(a.onion_address, sizeof(a.onion_address),
             "abcdefghijklmnopqrstuvwxyz234567.onion");
    a.announced_at = 1700000000;
    return a;
}

static struct db_contact valid_contact(void)
{
    struct db_contact c = {0};
    snprintf(c.name, sizeof(c.name), "alice");
    snprintf(c.address, sizeof(c.address), "t1TestContactAddr");
    c.last_used = 1700000000;
    return c;
}

static struct db_store_product valid_store_product(void)
{
    struct db_store_product p = {0};
    p.id = 1;
    snprintf(p.name, sizeof(p.name), "Test Product");
    snprintf(p.description, sizeof(p.description), "A test product");
    p.price_zatoshi = 100000;
    p.tokens_per_purchase = 1;
    p.active = true;
    return p;
}

static struct db_store_order valid_store_order(void)
{
    struct db_store_order o = {0};
    o.id = 1;
    o.product_id = 1;
    snprintf(o.customer_addr, sizeof(o.customer_addr), "t1TestAddress");
    snprintf(o.payment_addr, sizeof(o.payment_addr), "t1PayAddress");
    o.amount_zatoshi = 100000;
    o.status = STORE_ORDER_PENDING;
    o.created_at = 1700000000;
    return o;
}

static struct db_wallet_key valid_wallet_key(void)
{
    struct db_wallet_key k = {0};
    fill_hash(k.pubkey_hash, 20, 1);
    fill_hash(k.pubkey, 33, 2);
    k.pubkey_len = 33;
    k.compressed = true;
    fill_hash(k.privkey, 32, 3);
    k.created_at = 1700000000;
    return k;
}

static struct db_sapling_key valid_sapling_key(void)
{
    struct db_sapling_key k = {0};
    fill_hash(k.ivk, 32, 1);
    fill_hash(k.xsk, 169, 2);
    fill_hash(k.xfvk, 169, 3);
    fill_hash(k.diversifier, 11, 4);
    fill_hash(k.pk_d, 32, 5);
    snprintf(k.address, sizeof(k.address), "zs1testaddress");
    return k;
}

static struct db_wallet_script valid_wallet_script(void)
{
    struct db_wallet_script s = {0};
    fill_hash(s.script_hash, 20, 1);
    static uint8_t script[64] = {0};
    s.redeem_script = script;
    s.script_len = 64;
    return s;
}

static struct db_wallet_tx valid_wallet_tx(void)
{
    struct db_wallet_tx t = {0};
    fill_hash(t.txid, 32, 1);
    t.time_received = 1700000000;
    return t;
}

static struct db_wallet_utxo valid_wallet_utxo(void)
{
    struct db_wallet_utxo u = {0};
    fill_hash(u.txid, 32, 1);
    u.value = 100000000;
    u.height = 50;
    static uint8_t script[25] = {0};
    u.script = script;
    u.script_len = 25;
    return u;
}

static struct db_sapling_note valid_sapling_note(void)
{
    struct db_sapling_note n = {0};
    fill_hash(n.txid, 32, 1);
    n.value = 100000000;
    fill_hash(n.ivk, 32, 2);
    fill_hash(n.nullifier, 32, 3);
    fill_hash(n.cm, 32, 4);
    fill_hash(n.pk_d, 32, 5);
    fill_hash(n.diversifier, 11, 6);
    fill_hash(n.rcm, 32, 7);
    n.memo_len = 0;
    n.block_height = 100;
    snprintf(n.source, sizeof(n.source), "%s", DB_SAPLING_NOTE_SOURCE_LOCAL);
    return n;
}

static struct db_zslp_balance valid_zslp_balance(void)
{
    struct db_zslp_balance b = {0};
    snprintf(b.token_id, sizeof(b.token_id), "TESTCOIN");
    snprintf(b.address, sizeof(b.address), "t1TestZslpAddress");
    b.balance = 10000;
    return b;
}

static struct node_db_status valid_db_status(void)
{
    struct node_db_status s = {0};
    s.open = true;
    s.sync_batch_size = 100;
    s.sync_pending_blocks = 5;
    s.last_activity_time = 1700000000;
    s.last_sqlite_rc = 0;
    return s;
}

/* ── Registry primitives ────────────────────────────────────── */

static int test_registry_empty(void)
{
    int failures = 0;
    TEST("validator registry starts empty after reset") {
        db_validator_reset();
        ASSERT(db_validator_count() == 0);
        ASSERT(!db_validator_has("peers"));
        ASSERT(db_validator_table_at(0) == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool stub_pass(const void *row, char *err, size_t cap)
{
    (void)row; (void)err; (void)cap;
    return true;
}

static bool stub_fail(const void *row, char *err, size_t cap)
{
    (void)row;
    if (err && cap > 0) snprintf(err, cap, "stubbed failure");
    return false;
}

static int test_registry_register(void)
{
    int failures = 0;
    TEST("db_register_validator adds entries") {
        db_validator_reset();
        db_register_validator("table_a", stub_pass);
        db_register_validator("table_b", stub_fail);
        ASSERT(db_validator_count() == 2);
        ASSERT(db_validator_has("table_a"));
        ASSERT(db_validator_has("table_b"));
        ASSERT(!db_validator_has("unknown"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_name_bounds(void)
{
    int failures = 0;
    TEST("validator table names must fit without truncation") {
        char exact[48];
        char overlong[49];
        memset(exact, 'a', sizeof(exact) - 1);
        exact[sizeof(exact) - 1] = '\0';
        memset(overlong, 'a', sizeof(overlong) - 1);
        overlong[sizeof(overlong) - 1] = '\0';
        db_validator_reset();
        db_register_validator(overlong, stub_fail);
        db_register_validator(overlong, stub_fail);
        ASSERT(db_validator_count() == 0);
        ASSERT(!db_validator_has(exact));
        ASSERT(!db_validator_has(overlong));
        db_register_validator(exact, stub_pass);
        ASSERT(db_validator_count() == 1);
        ASSERT(strcmp(db_validator_table_at(0), exact) == 0);
        db_register_validator(overlong, stub_fail);
        db_register_validator(overlong, NULL);
        ASSERT(db_validator_count() == 1);
        ASSERT(db_run_validators_for(exact, "row", NULL, 0));
        db_register_validator(exact, NULL);
        ASSERT(db_validator_count() == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_duplicate_replaces(void)
{
    int failures = 0;
    TEST("registering the same table twice replaces in-place") {
        db_validator_reset();
        db_register_validator("dup", stub_pass);
        db_register_validator("dup", stub_fail);
        ASSERT(db_validator_count() == 1);
        char err[64];
        ASSERT(!db_run_validators_for("dup", "x", err, sizeof(err)));
        ASSERT(strstr(err, "stubbed failure") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_unregister(void)
{
    int failures = 0;
    TEST("db_register_validator with NULL fn unregisters") {
        db_validator_reset();
        db_register_validator("one", stub_pass);
        db_register_validator("two", stub_pass);
        db_register_validator("one", NULL);
        ASSERT(db_validator_count() == 1);
        ASSERT(!db_validator_has("one"));
        ASSERT(db_validator_has("two"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_unknown_pass(void)
{
    int failures = 0;
    TEST("unknown tables pass through (no validator == no constraint)") {
        db_validator_reset();
        char err[64] = "pre-existing";
        ASSERT(db_run_validators_for("nosuch", "x", err, sizeof(err)));
        ASSERT(err[0] == '\0');  /* err is cleared on call */
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_null_row(void)
{
    int failures = 0;
    TEST("null row fails with error message") {
        db_validator_reset();
        db_register_validator("t", stub_pass);
        char err[64];
        ASSERT(!db_run_validators_for("t", NULL, err, sizeof(err)));
        ASSERT(err[0] != '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_register_all(void)
{
    int failures = 0;
    TEST("db_register_all_validators wires all registered tables") {
        db_validator_reset();
        db_register_all_validators();
        ASSERT(db_validator_count() == 32);
        ASSERT(db_validator_has("blocks"));
        ASSERT(db_validator_has("peers"));
        ASSERT(db_validator_has("utxos"));
        ASSERT(db_validator_has("wallet_transactions"));
        ASSERT(db_validator_has("wallet_sapling_notes"));
        ASSERT(db_validator_has("zslp_balances"));
        ASSERT(db_validator_has("zslp_tokens"));
        ASSERT(db_validator_has("zswap_ads"));
        ASSERT(db_validator_has("shop_wants"));
        ASSERT(db_validator_has("database"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_idempotent(void)
{
    int failures = 0;
    TEST("db_register_all_validators is idempotent") {
        db_validator_reset();
        db_register_all_validators();
        int first = db_validator_count();
        db_register_all_validators();
        ASSERT(db_validator_count() == first);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Per-model positive + negative tests ──────────────────── */

/* Macro to cut boilerplate: build a fixture, run positive and negative
 * validators, assert the expected outcomes. */
#define MODEL_CASE(label, table, fixture_fn, break_stmt) do { \
    TEST(label) { \
        db_validator_reset(); \
        db_register_all_validators(); \
        char err[256]; \
        typeof(fixture_fn()) _row = fixture_fn(); \
        ASSERT(db_run_validators_for((table), &_row, err, sizeof(err))); \
        ASSERT(err[0] == '\0'); \
        { typeof(_row) *r = &_row; break_stmt; } \
        ASSERT(!db_run_validators_for((table), &_row, err, sizeof(err))); \
        ASSERT(err[0] != '\0'); \
        PASS(); \
    } _test_next:; \
} while (0)

static int test_block_validator(void)
{
    int failures = 0;
    MODEL_CASE("blocks: positive + negative",
               "blocks", valid_block,
               r->bits = 0);  /* bits=0 fails validates_not_zero */
    return failures;
}

static int test_peer_validator(void)
{
    int failures = 0;
    MODEL_CASE("peers: positive + negative",
               "peers", valid_peer,
               r->port = 0);  /* port=0 fails validates_not_zero */
    return failures;
}

static int test_file_service_validator(void)
{
    int failures = 0;
    MODEL_CASE("file_services: positive + negative",
               "file_services", valid_file_service,
               r->port = 0);
    return failures;
}

static int test_tx_index_validator(void)
{
    int failures = 0;
    MODEL_CASE("tx_index: positive + negative",
               "tx_index", valid_tx_index,
               memset(r->txid, 0, 32));  /* blank txid */
    return failures;
}

static int test_utxo_validator(void)
{
    int failures = 0;
    MODEL_CASE("utxos: positive + negative",
               "utxos", valid_utxo,
               r->value = -1);  /* negative money */
    return failures;
}

static int test_mempool_validator(void)
{
    int failures = 0;
    MODEL_CASE("mempool: positive + negative",
               "mempool", valid_mempool_entry,
               r->size = 0);  /* size must be positive */
    return failures;
}

static int test_onion_validator(void)
{
    int failures = 0;
    MODEL_CASE("onion_announcements: positive + negative",
               "onion_announcements", valid_onion,
               r->onion_address[0] = '\0');  /* blank addr */
    return failures;
}

static int test_contact_validator(void)
{
    int failures = 0;
    MODEL_CASE("contacts: positive + negative",
               "contacts", valid_contact,
               r->name[0] = '\0');  /* blank name */
    return failures;
}

static int test_store_product_validator(void)
{
    int failures = 0;
    MODEL_CASE("store_products: positive + negative",
               "store_products", valid_store_product,
               r->name[0] = '\0');
    return failures;
}

static int test_store_order_validator(void)
{
    int failures = 0;
    MODEL_CASE("store_orders: positive + negative",
               "store_orders", valid_store_order,
               r->amount_zatoshi = -1);
    return failures;
}

static int test_wallet_key_validator(void)
{
    int failures = 0;
    MODEL_CASE("wallet_keys: positive + negative",
               "wallet_keys", valid_wallet_key,
               r->pubkey_len = 10);  /* wrong size */
    return failures;
}

static int test_sapling_key_validator(void)
{
    int failures = 0;
    MODEL_CASE("wallet_sapling_keys: positive + negative",
               "wallet_sapling_keys", valid_sapling_key,
               memset(r->ivk, 0, 32));  /* blank ivk */
    return failures;
}

static int test_wallet_script_validator(void)
{
    int failures = 0;
    MODEL_CASE("wallet_scripts: positive + negative",
               "wallet_scripts", valid_wallet_script,
               r->script_len = 0);  /* must be positive */
    return failures;
}

static int test_wallet_tx_validator(void)
{
    int failures = 0;
    MODEL_CASE("wallet_transactions: positive + negative",
               "wallet_transactions", valid_wallet_tx,
               memset(r->txid, 0, 32));  /* blank txid */
    return failures;
}

static int test_wallet_utxo_validator(void)
{
    int failures = 0;
    MODEL_CASE("wallet_utxos: positive + negative",
               "wallet_utxos", valid_wallet_utxo,
               r->value = -1);
    return failures;
}

static int test_sapling_note_validator(void)
{
    int failures = 0;
    {
        MODEL_CASE("wallet_sapling_notes: positive + negative",
                   "wallet_sapling_notes", valid_sapling_note,
                   memset(r->nullifier, 0, 32));
    }
    {
        printf("db_validators: wallet_sapling_notes rejects invalid source... ");
        db_validator_reset();
        db_register_all_validators();
        char err[256];
        struct db_sapling_note row = valid_sapling_note();
        snprintf(row.source, sizeof(row.source), "%s", "unknown");
        if (!db_run_validators_for("wallet_sapling_notes", &row, err,
                                   sizeof(err)) &&
            err[0] != '\0') {
            printf("OK\n");
        } else {
            printf("FAIL\n");
            failures++;
        }
    }
    return failures;
}

static int test_zslp_balance_validator(void)
{
    int failures = 0;
    MODEL_CASE("zslp_balances: positive + negative",
               "zslp_balances", valid_zslp_balance,
               r->balance = -1);
    return failures;
}

static int test_zslp_token_validator(void)
{
    int failures = 0;
    /* zslp_tokens wraps the string-keyed validator — row is a char * */
    TEST("zslp_tokens: positive + negative") {
        db_validator_reset();
        db_register_all_validators();
        char err[128];
        /* Positive: alphanumeric key */
        ASSERT(db_run_validators_for("zslp_tokens", "TESTCOIN", err, sizeof(err)));
        ASSERT(err[0] == '\0');
        /* Negative: empty key */
        ASSERT(!db_run_validators_for("zslp_tokens", "", err, sizeof(err)));
        ASSERT(err[0] != '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_database_validator(void)
{
    int failures = 0;
    MODEL_CASE("database (meta): positive + negative",
               "database", valid_db_status,
               r->sync_batch_size = -99);
    return failures;
}

/* ── Event emission ──────────────────────────────────────── */

static int g_emit_count = 0;
static char g_last_payload[256];

static void count_emit(enum event_type type, uint32_t peer_id,
                       const void *payload, uint32_t payload_len,
                       void *ctx)
{
    (void)peer_id; (void)ctx;
    if (type != EV_MODEL_VALIDATION_FAILED) return;
    g_emit_count++;
    size_t n = payload_len < sizeof(g_last_payload) - 1
               ? payload_len : sizeof(g_last_payload) - 1;
    if (payload && n > 0) memcpy(g_last_payload, payload, n);
    g_last_payload[n] = '\0';
}

static int test_event_emission(void)
{
    int failures = 0;
    TEST("failing validation emits EV_MODEL_VALIDATION_FAILED") {
        db_validator_reset();
        db_register_all_validators();
        g_emit_count = 0;
        g_last_payload[0] = '\0';

        /* Install observer */
        event_clear_observers(EV_MODEL_VALIDATION_FAILED);
        event_observe(EV_MODEL_VALIDATION_FAILED, count_emit, NULL);

        struct db_peer bad = valid_peer();
        bad.port = 0;
        char err[128];
        ASSERT(!db_run_validators_for("peers", &bad, err, sizeof(err)));
        ASSERT(g_emit_count >= 1);
        ASSERT(strstr(g_last_payload, "model=peers") != NULL);
        ASSERT(strstr(g_last_payload, "errors=") != NULL);

        event_clear_observers(EV_MODEL_VALIDATION_FAILED);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Entry point ────────────────────────────────────────── */

static bool mutate_sapling_save(void *record, void *ctx)
{
    struct db_sapling_note *note = record;
    note->value = *(const int64_t *)ctx;
    return true;
}

static int test_sapling_save_input(void)
{
    int failures = 0;
    struct node_db db = {0};
    struct ar_callbacks *callbacks = db_sapling_note_callbacks();
    struct ar_callbacks saved = *callbacks;
    int64_t value = 42;
    TEST("sapling save preserves const input and runs callbacks on the saved row") {
        ASSERT(node_db_open(&db, ":memory:"));
        struct db_sapling_note row = valid_sapling_note();
        row.source[0] = 0;
        const struct db_sapling_note input = row;
        ar_callbacks_set_ctx(callbacks, &value);
        ASSERT(ar_register_before_save(callbacks, mutate_sapling_save));
        ASSERT(db_sapling_note_save(&db, &input));
        ASSERT_EQ(input.source[0], 0);
        ASSERT_EQ(input.address[0], 0);
        ASSERT_EQ(input.value, row.value);
        ASSERT_EQ(db_sapling_note_balance(&db), value);
        PASS();
    }
_test_next:
    *callbacks = saved;
    if (db.open) node_db_close(&db);
    return failures;
}

static int test_sapling_save_bounds(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("sapling save rejects unterminated fields and failed memo binds") {
        ASSERT(node_db_open(&db, ":memory:"));
        struct db_sapling_note row = valid_sapling_note();
        memset(row.address, 'a', sizeof(row.address));
        ASSERT(!db_sapling_note_save(&db, &row));
        row = valid_sapling_note();
        memset(row.source, 'a', sizeof(row.source));
        ASSERT(!db_sapling_note_save(&db, &row));
        row = valid_sapling_note();
        row.memo_len = sizeof(row.memo);
        sqlite3_limit(db.db, SQLITE_LIMIT_LENGTH, 500);
        ASSERT(!db_sapling_note_save(&db, &row));
        ASSERT_EQ(db_sapling_note_count_all(&db), 0);
        PASS();
    }
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int test_sapling_reservation_sql_errors(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("sapling reservations distinguish SQLite failures from successful writes") {
        ASSERT(node_db_open(&db, ":memory:"));
        const uint8_t key[32] = {1};
        int limit = sqlite3_limit(db.db, SQLITE_LIMIT_LENGTH, 31);
        int probe = db_sapling_note_reservation_probe(&db, key, key);
        int mark = db_sapling_note_mark_spent(&db, key, key);
        int reserve = db_sapling_note_reserve_spend(&db, key, key);
        sqlite3_limit(db.db, SQLITE_LIMIT_LENGTH, limit);
        ASSERT_EQ(probe, (int)DB_NOTE_RESERVATION_ERROR);
        ASSERT_EQ(mark, (int)DB_MARK_SPENT_ERROR);
        ASSERT_EQ(reserve, (int)DB_MARK_SPENT_ERROR);
        ASSERT(node_db_exec(&db, "DROP TABLE wallet_sapling_notes"));
        ASSERT_EQ(db_sapling_note_mark_spent(&db, key, key), DB_MARK_SPENT_ERROR);
        ASSERT_EQ(db_sapling_note_reserve_spend(&db, key, key), DB_MARK_SPENT_ERROR);
        PASS();
    }
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int deny_commit(void *arg, int action, const char *a, const char *b,
                        const char *schema, const char *trigger)
{
    (void)arg;
    (void)b;
    (void)schema;
    (void)trigger;
    return action == SQLITE_TRANSACTION && strcmp(a, "COMMIT") == 0
        ? SQLITE_DENY : SQLITE_OK;
}

static int test_sapling_replacement_transactions(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("sapling replacement preserves caller transactions and rolls back its own failed commits") {
        ASSERT(node_db_open(&db, ":memory:"));
        ASSERT(node_db_begin(&db));
        struct db_sapling_note row = valid_sapling_note();
        ASSERT(db_sapling_note_save(&db, &row));
        ASSERT(!db_sapling_note_replace_all(&db, NULL, 0));
        ASSERT(!db_sapling_note_replace_view_rows(&db, NULL, 0));
        struct node_db_status status;
        node_db_get_status(&db, &status);
        ASSERT(status.tx_open);
        ASSERT(node_db_commit(&db));
        ASSERT_EQ(sqlite3_set_authorizer(db.db, deny_commit, NULL), SQLITE_OK);
        ASSERT(!db_sapling_note_replace_all(&db, NULL, 0));
        ASSERT(!db_sapling_note_replace_view_rows(&db, &row, 1));
        ASSERT(sqlite3_get_autocommit(db.db));
        ASSERT_EQ(db_sapling_note_count_all(&db), 1);
        PASS();
    }
_test_next:
    if (db.open) {
        sqlite3_set_authorizer(db.db, NULL, NULL);
        if (!sqlite3_get_autocommit(db.db)) node_db_rollback(&db);
        node_db_close(&db);
    }
    return failures;
}

static void sql_summary_count(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    (void)argc;
    (void)argv;
    sqlite3_result_int64(ctx, *(const int64_t *)sqlite3_user_data(ctx));
}

static int test_sapling_summary_count_bounds(void)
{
    int failures = 0;
    struct node_db db = {0};
    int64_t count = INT64_C(4294967297);
    int64_t subtotal = INT_MAX;
    TEST("sapling summary rejects narrowed counts and overflowing subtotal sums") {
        ASSERT(node_db_open(&db, ":memory:"));
        struct db_sapling_note row = valid_sapling_note();
        ASSERT(db_sapling_note_save(&db, &row));
        ASSERT_EQ(sqlite3_create_function(db.db, "count", 0, SQLITE_UTF8,
                   &count, sql_summary_count, NULL, NULL), SQLITE_OK);
        struct db_sapling_witness_summary summary;
        ASSERT(!db_sapling_note_witness_summary(&db, 100, &summary));
        ASSERT_EQ(summary.local_unspent_notes, 0);
        count = INT_MAX - 2;
        ASSERT_EQ(sqlite3_create_function(db.db, "sum", 1, SQLITE_UTF8,
                   &subtotal, sql_summary_count, NULL, NULL), SQLITE_OK);
        ASSERT(!db_sapling_note_witness_summary(&db, 100, &summary));
        PASS();
    }
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int test_sapling_witness_bounds(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("sapling witness APIs reject oversized buffers and missing outputs") {
        ASSERT(node_db_open(&db, ":memory:"));
        struct db_sapling_note row = valid_sapling_note();
        const uint8_t witness[] = {1};
        const size_t too_large = (size_t)INT_MAX + 1;
        ASSERT(db_sapling_note_save(&db, &row));
        ASSERT(db_sapling_note_save_witness(&db, row.txid, 0, witness, 1, 100));
        ASSERT(!db_sapling_note_save_witness(&db, row.txid, 0, witness, too_large, 100));
        ASSERT(!db_sapling_note_save_witness_and_nullifier(
            &db, row.txid, 0, witness, too_large, 100, row.nullifier));
        size_t size = 0;
        uint8_t *bytes = NULL;
        ASSERT_EQ(db_sapling_note_load_witness_checked(&db, row.txid, 0, NULL, &size, NULL), -1);
        ASSERT_EQ(db_sapling_note_load_witness_checked(&db, row.txid, 0, &bytes, NULL, NULL), -1);
        PASS();
    }
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int test_sapling_delete_no_progress(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("sapling delete_for_tx returns when a trigger ignores the deletion") {
        ASSERT(node_db_open(&db, ":memory:"));
        struct db_sapling_note row = valid_sapling_note();
        ASSERT(db_sapling_note_save(&db, &row));
        ASSERT(node_db_exec(&db, "CREATE TRIGGER ignore_note_delete BEFORE DELETE "
            "ON wallet_sapling_notes BEGIN SELECT RAISE(IGNORE); END"));
        ASSERT(!db_sapling_note_delete_for_tx(&db, row.txid));
        PASS();
    }
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int test_db_sync_flush_retry(void)
{
    int failures = 0;
    struct node_db db = {0};
    sqlite3 *reader = NULL;
    char dir[256] = {0}, path[512];
    TEST("a busy sync commit keeps the batch open for retry") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "db_flush"));
        snprintf(path, sizeof(path), "%s/node.db", dir);
        ASSERT_EQ(sqlite3_open(path, &db.db), SQLITE_OK);
        zcl_mutex_init(&db.state_mutex);
        db.state_mutex_init = true;
        db.open = true;
        ASSERT(node_db_exec(&db, "PRAGMA journal_mode=DELETE; CREATE TABLE batch(value)"));
        sqlite3_busy_timeout(db.db, 0);
        ASSERT_EQ(sqlite3_open(path, &reader), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(reader, "BEGIN; SELECT value FROM batch",
                              NULL, NULL, NULL), SQLITE_OK);
        ASSERT(node_db_begin(&db));
        ASSERT(node_db_exec(&db, "INSERT INTO batch VALUES(1)"));
        db.sync_in_batch = true;
        db.sync_pending_blocks = 1;
        ASSERT(!node_db_sync_flush(&db));
        struct node_db_status status;
        node_db_get_status(&db, &status);
        ASSERT(status.tx_open);
        ASSERT_EQ(status.last_sqlite_rc, SQLITE_BUSY);
        ASSERT(db.sync_in_batch);
        ASSERT_EQ(db.sync_pending_blocks, 1);
        ASSERT_EQ(sqlite3_exec(reader, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(node_db_sync_flush(&db));
        ASSERT(sqlite3_get_autocommit(db.db));
        PASS();
    }
_test_next:
    sqlite3_close(reader);
    if (db.open) {
        if (!sqlite3_get_autocommit(db.db)) node_db_rollback(&db);
        zcl_mutex_destroy(&db.state_mutex);
    }
    sqlite3_close(db.db);
    if (dir[0]) test_cleanup_tmpdir(dir);
    return failures;
}

static int test_db_backup_wal_size(void)
{
    int failures = 0;
    struct node_db db = {0};
    const char *flag = "ZCL_DB_BACKUP_BEFORE_MIGRATE";
    const char *prior = getenv(flag);
    char *saved = prior ? strdup(prior) : NULL;
    char dir[256] = {0};
    TEST("migration backup admission includes uncheckpointed WAL pages") {
        ASSERT(!prior || saved);
        ASSERT(test_mkdtemp(dir, sizeof(dir), "backup_wal"));
        snprintf(db.path, sizeof(db.path), "%s/node.db", dir);
        ASSERT_EQ(sqlite3_open(db.path, &db.db), SQLITE_OK);
        db.open = true;
        ASSERT(node_db_exec(&db, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;"
            "CREATE TABLE source(body BLOB); PRAGMA wal_checkpoint(TRUNCATE);"
            "INSERT INTO source VALUES(zeroblob(65536))"));
        struct node_db_file_stat st;
        ASSERT_EQ(node_db_stat_path(db.path, &st), 0);
        ASSERT_EQ(platform_environment_set(flag, "1", 1), 0);
        node_db_backup_set_free_bytes_override_for_test(st.size + 64 * INT64_C(1024) * 1024);
        ASSERT(!node_db_backup_before_breaking_migration(&db, 99));
        PASS();
    }
_test_next:
    node_db_backup_set_free_bytes_override_for_test(-1);
#if defined(_WIN32)
    (void)platform_environment_set(flag, saved ? saved : "", 1);
#else
    if (saved) (void)platform_environment_set(flag, saved, 1);
    else if (!prior) (void)unsetenv(flag);
#endif
    free(saved);
    sqlite3_close(db.db);
    if (dir[0]) test_cleanup_tmpdir(dir);
    return failures;
}

static int count_progress(void *ctx)
{
    (*(int *)ctx)++;
    return 0;
}

struct progress_peer {
    sqlite3 *db;
    int *hits;
    bool ok;
};

static void *progress_add_then_remove(void *opaque)
{
    struct progress_peer *peer = opaque;
    if (!db_progress_add(peer->db, 1, count_progress, peer->hits))
        return NULL;
    db_progress_remove(peer->db, count_progress, peer->hits);
    peer->ok = sqlite3_exec(peer->db, "SELECT 1", NULL, NULL, NULL) == SQLITE_OK;
    db_progress_remove(peer->db, count_progress, peer->hits);
    return NULL;
}

static int test_db_progress_thread_remove(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    int hits = 0;
    TEST("progress removal selects the calling thread's own registration") {
        ASSERT_EQ(sqlite3_open_v2(":memory:", &db,
                  SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                  NULL), SQLITE_OK);
        ASSERT(db_progress_add(db, 1, count_progress, &hits));
        struct progress_peer peer = { .db = db, .hits = &hits };
        pthread_t thread;
        ASSERT_EQ(pthread_create(&thread, NULL, progress_add_then_remove, &peer), 0);
        ASSERT_EQ(pthread_join(thread, NULL), 0);
        ASSERT(peer.ok);
        ASSERT_EQ(hits, 0);
        ASSERT_EQ(sqlite3_exec(db, "SELECT 1", NULL, NULL, NULL), SQLITE_OK);
        ASSERT(hits > 0);
        PASS();
    }
_test_next:
    db_progress_remove(db, count_progress, &hits);
    sqlite3_close(db);
    return failures;
}

static int test_db_owner_repeated_acquire(void)
{
    int failures = 0;
    struct node_db db = { .lifetime_owner_lease_slot = -1 };
    char dir[256] = {0};
    TEST("one database handle acquires one owner lease reference") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "db_lease"));
        snprintf(db.path, sizeof(db.path), "%s/node.db", dir);
        sqlite3 *file = NULL;
        int rc = sqlite3_open(db.path, &file);
        sqlite3_close(file);
        ASSERT_EQ(rc, SQLITE_OK);
        ASSERT(node_db_owner_lease_acquire(&db, false));
        ASSERT(node_db_owner_lease_acquire(&db, false));
        node_db_owner_lease_release(&db);
        ASSERT_EQ(node_db_owner_lease_probe(db.path), NODE_DB_OWNER_LEASE_UNOWNED);
        PASS();
    }
_test_next:
    node_db_owner_lease_release(&db);
    if (dir[0]) test_cleanup_tmpdir(dir);
    return failures;
}

static bool validator_full_error(const void *row, char *error, size_t cap)
{
    (void)row;
    memset(error, 'x', cap);
    return false;
}

static void *register_then_remove_validator(void *unused)
{
    (void)unused;
    for (int pass = 0; pass < 1000; pass++) {
        db_register_validator("volatile_validator", validator_full_error);
        db_register_validator("volatile_validator", NULL);
    }
    return NULL;
}

static int test_registry_error_bounds_and_concurrency(void)
{
    int failures = 0;
    TEST("validator errors are bounded and unrelated registry edits preserve dispatch") {
        char err[AR_ERROR_MAX + 1];
        int row = 0;
        db_register_validator("bounded_error", validator_full_error);
        ASSERT(!db_run_validators_for("bounded_error", &row, err, sizeof(err)));
        ASSERT_EQ(strlen(err), (size_t)AR_ERROR_MAX - 1);
        db_register_validator("stable_validator", stub_pass);
        pthread_t thread;
        ASSERT_EQ(pthread_create(&thread, NULL, register_then_remove_validator, NULL), 0);
        bool ok = true;
        for (int pass = 0; pass < 1000; pass++)
            ok &= db_validator_has("stable_validator") &&
                  db_run_validators_for("stable_validator", &row, NULL, 0);
        ASSERT_EQ(pthread_join(thread, NULL), 0);
        ASSERT(ok);
        PASS();
    }
_test_next:
    db_register_validator("bounded_error", NULL);
    db_register_validator("stable_validator", NULL);
    return failures;
}

int test_db_validators(void);

int test_db_validators(void)
{
    int failures = 0;
    event_log_init();

    /* Registry primitives */
    failures += test_registry_empty();
    failures += test_registry_register();
    failures += test_registry_name_bounds();
    failures += test_registry_duplicate_replaces();
    failures += test_registry_unregister();
    failures += test_registry_unknown_pass();
    failures += test_registry_null_row();
    failures += test_registry_register_all();
    failures += test_registry_idempotent();

    /* Per-model positive + negative */
    failures += test_block_validator();
    failures += test_peer_validator();
    failures += test_file_service_validator();
    failures += test_tx_index_validator();
    failures += test_utxo_validator();
    failures += test_mempool_validator();
    failures += test_onion_validator();
    failures += test_contact_validator();
    failures += test_store_product_validator();
    failures += test_store_order_validator();
    failures += test_wallet_key_validator();
    failures += test_sapling_key_validator();
    failures += test_wallet_script_validator();
    failures += test_wallet_tx_validator();
    failures += test_wallet_utxo_validator();
    failures += test_sapling_note_validator();
    failures += test_sapling_save_input();
    failures += test_sapling_save_bounds();
    failures += test_sapling_reservation_sql_errors();
    failures += test_sapling_replacement_transactions();
    failures += test_sapling_summary_count_bounds();
    failures += test_sapling_witness_bounds();
    failures += test_sapling_delete_no_progress();
    failures += test_db_sync_flush_retry();
    failures += test_db_backup_wal_size();
    failures += test_db_progress_thread_remove();
    failures += test_db_owner_repeated_acquire();
    failures += test_registry_error_bounds_and_concurrency();
    failures += test_zslp_balance_validator();
    failures += test_zslp_token_validator();
    failures += test_database_validator();

    /* Event emission */
    failures += test_event_emission();

    /* Leave registry registered so sibling suites see the validators. */
    db_validator_reset();
    db_register_all_validators();

    return failures;
}
