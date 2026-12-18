/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * wallet_db_separation slice 4A: bound wallet.db reads and writes.
 * Shared mode is the NULL binding. node.db wallet_* tables stay empty. */

#include "test/test_wallet_db_separation_common.h"

#include "config/boot_wallet_phrase.h"
#include "models/utxo.h"
#include "models/wallet_backup_receipt.h"
#include "models/wallet_identity.h"
#include "models/wallet_key.h"
#include "models/wallet_label.h"
#include "models/wallet_tx.h"
#include "wallet/wallet_sqlite_db.h"

#include <stdio.h>
#include <string.h>

static int64_t slice4a_count(sqlite3 *db, const char *table)
{
    char sql[96];
    sqlite3_stmt *s = NULL;
    int64_t n = -1;
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s", table);
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_ROW)
        n = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return n;
}

static bool slice4a_node_empty(sqlite3 *db)
{
    static const char *const tables[] = {
        "wallet_keys", "wallet_transactions", "wallet_utxos", "wallet_labels",
        "wallet_identity", "wallet_backup_receipts", "wallet_sapling_notes",
    };
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        if (slice4a_count(db, tables[i]) != 0)
            return false;
    }
    return true;
}

static bool slice4a_wallet_holds(sqlite3 *db)
{
    return slice4a_count(db, "wallet_keys") == 1 &&
           slice4a_count(db, "wallet_transactions") == 1 &&
           slice4a_count(db, "wallet_utxos") == 1 &&
           slice4a_count(db, "wallet_labels") == 1 &&
           slice4a_count(db, "wallet_identity") == 1 &&
           slice4a_count(db, "wallet_backup_receipts") == 1 &&
           slice4a_count(db, "wallet_sapling_notes") == 0;
}

static bool slice4a_insert_key(sqlite3 *db, const uint8_t hash[20])
{
    sqlite3_stmt *s = NULL;
    uint8_t pub[33];
    uint8_t priv[32];
    bool ok;
    memset(pub, 0x21, sizeof(pub));
    memset(priv, 0x31, sizeof(priv));
    ok = sqlite3_prepare_v2(db,
            "INSERT INTO wallet_keys"
            "(pubkey_hash,pubkey,privkey,compressed,created_at) VALUES(?,?,?,1,1)",
            -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, hash, 20, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_blob(s, 2, pub, 33, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_blob(s, 3, priv, 32, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    return ok;
}

static int64_t slice4a_cached_balance(struct node_db *ndb)
{
    sqlite3_stmt *s = ndb->stmt_wallet_balance;
    int64_t value = -1;
    if (!s)
        return -1;
    sqlite3_reset(s);
    if (sqlite3_step(s) == SQLITE_ROW)
        value = sqlite3_column_int64(s, 0);
    sqlite3_reset(s);
    return value;
}

static bool slice4a_tx(struct node_db *ndb)
{
    uint8_t raw[2] = {0x01, 0x02};
    struct db_wallet_tx tx;
    struct db_wallet_tx found;
    bool ok;
    memset(&tx, 0, sizeof(tx));
    memset(&found, 0, sizeof(found));
    memset(tx.txid, 0x11, sizeof(tx.txid));
    tx.raw_tx = raw;
    tx.raw_tx_len = sizeof(raw);
    tx.time_received = 1700000000;
    ok = db_wallet_tx_save(ndb, &tx) && db_wallet_tx_count(ndb) == 1 &&
         db_wallet_tx_find(ndb, tx.txid, &found);
    db_wallet_tx_free(&found);
    return ok;
}

static bool slice4a_utxo(struct node_db *ndb, uint8_t tag, int64_t value)
{
    uint8_t script[2] = {0x76, 0xa9};
    uint8_t spent[32];
    struct db_wallet_utxo u;
    memset(&u, 0, sizeof(u));
    memset(u.txid, tag, sizeof(u.txid));
    memset(u.address_hash, 0x42, sizeof(u.address_hash));
    memset(spent, 0x33, sizeof(spent));
    u.value = value;
    u.script = script;
    u.script_len = sizeof(script);
    u.height = 1;
    if (!db_wallet_utxo_save(ndb, &u))
        return false;
    if (slice4a_cached_balance(ndb) != value || db_wallet_utxo_balance(ndb) != value)
        return false;
    if (!db_wallet_utxo_mark_spent(ndb, u.txid, 0, spent, 0))
        return false;
    return slice4a_cached_balance(ndb) == 0 && db_wallet_utxo_balance(ndb) == 0;
}

static bool slice4a_annotations(struct node_db *ndb, const char *backup)
{
    struct db_wallet_label label;
    struct db_wallet_label found_label;
    struct wallet_identity_row id;
    struct wallet_backup_receipt receipt;
    struct wallet_backup_receipt found;
    uint8_t genesis[32];
    memset(&label, 0, sizeof(label));
    memset(&receipt, 0, sizeof(receipt));
    memset(genesis, 0x44, sizeof(genesis));
    snprintf(label.address, sizeof(label.address), "t1Slice4aAddress");
    snprintf(label.label, sizeof(label.label), "slice4a");
    receipt.completed_unix = 1700000000;
    receipt.key_count = 1;
    receipt.tables_verified = 1;
    receipt.size_bytes = 32;
    memset(receipt.file_sha3, 0x11, sizeof(receipt.file_sha3));
    snprintf(receipt.backup_path, sizeof(receipt.backup_path), "%s", backup);
    if (!db_wallet_label_save(ndb, &label) ||
        !db_wallet_label_find(ndb, label.address, &found_label))
        return false;
    if (!wallet_identity_ensure(ndb, genesis, "dev", &id))
        return false;
    return db_wallet_backup_receipt_save(ndb, &receipt) &&
           db_wallet_backup_receipt_find(ndb, &found) && found.key_count == 1;
}

static bool slice4a_note(struct node_db *ndb)
{
    struct db_sapling_note note;
    memset(&note, 0, sizeof(note));
    memset(note.txid, 0x55, sizeof(note.txid));
    memset(note.rcm, 0x11, sizeof(note.rcm));
    memset(note.ivk, 0x22, sizeof(note.ivk));
    memset(note.diversifier, 0x33, sizeof(note.diversifier));
    memset(note.pk_d, 0x44, sizeof(note.pk_d));
    memset(note.cm, 0x55, sizeof(note.cm));
    memset(note.nullifier, 0x66, sizeof(note.nullifier));
    note.value = 200000000;
    note.block_height = 1000;
    if (!db_sapling_note_save(ndb, &note) || db_sapling_note_count_all(ndb) != 1)
        return false;
    return db_sapling_note_delete(ndb, note.txid, 0) &&
           db_sapling_note_count_all(ndb) == 0;
}

static void slice4a_shutdown(struct node_db *ndb, struct wallet_db_sqlite *wdb,
                             struct wds_fixture *f)
{
    if (ndb->open && ndb->wallet_db)
        (void)node_db_bind_wallet_db(ndb, NULL);
    wallet_db_sqlite_close(wdb);
    if (ndb->open)
        node_db_close(ndb);
    if (f->datadir[0])
        wds_fixture_tear_down(f);
}

static bool slice4a_open_bound(struct wds_fixture *f, struct node_db *ndb,
                               struct wallet_db_sqlite *wdb, const char *tag)
{
    struct zcl_result opened;
    memset(ndb, 0, sizeof(*ndb));
    memset(wdb, 0, sizeof(*wdb));
    if (!wds_fixture_init(f, tag) || !node_db_open(ndb, f->dbpath))
        return false;
    opened = wallet_db_sqlite_open(wdb, f->wallet_path, true);
    return opened.ok && node_db_bind_wallet_db(ndb, wdb->db);
}

static const char *slice4a_crud(struct node_db *ndb, const uint8_t hash[20],
                                const char *backup)
{
    struct db_wallet_key key;
    if (!slice4a_insert_key(node_db_wallet_sqlite(ndb), hash) ||
        !db_wallet_key_find(ndb, hash, &key) || db_wallet_key_count(ndb) != 1)
        return "key";
    if (!slice4a_tx(ndb) || !slice4a_utxo(ndb, 0x22, 100000000))
        return "tx-utxo";
    if (!slice4a_annotations(ndb, backup) || !slice4a_note(ndb))
        return "annotation";
    if (boot_wallet_key_rows_or_exit(ndb) != 1 ||
        boot_wallet_rows_at_risk(ndb, 1) != 1)
        return "boot";
    if (!slice4a_node_empty(ndb->db) ||
        !slice4a_wallet_holds(node_db_wallet_sqlite(ndb)))
        return "isolation";
    if (!db_wallet_key_delete(ndb, hash) || db_wallet_key_count(ndb) != 0)
        return "key delete";
    return NULL;
}

static const char *slice4a_isolation(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct wallet_db_sqlite wdb;
    uint8_t hash[20];
    char backup[512];
    const char *stage = "open";
    int rc;
    memset(&f, 0, sizeof(f));
    memset(&ndb, 0, sizeof(ndb));
    memset(&wdb, 0, sizeof(wdb));
    memset(hash, 0x42, sizeof(hash));
    if (!slice4a_open_bound(&f, &ndb, &wdb, "s4a-iso"))
        goto done;
    snprintf(backup, sizeof(backup), "%s/wallet.backup", f.datadir);
    stage = slice4a_crud(&ndb, hash, backup);
    if (stage)
        goto done;
    if (!node_db_bind_wallet_db(&ndb, NULL)) {
        stage = "unbind";
        goto done;
    }
    if (sqlite3_next_stmt(wdb.db, NULL) != NULL) {
        stage = "leaked stmt";
        goto done;
    }
    rc = sqlite3_close(wdb.db);
    if (rc != SQLITE_OK) {
        stage = "wallet close";
        goto done;
    }
    wdb.db = NULL;
    wdb.open = false;
    if (!slice4a_utxo(&ndb, 0x77, 50000000) ||
        slice4a_count(ndb.db, "wallet_utxos") != 1 ||
        wds_count_rows(f.wallet_path, "wallet_utxos") != 1)
        stage = "resume";
    else
        stage = NULL;
done:
    slice4a_shutdown(&ndb, &wdb, &f);
    return stage;
}

static const char *slice4a_fail_closed(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    sqlite3 *empty = NULL;
    const char *stage = "open";
    memset(&f, 0, sizeof(f));
    memset(&ndb, 0, sizeof(ndb));
    if (!wds_fixture_init(&f, "s4a-bad") || !node_db_open(&ndb, f.dbpath))
        goto done;
    if (sqlite3_open(f.wallet_path, &empty) != SQLITE_OK) {
        stage = "empty open";
        goto done;
    }
    if (node_db_bind_wallet_db(&ndb, empty) || ndb.wallet_db != NULL ||
        !ndb.stmt_wallet_balance || sqlite3_next_stmt(empty, NULL) != NULL) {
        stage = "bind";
        goto done;
    }
    if (sqlite3_close(empty) != SQLITE_OK) {
        stage = "empty close";
        empty = NULL;
        goto done;
    }
    empty = NULL;
    if (!slice4a_utxo(&ndb, 0x22, 100000000) ||
        slice4a_count(ndb.db, "wallet_utxos") != 1)
        stage = "restored";
    else
        stage = NULL;
done:
    if (empty)
        sqlite3_close(empty);
    if (ndb.open)
        node_db_close(&ndb);
    if (f.datadir[0])
        wds_fixture_tear_down(&f);
    return stage;
}

static bool slice4a_save_chain_utxo(struct node_db *ndb, const uint8_t hash[20])
{
    uint8_t script[3] = {0x76, 0xa9, 0x14};
    struct db_utxo u;
    memset(&u, 0, sizeof(u));
    memset(u.txid, 0x66, sizeof(u.txid));
    u.value = 25000000;
    u.script = script;
    u.script_len = sizeof(script);
    u.script_type = SCRIPT_P2PKH;
    memcpy(u.address_hash, hash, 20);
    u.has_address = true;
    u.height = 3;
    return db_utxo_save(ndb, &u);
}

static const char *slice4a_rebuild(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct wallet_db_sqlite wdb;
    uint8_t hash[20];
    const char *stage = "open";
    memset(&f, 0, sizeof(f));
    memset(&ndb, 0, sizeof(ndb));
    memset(&wdb, 0, sizeof(wdb));
    memset(hash, 0x42, sizeof(hash));
    if (!slice4a_open_bound(&f, &ndb, &wdb, "s4a-rebuild"))
        goto done;
    if (!slice4a_insert_key(wdb.db, hash) || !slice4a_save_chain_utxo(&ndb, hash)) {
        stage = "seed";
        goto done;
    }
    if (!db_utxo_rebuild_wallet_and_address_caches(&ndb) ||
        slice4a_count(wdb.db, "wallet_utxos") != 1 ||
        slice4a_count(ndb.db, "wallet_utxos") != 0 ||
        slice4a_count(ndb.db, "wallet_keys") != 0 ||
        db_wallet_utxo_balance(&ndb) != 25000000) {
        stage = "rebuild";
        goto done;
    }
    stage = NULL;
done:
    slice4a_shutdown(&ndb, &wdb, &f);
    return stage;
}

static int slice4a_case_isolation(void)
{
    int failures = 0;
    TEST("wallet_db_separation: slice 4A routes wallet rows to wallet.db") {
        const char *stage = slice4a_isolation();
        if (stage)
            fprintf(stderr, "slice4a isolation failed at %s\n", stage);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int slice4a_case_fail_closed(void)
{
    int failures = 0;
    TEST("wallet_db_separation: slice 4A bind restores statements") {
        const char *stage = slice4a_fail_closed();
        if (stage)
            fprintf(stderr, "slice4a fail-closed failed at %s\n", stage);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int slice4a_case_rebuild(void)
{
    int failures = 0;
    TEST("wallet_db_separation: slice 4A rebuild copies utxos into wallet.db") {
        const char *stage = slice4a_rebuild();
        if (stage)
            fprintf(stderr, "slice4a rebuild failed at %s\n", stage);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static const char *slice4a_activity(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct wallet_db_sqlite wdb;
    struct db_wallet_utxo u;
    struct db_wallet_activity row;
    uint8_t script[2] = {0x76, 0xa9};
    const char *stage = "open";
    const char *sql =
        "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,"
        "time,bits,nonce,solution,chain_work,status) VALUES"
        "(x'cc',42,x'00',1,x'00',1710000042,x'00',x'00',x'00',x'00',3)";
    memset(&f, 0, sizeof(f));
    memset(&ndb, 0, sizeof(ndb));
    memset(&wdb, 0, sizeof(wdb));
    memset(&u, 0, sizeof(u));
    if (!slice4a_open_bound(&f, &ndb, &wdb, "s4a-act"))
        goto done;
    memset(u.txid, 0x4a, sizeof(u.txid));
    memset(u.address_hash, 0x42, sizeof(u.address_hash));
    u.value = 123456789;
    u.script = script;
    u.script_len = sizeof(script);
    u.height = 42;
    if (sqlite3_exec(ndb.db, sql, NULL, NULL, NULL) != SQLITE_OK ||
        !db_wallet_utxo_save(&ndb, &u) ||
        slice4a_count(ndb.db, "wallet_utxos") != 0) {
        stage = "seed";
        goto done;
    }
    stage = db_wallet_utxo_recent_activity(&ndb, &row, 1) == 1 &&
            row.value == 123456789 && row.height == 42 &&
            row.time == 1710000042 ? NULL : "activity";
done:
    slice4a_shutdown(&ndb, &wdb, &f);
    return stage;
}

static int slice4a_case_activity(void)
{
    int failures = 0;
    TEST("wallet_db_separation: slice 4A recent activity reads block time") {
        const char *stage = slice4a_activity();
        if (stage)
            fprintf(stderr, "slice4a activity failed at %s\n", stage);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}

int wallet_db_separation_slice4a_cases(void)
{
    return slice4a_case_isolation() + slice4a_case_fail_closed() +
           slice4a_case_rebuild() + slice4a_case_activity();
}
