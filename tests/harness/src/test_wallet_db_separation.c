/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Custody regression suite for the physical wallet.db / node.db
 * separation foundation (slice 1): verified extraction of a real
 * node.db into a standalone wallet.db, leaving node.db
 * byte-identical, with schema parity proven column-for-column against
 * the canonical node.db, and the catalog bridge that refuses drift
 * between the backup authority set (wallet_backup_tables) and the
 * wallet_db catalog. The custody, vacuum, idempotence and
 * fail-closed-refusal cases live in wallet_db_separation_cases.c;
 * shared fixtures are declared in
 * test/test_wallet_db_separation_common.h. */

#include "test/test_wallet_db_separation_common.h"

#include "models/database.h"
#include "wallet/wallet_sqlite_db.h"
#include "services/wallet_backup_service.h"
#include "sha3/sha3.h"
#include "controllers/wallet_controller.h"
#include "json/json.h"
#include "rpc/server.h"
#include "util/safe_alloc.h"
#include "wallet/wallet.h"

#include "platform/directory_compat.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool wds_fixture_init(struct wds_fixture *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    if (!test_ensure_tmproot())
        return false;
    test_fmt_tmpdir(f->datadir, sizeof(f->datadir), "zcl_wds", tag);
    platform_directory_create(f->datadir, 0755);
    snprintf(f->dbpath, sizeof(f->dbpath), "%s/node.db", f->datadir);
    snprintf(f->wallet_path, sizeof(f->wallet_path), "%s/wallet.db",
             f->datadir);
    return true;
}

void wds_fixture_tear_down(struct wds_fixture *f)
{
    test_cleanup_tmpdir(f->datadir);
}

static bool wds_exec(sqlite3 *db, const char *sql)
{
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "[wds] seed failed: %s\n", sqlite3_errmsg(db));
        return false;
    }
    return true;
}

/* Seed a REAL node.db (node_db_open runs the production schema and
 * all migrations, so every wallet table and node_state exist) with
 * chain rows plus the wallet rows the custody matrix names, then
 * close it. Chain rows prove the absence of chain tables in
 * wallet.db is real, not an empty-table artifact. The key blobs are
 * full length so the wallet_sqlite reader accepts every row. */
bool wds_seed_node_db(const char *dbpath)
{
    struct node_db ndb;
    if (!node_db_open(&ndb, dbpath))
        return false;
    bool ok = wds_exec(ndb.db,
        "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,"
        "time,bits,nonce,solution,chain_work,status) VALUES"
        "(x'aa',1,x'00',1,x'00',1,x'00',x'00',x'00',x'00',3),"
        "(x'bb',2,x'aa',1,x'00',2,x'00',x'00',x'00',x'00',3);"
        "INSERT INTO utxos(txid,vout,value,script,script_type,"
        "address_hash,height,is_coinbase) VALUES"
        "(x'11',0,1000,x'51',0,x'01',1,0);"
        "INSERT INTO transactions(txid,block_hash,block_height,tx_index,"
        "file_num,file_pos,is_coinbase) VALUES(x'11',x'aa',1,0,1,1,0);"
        "INSERT INTO node_state(key,value) VALUES"
        "('wallet_best_block',x'bb'),('wallet_scan_height',x'0200');");
    ok = ok && wds_exec(ndb.db,
        "INSERT INTO wallet_keys(pubkey_hash,pubkey,privkey,compressed,"
        "created_at) VALUES"
        "(x'0100000000000000000000000000000000000001',"
        "x'020101000000000000000000000000000000000000000000000000000000000000',"
        "x'3300000000000000000000000000000000000000000000000000000000000031',"
        "1,100),"
        "(x'0200000000000000000000000000000000000002',"
        "x'020202000000000000000000000000000000000000000000000000000000000000',"
        "x'3400000000000000000000000000000000000000000000000000000000000032',"
        "1,101),"
        "(x'0300000000000000000000000000000000000003',"
        "x'020303000000000000000000000000000000000000000000000000000000000000',"
        "x'3500000000000000000000000000000000000000000000000000000000000033',"
        "1,102);"
        "INSERT INTO wallet_key_encryption(id,wrapped_dek) "
        "VALUES(1,x'04c2a1f0e0d0b0a09080706050403021');"
        "INSERT INTO wallet_sapling_keys(ivk,xsk,xfvk,diversifier,pk_d,"
        "child_index,address) VALUES"
        "(x'0a',x'0b',x'0c',x'0d',x'0e',5,'zs1example');"
        "INSERT INTO wallet_canary(id,probe,ts) VALUES(1,"
        "x'beef01efbeef01efbeef01efbeef01ef',1234567890);"
        "INSERT INTO wallet_labels(address,label,updated_at) VALUES"
        "('t1exampleaddr0000000000000000000001','spending',1000),"
        "('t1exampleaddr0000000000000000000002','',1001);");
    ok = ok && wds_exec(ndb.db,
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,"
        "memo,ivk,diversifier,pk_d,cm,nullifier,block_height,spent_txid,"
        "address,source) VALUES"
        "(x'11',0,5,x'01',x'6d656d6f',x'0a',x'0d',x'0e',x'01',x'02',"
        "1,NULL,'zs1example','local'),"
        "(x'11',1,7,x'03',NULL,x'0a',x'0d',x'0e',x'03',x'04',1,NULL,"
        "NULL,'local');"
        "INSERT INTO wallet_utxos(txid,vout,value,address_hash,script,"
        "height,spent_txid,spent_vin,is_coinbase) VALUES"
        "(x'11',0,1000,x'0100000000000000000000000000000000000001',"
        "x'51',1,NULL,NULL,0),"
        "(x'11',1,2000,x'0200000000000000000000000000000000000002',"
        "x'51',1,x'99',0,0);"
        "INSERT INTO wallet_transactions(txid,raw_tx,block_hash,"
        "block_height,time_received,from_me,fee) VALUES"
        "(x'11',x'52',x'aa',1,1000,1,10),(x'22',x'53',NULL,NULL,2000,0,"
        "NULL);");
    node_db_close(&ndb);
    return ok;
}

/* A valid SQLite source whose wallet_sapling_notes still has the
 * pre-witness 14-column layout: extraction must refuse the
 * unmigrated source rather than copy it or guess a mapping. */
bool wds_seed_legacy_node_db(const char *dbpath)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(dbpath, &db) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    bool ok = wds_exec(db,
        "CREATE TABLE wallet_sapling_notes ("
        "txid BLOB NOT NULL,output_index INTEGER NOT NULL,"
        "value INTEGER NOT NULL,rcm BLOB NOT NULL,memo BLOB,"
        "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
        "pk_d BLOB NOT NULL,cm BLOB NOT NULL,"
        "nullifier BLOB NOT NULL UNIQUE,"
        "block_height INTEGER,spent_txid BLOB,"
        "address TEXT,"
        "source TEXT NOT NULL DEFAULT 'local',"
        "PRIMARY KEY (txid,output_index));"
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,"
        "memo,ivk,diversifier,pk_d,cm,nullifier,block_height,spent_txid,"
        "address,source) VALUES(x'11',0,5,x'01',NULL,x'0a',x'0d',x'0e',"
        "x'01',x'02',1,NULL,'zs1example','local');");
    sqlite3_close(db);
    return ok;
}

bool wds_make_extracted(struct wds_fixture *f, const char *tag,
                        struct wallet_db_extract_report *rep)
{
    if (!wds_fixture_init(f, tag) || !wds_seed_node_db(f->dbpath))
        return false;
    struct zcl_result r = wallet_db_extract_from_node_db(
        f->dbpath, f->wallet_path, rep);
    return r.ok;
}

int wds_file_sha3(const char *path, uint8_t out[32])
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -1;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0)
        sha3_256_write(&ctx, buf, n);
    bool bad = ferror(fp) != 0;
    fclose(fp);
    if (bad)
        return -1;
    sha3_256_finalize(&ctx, out);
    return 0;
}

int wds_count_tmp_files(const struct wds_fixture *f)
{
    DIR *d = opendir(f->datadir);
    if (!d)
        return -1;
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "wallet.db.tmp.",
                    strlen("wallet.db.tmp.")) == 0)
            count++;
    }
    closedir(d);
    return count;
}

int64_t wds_count_rows(const char *path, const char *table)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    char sql[200];
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM %s", table);
    sqlite3_stmt *st = NULL;
    int64_t n = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && st) {
        if (sqlite3_step(st) == SQLITE_ROW)
            n = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return n;
}

int wds_pragma_int(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    int v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && st &&
        sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return v;
}

void wds_pragma_text(sqlite3 *db, const char *sql, char *out, size_t cap)
{
    out[0] = '\0';
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && st &&
        sqlite3_step(st) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        if (t)
            snprintf(out, cap, "%s", t);
    }
    sqlite3_finalize(st);
}

/* -- schema parity (column-for-column against the node.db) ------ */

/* One column of a table layout, read back from PRAGMA table_info. */
struct wds_col {
    char name[48];
    char type[16];
    char dflt[40];
    int notnull;
    int pk;
};

/* Read one file's full column layout for a table (name, type,
 * notnull, dflt_value, pk, in cid order); -1 on error. */
static int wds_table_columns(const char *path, const char *table,
                             struct wds_col *cols, int max_cols)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    char q[160];
    snprintf(q, sizeof(q), "SELECT name,type,\"notnull\",dflt_value,pk "
                           "FROM pragma_table_info('%s')", table);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (sqlite3_prepare_v2(db, q, -1, &st, NULL) == SQLITE_OK && st) {
        while (n < max_cols && sqlite3_step(st) == SQLITE_ROW) {
            snprintf(cols[n].name, sizeof(cols[n].name), "%s",
                     (const char *)sqlite3_column_text(st, 0));
            snprintf(cols[n].type, sizeof(cols[n].type), "%s",
                     (const char *)sqlite3_column_text(st, 1));
            const char *dflt = (const char *)sqlite3_column_text(st, 3);
            if (dflt)
                snprintf(cols[n].dflt, sizeof(cols[n].dflt), "%s", dflt);
            else
                cols[n].dflt[0] = '\0';
            cols[n].notnull = sqlite3_column_int(st, 2);
            cols[n].pk = sqlite3_column_int(st, 4);
            n++;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return n;
}

/* True when column i is identical in both layouts. */
static bool wds_col_equal(const struct wds_col *a, const struct wds_col *b,
                          int i)
{
    return strcmp(a[i].name, b[i].name) == 0 &&
           strcmp(a[i].type, b[i].type) == 0 &&
           strcmp(a[i].dflt, b[i].dflt) == 0 &&
           a[i].notnull == b[i].notnull && a[i].pk == b[i].pk;
}

/* Column-for-column layout diff of one table between the canonical
 * node.db and the extracted wallet.db: 0 when identical, else the
 * 1-based position of the first difference, -1 on error. */
static int wds_schema_diff(const char *node_path, const char *wallet_path,
                           const char *table)
{
    struct wds_col a[32], b[32];
    int na = wds_table_columns(node_path, table, a, 32);
    int nb = wds_table_columns(wallet_path, table, b, 32);
    if (na < 0 || nb < 0)
        return -1;
    int n = na > nb ? na : nb;
    int i = 0;
    while (i < n && i < na && i < nb && wds_col_equal(a, b, i))
        i++;
    if (i < n && i < na && i < nb)
        printf("      parity %s col %d: node=(%s|%s|nn%d|%s|pk%d) "
               "wallet=(%s|%s|nn%d|%s|pk%d)\n", table, i + 1, a[i].name,
               a[i].type, a[i].notnull, a[i].dflt, a[i].pk, b[i].name,
               b[i].type, b[i].notnull, b[i].dflt, b[i].pk);
    if (i < n)
        return i + 1; /* first difference; a length mismatch is i=n */
    return 0;
}

/* Slice 5: getwalletinfo.wallet_db_mode follows the live binding. */
struct wds_slice5 {
    struct wds_fixture f;
    struct node_db ndb;
    struct wallet_db_sqlite wdb;
    struct wallet *w;
    struct rpc_table *tbl;
};

static bool wds_info_has_legacy(const struct json_value *result)
{
    return json_get(result, "balance") &&
           json_get(result, "unconfirmed_balance") &&
           json_get(result, "immature_balance") &&
           json_get(result, "balance_available") &&
           json_get(result, "wallet_readiness") &&
           json_get(result, "txcount") &&
           json_get(result, "keypoolsize") &&
           json_get(result, "paytxfee") &&
           json_get(result, "persistence") &&
           json_get(result, "lock") &&
           json_get(result, "sapling") &&
           json_get(result, "scan");
}

static bool wds_mode_is(struct rpc_table *tbl, const char *want)
{
    struct json_value params;
    struct json_value result;
    const struct json_value *mode;
    const char *got;
    bool ok;
    json_init(&params);
    json_set_array(&params);
    json_init(&result);
    ok = rpc_table_execute(tbl, "getwalletinfo", &params, &result);
    mode = ok ? json_get(&result, "wallet_db_mode") : NULL;
    got = mode ? json_get_str(mode) : NULL;
    ok = ok && got && strcmp(got, want) == 0 && wds_info_has_legacy(&result);
    json_free(&params);
    json_free(&result);
    return ok;
}

static bool wds_slice5_arm(struct wds_slice5 *s)
{
    char status[32];
    s->w = zcl_calloc(1, sizeof(*s->w), "wds_slice5_wallet");
    s->tbl = zcl_calloc(1, sizeof(*s->tbl), "wds_slice5_rpc");
    if (!s->w || !s->tbl) {
        free(s->w);
        free(s->tbl);
        s->w = NULL;
        s->tbl = NULL;
        return false;
    }
    wallet_init(s->w);
    rpc_table_init(s->tbl);
    register_wallet_rpc_commands(s->tbl);
    if (rpc_is_in_warmup(status, sizeof(status)))
        set_rpc_warmup_finished();
    rpc_wallet_set_state(s->w, NULL, NULL, NULL, NULL, NULL);
    rpc_wallet_set_node_db(NULL);
    return true;
}

static const char *wds_slice5_steps(struct wds_slice5 *s)
{
    if (!wds_mode_is(s->tbl, "shared"))
        return "unattached";
    if (!wds_fixture_init(&s->f, "slice5") || !node_db_open(&s->ndb, s->f.dbpath))
        return "open";
    rpc_wallet_set_node_db(&s->ndb);
    if (s->ndb.wallet_db != NULL || !wds_mode_is(s->tbl, "shared"))
        return "shared";
    if (!wallet_db_sqlite_open(&s->wdb, s->f.wallet_path, true).ok ||
        !node_db_bind_wallet_db(&s->ndb, s->wdb.db))
        return "bind";
    if (s->ndb.wallet_db == NULL || !wds_mode_is(s->tbl, "separate"))
        return "separate";
    if (!node_db_bind_wallet_db(&s->ndb, NULL) || s->ndb.wallet_db != NULL)
        return "unbind";
    if (!wds_mode_is(s->tbl, "shared"))
        return "reverted";
    return NULL;
}

static void wds_slice5_clear(struct wds_slice5 *s)
{
    rpc_wallet_set_node_db(NULL);
    rpc_wallet_set_state(NULL, NULL, NULL, NULL, NULL, NULL);
    if (s->ndb.open && s->ndb.wallet_db)
        (void)node_db_bind_wallet_db(&s->ndb, NULL);
    wallet_db_sqlite_close(&s->wdb);
    if (s->ndb.open)
        node_db_close(&s->ndb);
    if (s->w) {
        wallet_free(s->w);
        free(s->w);
        s->w = NULL;
    }
    free(s->tbl);
    s->tbl = NULL;
    if (s->f.datadir[0])
        wds_fixture_tear_down(&s->f);
}

/* -- tests -------------------------------------------------------- */

static int t_catalog_matches_backup_authority(void)
{
    int failures = 0;
    TEST("wallet_db_separation: catalog covers the backup authority set") {
        size_t n_model = 0, n_backup = 0;
        const char *const *model = wallet_db_sqlite_tables(&n_model);
        const char *const *backup = wallet_backup_tables(&n_backup);
        ASSERT(model && backup);
        for (size_t b = 0; b < n_backup; b++) {
            bool found = false;
            for (size_t m = 0; m < n_model; m++)
                found = found || strcmp(model[m], backup[b]) == 0;
            printf("      bridge: %s %s\n", backup[b],
                   found ? "ok" : "MISSING");
            ASSERT(found);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int t_extract_verified_and_schema_parity(void)
{
    int failures = 0;
    TEST("wallet_db_separation: verified extraction leaves node.db "
         "byte-identical and matches its schema column-for-column") {
        struct wds_fixture f;
        uint8_t before[32], after[32];
        ASSERT(wds_fixture_init(&f, "extract"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
        struct wallet_db_extract_report rep;
        struct zcl_result r = wallet_db_extract_from_node_db(
            f.dbpath, f.wallet_path, &rep);
        ASSERT_RESULT_OK(r);
        ASSERT(rep.tables_copied == 19);
        /* 3 keys + 1 enc + 1 sapling key + 2 notes + 2 wutxo + 2 wtx
         * + 1 canary + 2 labels + 2 wallet_ state keys. */
        ASSERT(rep.total_rows == 16);
        bool nonzero = false;
        for (size_t i = 0; i < sizeof(rep.digest_sha3_256); i++)
            if (rep.digest_sha3_256[i] != 0)
                nonzero = true;
        ASSERT(nonzero);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        ASSERT(wds_count_tmp_files(&f) == 0);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_keys") == 3);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_sapling_notes") == 2);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_labels") == 2);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_canary") == 1);
        /* Chain tables must not exist in the standalone wallet.db. */
        ASSERT(wds_count_rows(f.wallet_path, "blocks") < 0);
        ASSERT(wds_count_rows(f.wallet_path, "utxos") < 0);
        ASSERT(wds_count_rows(f.wallet_path, "transactions") < 0);
        ASSERT(wds_count_rows(f.wallet_path, "mempool") < 0);
        /* Only wallet-scoped node_state rows crossed over. */
        ASSERT(wds_count_rows(f.wallet_path, "node_state") == 2);
        /* Column-for-column schema parity with the canonical node.db:
         * the standalone schema is the node.db wallet schema, not a
         * lookalike. Any drift is named by table and position. */
        size_t n_model = 0;
        const char *const *model = wallet_db_sqlite_tables(&n_model);
        for (size_t i = 0; i < n_model; i++) {
            int d = wds_schema_diff(f.dbpath, f.wallet_path, model[i]);
            if (d != 0)
                printf("      parity: %s differs at column %d\n",
                       model[i], d);
            ASSERT_EQ(d, 0);
        }
        ASSERT_EQ(wds_schema_diff(f.dbpath, f.wallet_path, "node_state"), 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int t_slice5_wallet_db_mode(void)
{
    int failures = 0;
    TEST("wallet_db_separation: getwalletinfo wallet_db_mode follows the bind") {
        struct wds_slice5 s;
        const char *stage;
        bool armed;
        memset(&s, 0, sizeof(s));
        armed = wds_slice5_arm(&s);
        stage = armed ? wds_slice5_steps(&s) : "alloc";
        wds_slice5_clear(&s);
        if (stage)
            printf("      slice5 stage: %s\n", stage);
        ASSERT(armed);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}

int test_wallet_db_separation(void)
{
    printf("\n=== wallet_db_separation tests ===\n");
    int failures = 0;
    failures += t_catalog_matches_backup_authority();
    failures += t_extract_verified_and_schema_parity();
    failures += wallet_db_separation_cases();
    failures += wallet_db_separation_slice2_cases();
    failures += wallet_db_separation_slice4a_cases();
    failures += wallet_db_separation_slice4b_cases();
    failures += t_slice5_wallet_db_mode();
    printf("=== wallet_db_separation: %d failure(s) ===\n", failures);
    return failures;
}
