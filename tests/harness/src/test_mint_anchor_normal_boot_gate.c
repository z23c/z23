/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_mint_anchor_normal_boot_gate: an in-progress mint marker must make
 * boot_mint_anchor_normal_boot_gate return false and latch the typed boot
 * refusal. A clean serving store stays allowed and latches nothing.
 */

#include "test/test_core.h"
#include "config/boot.h"
#include "config/boot_error.h"
#include "config/mint_anchor_progress.h"
#include "storage/progress_store.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

extern bool script_validate_log_ensure_schema(struct sqlite3 *db);
extern bool proof_validate_log_ensure_schema(struct sqlite3 *db);
extern bool utxo_apply_log_ensure_schema(struct sqlite3 *db);

static int manbg_expect(const char *name, bool ok)
{
    printf("  mint_anchor_normal_boot_gate: %s... %s\n",
           name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool manbg_open(char *dir, size_t cap, const char *tag)
{
    if (!test_ensure_tmproot())
        return false;
    test_fmt_tmpdir(dir, cap, "mint_anchor_normal_boot_gate", tag);
    if (mkdir(dir, 0700) != 0)
        return false;
    return progress_store_open(dir);
}

static int manbg_render_names_refusal(void)
{
    char rendered[BOOT_ERROR_RENDER_MAX];
    size_t n = boot_error_last_render(rendered, sizeof(rendered));
    return manbg_expect(
        "render names code, phase, and in-progress marker",
        n > 0 &&
        strstr(rendered, "BOOT_MINT_ANCHOR_NORMAL_BOOT_REFUSED") != NULL &&
        strstr(rendered, "mint.anchor") != NULL &&
        strstr(rendered, "in-progress marker") != NULL);
}

static int manbg_marker_refused(void)
{
    char dir[PATH_MAX];
    int failures = 0;
    uint8_t marker[48];
    sqlite3 *db = NULL;
    const char *code = NULL;

    failures += manbg_expect("marker datadir opens",
                             manbg_open(dir, sizeof(dir), "marker"));
    memset(marker, 0, sizeof(marker));
    memcpy(marker, "ZAM1", 4);
    db = progress_store_db();
    failures += manbg_expect(
        "in-progress marker writes",
        db && progress_meta_set(db, MINT_ANCHOR_IN_PROGRESS_KEY,
                                marker, sizeof(marker)));
    boot_error_reset_for_testing();
    failures += manbg_expect(
        "gate refuses in-progress marker",
        !boot_mint_anchor_normal_boot_gate(progress_store_db()));
    failures += manbg_expect("typed refusal is latched",
                             boot_error_reported());
    code = boot_error_first_code();
    failures += manbg_expect(
        "code is BOOT_MINT_ANCHOR_NORMAL_BOOT_REFUSED",
        code && strcmp(code, "BOOT_MINT_ANCHOR_NORMAL_BOOT_REFUSED") == 0);
    failures += manbg_render_names_refusal();
    progress_store_close();
    return failures;
}

static int manbg_clean_allowed(void)
{
    char dir[PATH_MAX];
    int failures = 0;

    boot_error_reset_for_testing();
    failures += manbg_expect("clean datadir opens",
                             manbg_open(dir, sizeof(dir), "clean"));
    failures += manbg_expect(
        "clean store allows normal boot",
        boot_mint_anchor_normal_boot_gate(progress_store_db()));
    failures += manbg_expect("clean store latches no refusal",
                             !boot_error_reported());
    progress_store_close();
    return failures;
}

static int manbg_validation_statuses(const char *encoding)
{
    static const struct {
        const char *table;
        const char *ok;
        const char *status;
        bool allowed;
    } cases[] = {
        {"script_validate_log", "1", "'verified'", true},
        {"script_validate_log", "1", "'Verified'", false},
        {"script_validate_log", "1", "'verified '", false},
        {"script_validate_log", "1", "'verified'||char(0)||'extra'", false},
        {"script_validate_log", "1", "CAST('verified' AS BLOB)", false},
        {"script_validate_log", "1", "NULL", false},
        {"script_validate_log", "1", "42", false},
        {"script_validate_log", "1", "42.5", false},
        {"script_validate_log", "0", "'checkpoint_fold'", true},
        {"script_validate_log", "NULL", "'checkpoint_fold'", true},
        {"script_validate_log", "1", "'anchor'", false},
        {"proof_validate_log", "1", "'anchor'", false},
        {"utxo_apply_log", "1", "'anchor'", true},
        {"utxo_apply_log", "1", "'Anchor'", false},
        {"utxo_apply_log", "1", "CAST('anchor' AS BLOB)", false},
        {"utxo_apply_log", "1", "'checkpoint_fold'", false},
    };
    sqlite3 *db = NULL;
    char sql[512], reason[256];
    int failures = 0;
    snprintf(sql, sizeof(sql), "PRAGMA encoding='%s';"
             "CREATE TABLE progress_meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);", encoding);
    if (sqlite3_open(":memory:", &db) != SQLITE_OK ||
        sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return manbg_expect("validation status fixture opens", false);
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        const char *table = cases[i].table;
        snprintf(sql, sizeof(sql),
                 "CREATE TABLE %s(ok INTEGER, status COLLATE NOCASE);"
                 "INSERT INTO %s VALUES(%s,%s);", table, table,
                 cases[i].ok, cases[i].status);
        bool setup = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
        snprintf(sql, sizeof(sql), "%s %s ok=%s status=%s", encoding, table,
                 cases[i].ok, cases[i].status);
        failures += manbg_expect(sql, setup &&
            mint_anchor_normal_boot_allowed(db, reason, sizeof(reason)) == cases[i].allowed &&
            (cases[i].allowed ? !reason[0] : strstr(reason, table) != NULL));
        snprintf(sql, sizeof(sql), "DROP TABLE %s;", table);
        if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
            failures += manbg_expect("validation status fixture resets", false);
            break;
        }
    }
    sqlite3_close(db);
    return failures;
}

static int manbg_vm_step_counter(void *ctx)
{
    uint64_t *steps = ctx;
    (*steps)++;
    return 0;
}

static bool manbg_eqp_uses_index(sqlite3 *db, const char *query,
                                 const char *table, const char *index_name)
{
    char sql[512];
    int n = snprintf(sql, sizeof(sql), "EXPLAIN QUERY PLAN %s", query);
    if (n <= 0 || (size_t)n >= sizeof(sql))
        return false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    bool uses_index = false;
    bool bare_scan = false;
    char scan_prefix[128];
    snprintf(scan_prefix, sizeof(scan_prefix), "SCAN %s", table);
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *detail = sqlite3_column_text(st, 3);
        const char *d = detail ? (const char *)detail : "";
        if (strstr(d, index_name))
            uses_index = true;
        if (strstr(d, scan_prefix) && !strstr(d, "INDEX"))
            bare_scan = true;
    }
    sqlite3_finalize(st);
    return uses_index && !bare_scan;
}

static bool manbg_seed_healthy_validation_logs(sqlite3 *db, int rows)
{
    static const char *const inserts[] = {
        "INSERT INTO script_validate_log(height,status,ok,tx_count,"
        "input_count,validated_at) VALUES(?1,'verified',1,1,1,0)",
        "INSERT INTO proof_validate_log(height,status,ok,"
        "sapling_spends_total,sapling_outputs_total,"
        "sprout_joinsplits_total,validated_at) VALUES(?1,'verified',1,0,0,0,0)",
        "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
        "added_count,total_value_delta,applied_at) VALUES(?1,'verified',1,0,1,0,0)",
    };
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_exec(
        db,
        "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
        "added_count,total_value_delta,applied_at) VALUES(0,'anchor',1,0,0,0,0)",
        NULL, NULL, NULL) == SQLITE_OK;
    for (size_t t = 0; ok && t < sizeof(inserts) / sizeof(inserts[0]); t++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, inserts[t], -1, &st, NULL) != SQLITE_OK) {
            ok = false;
            break;
        }
        for (int h = 1; ok && h <= rows; h++) {
            sqlite3_reset(st);
            sqlite3_bind_int(st, 1, h);
            if (sqlite3_step(st) != SQLITE_DONE)
                ok = false;
        }
        sqlite3_finalize(st);
    }
    (void)sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);
    return ok;
}

static int manbg_check_indexed_hostile_rows(sqlite3 *db)
{
    static const struct {
        const char *label;
        const char *table;
        const char *insert_sql;
        const char *delete_sql;
    } hostile[] = {
        {
            "script checkpoint_fold", "script_validate_log",
            "INSERT INTO script_validate_log(height,status,ok,tx_count,"
            "input_count,validated_at) VALUES(99999,'checkpoint_fold',1,1,1,0)",
            "DELETE FROM script_validate_log WHERE height=99999",
        },
        {
            "script embedded NUL", "script_validate_log",
            "INSERT INTO script_validate_log(height,status,ok,tx_count,"
            "input_count,validated_at) VALUES(99999,'verified'||char(0)||'x',1,1,1,0)",
            "DELETE FROM script_validate_log WHERE height=99999",
        },
        {
            "script anchor rejected", "script_validate_log",
            "INSERT INTO script_validate_log(height,status,ok,tx_count,"
            "input_count,validated_at) VALUES(99999,'anchor',1,1,1,0)",
            "DELETE FROM script_validate_log WHERE height=99999",
        },
        {
            "proof Verified case mismatch", "proof_validate_log",
            "INSERT INTO proof_validate_log(height,status,ok,"
            "sapling_spends_total,sapling_outputs_total,"
            "sprout_joinsplits_total,validated_at) VALUES(99999,'Verified',1,0,0,0,0)",
            "DELETE FROM proof_validate_log WHERE height=99999",
        },
        {
            "proof anchor rejected", "proof_validate_log",
            "INSERT INTO proof_validate_log(height,status,ok,"
            "sapling_spends_total,sapling_outputs_total,"
            "sprout_joinsplits_total,validated_at) VALUES(99999,'anchor',1,0,0,0,0)",
            "DELETE FROM proof_validate_log WHERE height=99999",
        },
        {
            "utxo checkpoint_fold", "utxo_apply_log",
            "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
            "added_count,total_value_delta,applied_at) VALUES(99999,'checkpoint_fold',1,0,1,0,0)",
            "DELETE FROM utxo_apply_log WHERE height=99999",
        },
        {
            "utxo Anchor case mismatch", "utxo_apply_log",
            "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
            "added_count,total_value_delta,applied_at) VALUES(99999,'Anchor',1,0,1,0,0)",
            "DELETE FROM utxo_apply_log WHERE height=99999",
        },
        {
            "utxo BLOB verified", "utxo_apply_log",
            "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
            "added_count,total_value_delta,applied_at) "
            "VALUES(99999,CAST('verified' AS BLOB),1,0,1,0,0)",
            "DELETE FROM utxo_apply_log WHERE height=99999",
        },
    };
    int failures = 0;
    char reason[256];
    for (size_t i = 0; i < sizeof(hostile) / sizeof(hostile[0]); i++) {
        bool ins = sqlite3_exec(db, hostile[i].insert_sql, NULL, NULL, NULL) == SQLITE_OK;
        bool refused = ins && !mint_anchor_normal_boot_allowed(db, reason, sizeof(reason)) &&
            strstr(reason, hostile[i].table) != NULL;
        bool del = sqlite3_exec(db, hostile[i].delete_sql, NULL, NULL, NULL) == SQLITE_OK;
        bool clean = del && mint_anchor_normal_boot_allowed(db, reason, sizeof(reason));
        char msg[128];
        snprintf(msg, sizeof(msg), "indexed hostile %s refused then restored", hostile[i].label);
        failures += manbg_expect(msg, refused && clean);
    }
    return failures;
}

static int manbg_non_full_partial_indexes(void)
{
    char dir[PATH_MAX];
    int failures = 0;
    failures += manbg_expect("indexed store opens",
                             manbg_open(dir, sizeof(dir), "nonfull_idx"));
    sqlite3 *db = progress_store_db();
    bool schemas = db &&
        script_validate_log_ensure_schema(db) &&
        proof_validate_log_ensure_schema(db) &&
        utxo_apply_log_ensure_schema(db) &&
        script_validate_log_ensure_schema(db) &&
        proof_validate_log_ensure_schema(db) &&
        utxo_apply_log_ensure_schema(db);
    failures += manbg_expect("ensure_schema creates partial indexes idempotently", schemas);
    if (!schemas) {
        progress_store_close();
        return failures;
    }
    failures += manbg_expect("seed 2000 verified rows per validation log",
                             manbg_seed_healthy_validation_logs(db, 2000));
    failures += manbg_expect(
        "EXPLAIN uses idx_script_validate_log_non_full_ok",
        manbg_eqp_uses_index(
            db,
            "SELECT 1 FROM script_validate_log WHERE ok = 1 AND "
            "status COLLATE BINARY IS NOT 'verified' LIMIT 1",
            "script_validate_log", "idx_script_validate_log_non_full_ok"));
    failures += manbg_expect(
        "EXPLAIN uses idx_proof_validate_log_non_full_ok",
        manbg_eqp_uses_index(
            db,
            "SELECT 1 FROM proof_validate_log WHERE ok = 1 AND "
            "status COLLATE BINARY IS NOT 'verified' LIMIT 1",
            "proof_validate_log", "idx_proof_validate_log_non_full_ok"));
    failures += manbg_expect(
        "EXPLAIN uses idx_utxo_apply_log_non_full_ok",
        manbg_eqp_uses_index(
            db,
            "SELECT 1 FROM utxo_apply_log WHERE ok = 1 AND "
            "status COLLATE BINARY IS NOT 'verified' AND "
            "status COLLATE BINARY IS NOT 'anchor' LIMIT 1",
            "utxo_apply_log", "idx_utxo_apply_log_non_full_ok"));
    uint64_t vm_steps = 0;
    char reason[256];
    sqlite3_progress_handler(db, 1, manbg_vm_step_counter, &vm_steps);
    bool allowed = mint_anchor_normal_boot_allowed(db, reason, sizeof(reason));
    sqlite3_progress_handler(db, 0, NULL, NULL);
    printf("  mint_anchor_normal_boot_gate: observed vm_steps=%llu (6001 rows)\n",
           (unsigned long long)vm_steps);
    failures += manbg_expect("healthy 6001-row gate avoids full table scans (vm_steps < 500)",
                             allowed && reason[0] == '\0' && vm_steps > 0 && vm_steps < 500);
    failures += manbg_check_indexed_hostile_rows(db);
    progress_store_close();
    return failures;
}

int test_mint_anchor_normal_boot_gate(void)
{
    int failures = 0;

    printf("\n=== test_mint_anchor_normal_boot_gate ===\n");
    failures += manbg_marker_refused();
    failures += manbg_clean_allowed();
    failures += manbg_validation_statuses("UTF-8");
    failures += manbg_validation_statuses("UTF-16le");
    failures += manbg_non_full_partial_indexes();
    printf("=== test_mint_anchor_normal_boot_gate complete: %d failure(s) ===\n",
           failures);
    return failures;
}
