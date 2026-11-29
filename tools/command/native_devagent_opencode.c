/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: read source-reported OpenCode counters without reading parts or
 *          exposing message bodies. No provider request or billing inference. */
#include "native_devagent_opencode.h"
#include "util/ar_step_readonly.h"
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

enum { OC_ROWS = 2048, OC_NAME = 128 };
/* Verify the JSON type too: SQLite extracts JSON true as integer 1. */
#define OC_INTEGER(path) "CASE json_type(data,'" path "') WHEN 'integer' THEN json_extract(data,'" path "') END"
static const char oc_query[] =
    "SELECT session_id,id,time_created,json_extract(data,'$.role'),"
    "json_extract(data,'$.modelID'),"
    OC_INTEGER("$.tokens.input") "," OC_INTEGER("$.tokens.output") ","
    OC_INTEGER("$.tokens.cache.read") "," OC_INTEGER("$.tokens.cache.write") ","
    OC_INTEGER("$.tokens.reasoning")
    " FROM main.message NOT INDEXED ORDER BY rowid DESC LIMIT 2049";

/* Also bound work on a schema with a shadowed rowid or many unrelated tables. */
static int oc_budget(void *ctx)
{
    int *remaining = ctx;
    return --*remaining <= 0;
}

static bool oc_plain_table(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM pragma_table_list('message')"
        " WHERE schema='main' AND type='table' AND wr=0", -1, &st, NULL);
    bool ok = rc == SQLITE_OK && ar_step_checked(st, "OpenCode table shape", NULL) == ZCL_STEP_ROW;
    sqlite3_finalize(st);
    return ok;
}

static const char *oc_name(sqlite3_stmt *st, int col)
{
    if (sqlite3_column_type(st, col) != SQLITE_TEXT) return NULL;
    int n = sqlite3_column_bytes(st, col);
    if (n < 1 || n > OC_NAME) return NULL;
    const char *s = (const char *)sqlite3_column_text(st, col);
    static const char allowed[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "0123456789._/@+-";
    return s && strspn(s, allowed) == (size_t)n ? s : NULL;
}

static int64_t oc_number(sqlite3_stmt *st, int col)
{
    if (sqlite3_column_type(st, col) != SQLITE_INTEGER) return -1;
    int64_t n = sqlite3_column_int64(st, col);
    return n >= 0 ? n : -1;
}

static void oc_row(sqlite3_stmt *st, dvu_oc_visit visit, void *ctx, struct dvu_oc_counts *c)
{
    const char *role = oc_name(st, 3);
    if (!role || strcmp(role, "assistant")) return;
    c->assistants++;
    const char *session = oc_name(st, 0), *id = oc_name(st, 1);
    if (!session || !id) { c->unkeyed++; return; }
    struct dvu_oc_message m = {
        .model = oc_name(st, 4), .created_ms = oc_number(st, 2),
        .input = oc_number(st, 5), .output = oc_number(st, 6),
        .cache_read = oc_number(st, 7), .cache_write = oc_number(st, 8),
        .reasoning = oc_number(st, 9)
    };
    /* Both components exclude the separator. */
    snprintf(m.key, sizeof(m.key), "%s:%s", session, id);
    visit(ctx, &m);
}

bool dvu_oc_read(const char *path, dvu_oc_visit visit, void *ctx,
                 struct dvu_oc_counts *counts)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL);
    int remaining = 2000;
    if (rc == SQLITE_OK) {
        sqlite3_progress_handler(db, 1000, oc_budget, &remaining);
        sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 4 << 20);
        rc = sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL);
    }
    /* Pin schema and rows to the same read transaction. */
    if (rc == SQLITE_OK) rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    if (rc == SQLITE_OK && oc_plain_table(db))
        rc = sqlite3_prepare_v2(db, oc_query, -1, &st, NULL);
    enum zcl_step step = ZCL_STEP_ERROR;
    if (rc == SQLITE_OK && st) {
        while ((step = ar_step_checked(st, "OpenCode usage projection", NULL)) == ZCL_STEP_ROW) {
            if (counts->rows == OC_ROWS) { counts->truncated = true; break; }
            counts->rows++;
            oc_row(st, visit, ctx, counts);
        }
    }
    bool ok = step == ZCL_STEP_DONE || (step == ZCL_STEP_ROW && counts->truncated);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return ok;
}
