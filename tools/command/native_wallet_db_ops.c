/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * core.wallet.db.extract / core.wallet.db.verify.
 * node.db is never modified. An existing wallet.db is never replaced.
 * A failed post-extract parity check removes only the wallet.db this
 * call created.
 */

#include "command/native_command.h"
#include "command/native_wallet_db_ops.h"

#include "json/json.h"
#include "platform/private_file.h"
#include "util/ar_step_readonly.h"
#include "wallet/wallet_sqlite_extract.h"
#include "wallet/wallet_sqlite_verify.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

enum { WDB_PATH_CAP = 496 };

struct wdb_in {
    const char *datadir;
    const char *node;
    const char *wallet;
};

struct wdb_counts {
    int64_t tables;
    int64_t rows;
    int64_t state_rows;
    int64_t verify_tables;
    int64_t verify_rows;
    bool verified;
};

static void wdb_fail(struct zcl_command_reply *reply,
                     enum zcl_command_exit exit_code, const char *code,
                     const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           "wallet.db", false, false, message, message);
}

static const char *wdb_text(const struct json_value *in, const char *key)
{
    if (!in || in->type != JSON_OBJ)
        return "";
    return json_get_str(json_get(in, key));
}

static bool wdb_filled(const char *s)
{
    return s && s[0] != '\0';
}

static int wdb_form(bool d, bool n, bool w)
{
    if (d && (n || w))
        return -1;
    if (d)
        return 2;
    if (n && w)
        return 1;
    return -1;
}

static size_t wdb_strip_len(const char *path)
{
    size_t n = strlen(path);
    while (n > 0 && (path[n - 1] == '/' || path[n - 1] == '\\'))
        n--;
    return n;
}

static bool wdb_same_path(const char *a, const char *b)
{
    size_t na = wdb_strip_len(a);
    size_t nb = wdb_strip_len(b);
    return na == nb && na > 0 && memcmp(a, b, na) == 0;
}

static bool wdb_copy_path(const char *src, char *dst, size_t cap)
{
    size_t n = wdb_strip_len(src);
    if (n == 0 || n >= cap)
        return false;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

static bool wdb_join(const char *dir, const char *leaf, char *out, size_t cap)
{
    size_t n = wdb_strip_len(dir);
    if (n == 0)
        return false;
    int wrote = snprintf(out, cap, "%.*s/%s", (int)n, dir, leaf);
    return wrote > 0 && (size_t)wrote < cap;
}

static int wdb_fill(const struct wdb_in *got, int form, char *node,
                    char *wallet, size_t cap)
{
    if (form == 1)
        return (wdb_copy_path(got->node, node, cap) &&
                wdb_copy_path(got->wallet, wallet, cap)) ? 0 : -1;
    if (form == 2)
        return (wdb_join(got->datadir, "node.db", node, cap) &&
                wdb_join(got->datadir, "wallet.db", wallet, cap)) ? 0 : -1;
    return -1;
}

static int wdb_resolve(const struct json_value *in, char *node, char *wallet,
                       size_t cap, const char **why)
{
    struct wdb_in got;
    got.datadir = wdb_text(in, "datadir");
    got.node = wdb_text(in, "node_db");
    got.wallet = wdb_text(in, "wallet_db");
    int form = wdb_form(wdb_filled(got.datadir), wdb_filled(got.node),
                        wdb_filled(got.wallet));
    if (form < 0) {
        *why = "wallet.db: give datadir or both node_db and wallet_db";
        return -1;
    }
    if (wdb_fill(&got, form, node, wallet, cap) != 0) {
        *why = "wallet.db: path is empty or too long";
        return -1;
    }
    if (wdb_same_path(node, wallet)) {
        *why = "wallet.db: node_db and wallet_db must be different paths";
        return -2;
    }
    return 0;
}

static bool wdb_verify_on(const struct json_value *in)
{
    const struct json_value *v = in ? json_get(in, "verify") : NULL;
    return !v || json_get_bool(v);
}

static bool wdb_sidecar(const char *wallet, const char *suffix, char *out,
                        size_t cap)
{
    int n = snprintf(out, cap, "%s%s", wallet, suffix);
    return n > 0 && (size_t)n < cap;
}

static bool wdb_drop(const char *wallet)
{
    char side[512];
    bool ok = platform_private_file_unlink_missing_ok(wallet);
    if (!wdb_sidecar(wallet, "-wal", side, sizeof(side)))
        return false;
    ok = platform_private_file_unlink_missing_ok(side) && ok;
    if (!wdb_sidecar(wallet, "-shm", side, sizeof(side)))
        return false;
    return platform_private_file_unlink_missing_ok(side) && ok;
}

static int wdb_state_rows(const char *path, int64_t *out)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *st = NULL;
    int prep = sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM node_state", -1,
                                  &st, NULL);
    if (prep != SQLITE_OK || !st) {
        sqlite3_finalize(st);
        sqlite3_close(db);
        return -1;
    }
    enum zcl_step step = ar_step_checked(st, "wallet.db node_state count",
                                         NULL);
    int rc = 0;
    if (step != ZCL_STEP_ROW)
        rc = -1;
    else
        *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return rc;
}

static bool wdb_digest_match(const struct wallet_db_extract_report *a,
                             const struct wallet_db_extract_report *b)
{
    return a->total_rows == b->total_rows &&
           memcmp(a->digest_sha3_256, b->digest_sha3_256, 32) == 0;
}

static int wdb_post_verify(const char *node, const char *wallet,
                           const struct wallet_db_extract_report *extracted,
                           struct wdb_counts *c, struct zcl_result *err)
{
    struct wallet_db_extract_report verified;
    struct zcl_result r = wallet_db_verify_against_node_db(node, wallet,
                                                           &verified);
    if (!r.ok) {
        *err = r;
        return -1;
    }
    if (!wdb_digest_match(extracted, &verified)) {
        *err = ZCL_ERR(-74, "verify: post-extraction parity mismatch "
                            "(digest or row count differs)");
        return -1;
    }
    c->verified = true;
    c->verify_tables = (int64_t)verified.tables_copied;
    c->verify_rows = (int64_t)verified.total_rows;
    return 0;
}

static int wdb_finish_extract(const char *node, const char *wallet,
                              bool do_verify, struct wdb_counts *c,
                              struct zcl_result *err)
{
    struct wallet_db_extract_report extracted;
    struct zcl_result r = wallet_db_extract_from_node_db(node, wallet,
                                                         &extracted);
    if (!r.ok) {
        *err = r;
        return -1;
    }
    c->tables = (int64_t)extracted.tables_copied;
    c->rows = (int64_t)extracted.total_rows;
    if (do_verify && wdb_post_verify(node, wallet, &extracted, c, err) != 0) {
        if (!wdb_drop(wallet)) {
            *err = ZCL_ERR(-76, "wallet.db: cannot remove the unverified "
                                "wallet.db");
            return -4;
        }
        return -2;
    }
    if (wdb_state_rows(wallet, &c->state_rows) != 0) {
        *err = ZCL_ERR(-75, "wallet.db: cannot count wallet-scoped state rows");
        return -3;
    }
    return 0;
}

static const char *wdb_extract_code(const struct zcl_result *r)
{
    if (strstr(r->message, "overwrite") || strstr(r->message, "already exists"))
        return "WALLET_DB_EXISTS";
    return "WALLET_DB_EXTRACT_FAILED";
}

static const char *wdb_verify_code(const struct zcl_result *r)
{
    if (strstr(r->message, "parity mismatch"))
        return "WALLET_DB_PARITY_MISMATCH";
    return "WALLET_DB_VERIFY_FAILED";
}

static void wdb_fail_extract(struct zcl_command_reply *reply, int fin,
                             const struct zcl_result *err)
{
    const char *code = "WALLET_DB_EXTRACT_FAILED";
    if (fin == -1)
        code = wdb_extract_code(err);
    else if (fin == -2)
        code = wdb_verify_code(err);
    else if (fin == -4)
        code = "WALLET_DB_UNLINK_FAILED";
    else if (fin == -3)
        code = "WALLET_DB_STATE_COUNT";
    wdb_fail(reply, ZCL_COMMAND_EXIT_FAILED, code, err->message);
}

static bool wdb_emit_extract(struct zcl_command_reply *reply, const char *node,
                             const char *wallet, const struct wdb_counts *c)
{
    struct json_value *d = &reply->data;
    return json_push_kv_str(d, "schema", "zcl.wallet_db_extract.v1") &&
           json_push_kv_str(d, "node_db_path", node) &&
           json_push_kv_str(d, "wallet_db_path", wallet) &&
           json_push_kv_bool(d, "verified", c->verified) &&
           json_push_kv_int(d, "tables_extracted", c->tables) &&
           json_push_kv_int(d, "rows_copied", c->rows) &&
           json_push_kv_int(d, "state_rows_copied", c->state_rows) &&
           json_push_kv_int(d, "verify_tables_checked", c->verify_tables) &&
           json_push_kv_int(d, "verify_rows_checked", c->verify_rows);
}

static bool wdb_emit_verify(struct zcl_command_reply *reply, const char *node,
                            const char *wallet,
                            const struct wallet_db_extract_report *rep,
                            int64_t state_rows)
{
    struct json_value *d = &reply->data;
    return json_push_kv_str(d, "schema", "zcl.wallet_db_verify.v1") &&
           json_push_kv_str(d, "node_db_path", node) &&
           json_push_kv_str(d, "wallet_db_path", wallet) &&
           json_push_kv_bool(d, "parity_ok", true) &&
           json_push_kv_int(d, "tables_checked", (int64_t)rep->tables_copied) &&
           json_push_kv_int(d, "rows_checked", (int64_t)rep->total_rows) &&
           json_push_kv_int(d, "state_rows_checked", state_rows);
}

static int wdb_paths(const struct zcl_command_request *request,
                     struct zcl_command_reply *reply, char *node, char *wallet)
{
    const char *why = NULL;
    int rc = wdb_resolve(request->input, node, wallet, WDB_PATH_CAP, &why);
    if (rc != 0)
        wdb_fail(reply, ZCL_COMMAND_EXIT_INVALID,
                 rc == -2 ? "WALLET_DB_SAME_PATH" : "WALLET_DB_INPUT", why);
    return rc;
}

void zcl_native_handle_core_wallet_db_extract(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    zcl_command_reply_init(reply, "zcl.wallet_db_extract.v1");
    char node[WDB_PATH_CAP];
    char wallet[WDB_PATH_CAP];
    if (wdb_paths(request, reply, node, wallet) != 0)
        return;
    struct wdb_counts counts;
    memset(&counts, 0, sizeof(counts));
    struct zcl_result err = ZCL_OK;
    int fin = wdb_finish_extract(node, wallet, wdb_verify_on(request->input),
                                 &counts, &err);
    if (fin != 0) {
        wdb_fail_extract(reply, fin, &err);
        return;
    }
    if (!wdb_emit_extract(reply, node, wallet, &counts)) {
        wdb_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "WALLET_DB_REPLY",
                 "wallet.db: cannot build the extract reply");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

void zcl_native_handle_core_wallet_db_verify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    zcl_command_reply_init(reply, "zcl.wallet_db_verify.v1");
    char node[WDB_PATH_CAP];
    char wallet[WDB_PATH_CAP];
    if (wdb_paths(request, reply, node, wallet) != 0)
        return;
    struct wallet_db_extract_report verified;
    struct zcl_result r = wallet_db_verify_against_node_db(node, wallet,
                                                           &verified);
    if (!r.ok) {
        wdb_fail(reply, ZCL_COMMAND_EXIT_FAILED, wdb_verify_code(&r),
                 r.message);
        return;
    }
    int64_t state_rows = 0;
    if (wdb_state_rows(wallet, &state_rows) != 0) {
        wdb_fail(reply, ZCL_COMMAND_EXIT_FAILED, "WALLET_DB_STATE_COUNT",
                 "wallet.db: cannot count wallet-scoped state rows");
        return;
    }
    if (!wdb_emit_verify(reply, node, wallet, &verified, state_rows)) {
        wdb_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "WALLET_DB_REPLY",
                 "wallet.db: cannot build the verify reply");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}
