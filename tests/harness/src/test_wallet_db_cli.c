/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Operator CLI for physical wallet.db / node.db separation: extract
 * leaves node.db byte-identical, refuses an existing wallet.db, and
 * verify fails closed when one wallet row is tampered.
 */

#include "test/test_wallet_db_separation_common.h"

#include "command/native_command.h"
#include "command/native_wallet_db_ops.h"
#include "json/json.h"
#include "wallet/wallet_sqlite_verify.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static bool wdbcli_absent(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return true;
    fclose(fp);
    return false;
}

static bool wdbcli_exec(const char *path, const char *sql)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    bool ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

static void wdbcli_obj(struct json_value *v)
{
    json_init(v);
    json_set_object(v);
}

static void wdbcli_call(
    void (*fn)(const struct zcl_command_request *, struct zcl_command_reply *),
    struct json_value *input, const char *schema, struct zcl_command_reply *reply)
{
    struct zcl_command_request request = { .input = input };
    zcl_command_reply_init(reply, schema);
    fn(&request, reply);
}

static int64_t wdbcli_int(const struct zcl_command_reply *reply, const char *key)
{
    return json_get_int(json_get(&reply->data, key));
}

#if !defined(_WIN32)
static bool wdbcli_meta(const char *path, off_t *size, time_t *mtime, int *mode)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return false;
    *size = st.st_size;
    *mtime = st.st_mtime;
    *mode = (int)(st.st_mode & 0777);
    return true;
}
#endif

static int wdbcli_extract_and_verify(void)
{
    int failures = 0;
    TEST("wallet_db_cli: extract writes a 0600 wallet.db, verifies "
         "parity, leaves node.db unchanged, and refuses overwrite") {
        struct wds_fixture f;
        uint8_t before[32], after[32], wallet_hash[32], wallet_again[32];
        ASSERT(wds_fixture_init(&f, "cli-extract"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
#if !defined(_WIN32)
        off_t size_before = 0, size_after = 0;
        time_t mtime_before = 0, mtime_after = 0;
        int mode_before = 0, mode_after = 0, wallet_mode = 0;
        ASSERT(wdbcli_meta(f.dbpath, &size_before, &mtime_before, &mode_before));
#endif
        struct json_value input;
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "datadir", f.datadir));
        struct zcl_command_reply reply;
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.wallet_db_extract.v1");
        ASSERT(json_get_bool(json_get(&reply.data, "verified")));
        ASSERT_EQ(wdbcli_int(&reply, "tables_extracted"), (int64_t)19);
        ASSERT_EQ(wdbcli_int(&reply, "rows_copied"), (int64_t)16);
        ASSERT_EQ(wdbcli_int(&reply, "state_rows_copied"), (int64_t)2);
        ASSERT_EQ(wdbcli_int(&reply, "verify_tables_checked"), (int64_t)19);
        ASSERT_EQ(wdbcli_int(&reply, "verify_rows_checked"), (int64_t)16);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "node_db_path")),
                      f.dbpath);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "wallet_db_path")),
                      f.wallet_path);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        ASSERT(wds_file_sha3(f.wallet_path, wallet_hash) == 0);
#if !defined(_WIN32)
        ASSERT(wdbcli_meta(f.dbpath, &size_after, &mtime_after, &mode_after));
        ASSERT(size_before == size_after && mtime_before == mtime_after);
        ASSERT(wdbcli_meta(f.wallet_path, &size_after, &mtime_after,
                           &wallet_mode));
        ASSERT_EQ(wallet_mode, 0600);
#endif
        zcl_command_reply_free(&reply);

        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_EXISTS");
        ASSERT(wds_file_sha3(f.wallet_path, wallet_again) == 0);
        ASSERT(memcmp(wallet_hash, wallet_again, 32) == 0);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        zcl_command_reply_free(&reply);

        wdbcli_call(zcl_native_handle_core_wallet_db_verify, &input,
                    "zcl.wallet_db_verify.v1", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.wallet_db_verify.v1");
        ASSERT(json_get_bool(json_get(&reply.data, "parity_ok")));
        ASSERT_EQ(wdbcli_int(&reply, "tables_checked"), (int64_t)19);
        ASSERT_EQ(wdbcli_int(&reply, "rows_checked"), (int64_t)16);
        ASSERT_EQ(wdbcli_int(&reply, "state_rows_checked"), (int64_t)2);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int wdbcli_explicit_and_skip_verify(void)
{
    int failures = 0;
    TEST("wallet_db_cli: explicit paths extract, and verify false "
         "leaves an unverified flag with the file in place") {
        struct wds_fixture f;
        uint8_t before[32], after[32];
        ASSERT(wds_fixture_init(&f, "cli-explicit"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
        struct json_value input;
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "node_db", f.dbpath));
        ASSERT(json_push_kv_str(&input, "wallet_db", f.wallet_path));
        struct zcl_command_reply reply;
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "verified")));
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        wds_fixture_tear_down(&f);

        ASSERT(wds_fixture_init(&f, "cli-noverify"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "datadir", f.datadir));
        ASSERT(json_push_kv_bool(&input, "verify", false));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(!json_get_bool(json_get(&reply.data, "verified")));
        ASSERT_EQ(wdbcli_int(&reply, "verify_tables_checked"), (int64_t)0);
        ASSERT_EQ(wdbcli_int(&reply, "verify_rows_checked"), (int64_t)0);
        ASSERT_EQ(wdbcli_int(&reply, "rows_copied"), (int64_t)16);
        ASSERT(!wdbcli_absent(f.wallet_path));
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int wdbcli_tamper_fails_closed(void)
{
    int failures = 0;
    TEST("wallet_db_cli: verify fails closed with the verifier message "
         "when one wallet.db row is tampered") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep;
        uint8_t before[32], after[32];
        ASSERT(wds_make_extracted(&f, "cli-tamper", &rep));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
        ASSERT(wdbcli_exec(f.wallet_path,
                           "UPDATE wallet_labels SET label='spXnding' "
                           "WHERE label='spending'"));
        struct wallet_db_extract_report ignored;
        struct zcl_result direct = wallet_db_verify_against_node_db(
            f.dbpath, f.wallet_path, &ignored);
        ASSERT(!direct.ok);
        struct json_value input;
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "datadir", f.datadir));
        struct zcl_command_reply reply;
        wdbcli_call(zcl_native_handle_core_wallet_db_verify, &input,
                    "zcl.wallet_db_verify.v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_PARITY_MISMATCH");
        ASSERT_STR_EQ(reply.error.message, direct.message);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int wdbcli_bad_inputs(void)
{
    int failures = 0;
    TEST("wallet_db_cli: missing, mixed, empty, and identical paths "
         "fail closed") {
        struct json_value input;
        struct zcl_command_reply reply;
        wdbcli_obj(&input);
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_INPUT");
        zcl_command_reply_free(&reply);

        ASSERT(json_push_kv_str(&input, "node_db", "only-node.db"));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_INPUT");
        zcl_command_reply_free(&reply);
        json_free(&input);

        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "wallet_db", "only-wallet.db"));
        wdbcli_call(zcl_native_handle_core_wallet_db_verify, &input,
                    "zcl.wallet_db_verify.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_INPUT");
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        zcl_command_reply_free(&reply);
        json_free(&input);

        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "datadir", ""));
        ASSERT(json_push_kv_str(&input, "node_db", ""));
        ASSERT(json_push_kv_str(&input, "wallet_db", ""));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_INPUT");
        zcl_command_reply_free(&reply);
        json_free(&input);

        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "datadir", "mixed-datadir"));
        ASSERT(json_push_kv_str(&input, "node_db", "mixed-datadir/node.db"));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_INPUT");
        zcl_command_reply_free(&reply);
        json_free(&input);

        struct wds_fixture f;
        uint8_t before[32], after[32];
        ASSERT(wds_fixture_init(&f, "cli-same"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "node_db", f.dbpath));
        ASSERT(json_push_kv_str(&input, "wallet_db", f.dbpath));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_SAME_PATH");
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        zcl_command_reply_free(&reply);
        char slashed[400];
        ASSERT(snprintf(slashed, sizeof(slashed), "%s/", f.dbpath) > 0);
        json_free(&input);
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "node_db", slashed));
        ASSERT(json_push_kv_str(&input, "wallet_db", f.dbpath));
        wdbcli_call(zcl_native_handle_core_wallet_db_verify, &input,
                    "zcl.wallet_db_verify.v1", &reply);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_SAME_PATH");
        zcl_command_reply_free(&reply);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        json_free(&input);

        char missing_node[400], missing_wallet[400];
        ASSERT(snprintf(missing_node, sizeof(missing_node),
                        "%s/missing-node.db", f.datadir) > 0);
        ASSERT(snprintf(missing_wallet, sizeof(missing_wallet),
                        "%s/should-not-exist.db", f.datadir) > 0);
        wdbcli_obj(&input);
        ASSERT(json_push_kv_str(&input, "node_db", missing_node));
        ASSERT(json_push_kv_str(&input, "wallet_db", missing_wallet));
        wdbcli_call(zcl_native_handle_core_wallet_db_extract, &input,
                    "zcl.wallet_db_extract.v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_EXTRACT_FAILED");
        ASSERT(wdbcli_absent(missing_wallet));
        zcl_command_reply_free(&reply);
        wdbcli_call(zcl_native_handle_core_wallet_db_verify, &input,
                    "zcl.wallet_db_verify.v1", &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "WALLET_DB_VERIFY_FAILED");
        zcl_command_reply_free(&reply);
        json_free(&input);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

int test_wallet_db_cli(void)
{
    int failures = 0;
    failures += wdbcli_extract_and_verify();
    failures += wdbcli_explicit_and_skip_verify();
    failures += wdbcli_tamper_fails_closed();
    failures += wdbcli_bad_inputs();
    return failures;
}
