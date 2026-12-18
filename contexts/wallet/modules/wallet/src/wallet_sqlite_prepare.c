/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The strictly opt-in separate-wallet resolver and -walletdb mode
 * parsing; see wallet/wallet_sqlite_verify.h for the contract. This
 * file orchestrates the slice-1 primitives (wallet_db_sqlite_open,
 * wallet_db_extract_from_node_db) plus the slice-2 verifier: it owns
 * no SQL of its own and never writes node.db on any path. */

#include "wallet/wallet_sqlite_verify.h"

#include "platform/private_file.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

struct zcl_result wallet_db_mode_parse(const char *val,
                                       enum wallet_db_mode *out)
{
    if (!out)
        return ZCL_ERR(-1, "wallet_db: mode out pointer is NULL");
    if (!val || !val[0]) { /* absent: the shared default, never changed */
        *out = WALLET_DB_MODE_SHARED;
        return ZCL_OK;
    }
    if (strcmp(val, "shared") == 0) {
        *out = WALLET_DB_MODE_SHARED;
        return ZCL_OK;
    }
    if (strcmp(val, "separate") == 0) {
        *out = WALLET_DB_MODE_SEPARATE;
        return ZCL_OK;
    }
    return ZCL_ERR(-71, "wallet_db: unknown mode \"%s\" (want shared or "
                        "separate)", val);
}

/* <datadir>/<leaf> with bounds discipline. */
static struct zcl_result wdp_path(const char *datadir, const char *leaf,
                                  char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/%s", datadir, leaf);
    if (n < 0 || (size_t)n >= cap)
        return ZCL_ERR(-72, "wallet_db: the %s/%s path is too long",
                       datadir, leaf);
    return ZCL_OK;
}

/* The first-use path: node.db exists, wallet.db does not. Extract once
 * (node.db read-only through the slice-1 contract), then verify the
 * copy end to end against the still-untouched node.db and require the
 * identical SHA3-256 parity digest the extraction reported. On any
 * verification failure the wallet.db THIS CALL created is removed: it
 * was absent on entry, so the datadir is restored exactly, and leaving
 * an unverified file behind would let the next call open it as
 * "existing" without any verification. node.db still holds every
 * wallet row, so nothing is lost. */
static struct zcl_result wdp_extract_and_open(
    const char *node_path, const char *wallet_path,
    struct wallet_db_sqlite *wdb_out,
    struct wallet_db_extract_report *report_out)
{
    struct wallet_db_extract_report extracted, verified;
    struct zcl_result r = wallet_db_extract_from_node_db(
        node_path, wallet_path, &extracted);
    if (r.ok)
        r = wallet_db_verify_against_node_db(node_path, wallet_path,
                                             &verified);
    if (r.ok && (extracted.total_rows != verified.total_rows ||
                 memcmp(extracted.digest_sha3_256, verified.digest_sha3_256,
                        32) != 0))
        r = ZCL_ERR(-74, "wallet_db: the extracted wallet.db failed "
                         "post-extraction parity verification");
    if (!r.ok) {
        if (!platform_private_file_unlink_missing_ok(wallet_path))
            LOG_WARN("wallet_db", "cannot remove the unverified %s: %s",
                     wallet_path, strerror(errno));
        return r;
    }
    if (report_out)
        *report_out = extracted;
    /* Verified: a later open failure still KEEPS the good file. */
    return wallet_db_sqlite_open(wdb_out, wallet_path, false);
}

struct zcl_result wallet_db_separate_prepare(const char *datadir,
                                             struct wallet_db_sqlite *wdb_out,
                                             struct wallet_db_extract_report *report_out,
                                             bool *extracted_out)
{
    if (!datadir || !datadir[0])
        return ZCL_ERR(-73, "wallet_db: datadir is NULL or empty");
    if (!wdb_out || !extracted_out)
        return ZCL_ERR(-76, "wallet_db: wdb_out or extracted_out is NULL");
    memset(wdb_out, 0, sizeof(*wdb_out));
    *extracted_out = false;
    if (report_out)
        memset(report_out, 0, sizeof(*report_out));

    char wallet_path[512], node_path[512];
    struct zcl_result r = wdp_path(datadir, "wallet.db", wallet_path,
                                   sizeof(wallet_path));
    if (r.ok)
        r = wdp_path(datadir, "node.db", node_path, sizeof(node_path));
    if (!r.ok)
        return r;

    /* 1. An existing wallet.db is opened as-is: never overwritten, never
     * re-extracted (its content may have moved past node.db's copy). */
    if (!platform_private_path_absent(wallet_path))
        return wallet_db_sqlite_open(wdb_out, wallet_path, false);

    /* 2. No wallet.db but a node.db: extract, verify, then open the
     * verified file. node.db stays 100% untouched throughout. */
    if (!platform_private_path_absent(node_path)) {
        r = wdp_extract_and_open(node_path, wallet_path, wdb_out,
                                 report_out);
        if (r.ok)
            *extracted_out = true;
        return r;
    }

    /* 3. Fresh datadir: create the standalone wallet.db (0600, custody
     * pragmas, wallet schema) with nothing to extract. */
    return wallet_db_sqlite_open(wdb_out, wallet_path, true);
}
