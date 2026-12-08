/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded, deterministically sorted UTXO set dump over coins_kv
 * for cross-node parity diffing by height range, display txid prefix, and
 * keyset cursor pagination. */
#include "storage/coins_kv_dump.h"

#include "core/uint256.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <ctype.h>
#include <errno.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#define CKV_DUMP_SUBSYS "coins_kv_dump"

void coins_kv_dump_page_free(struct coins_kv_dump_page *page)
{
    if (!page)
        return;
    free(page->entries);
    memset(page, 0, sizeof(*page));
}

static bool ckv_normalize_prefix(const char *raw, char out[65], size_t *len_out)
{
    out[0] = '\0';
    *len_out = 0;
    if (!raw || !raw[0])
        return true;
    size_t n = strlen(raw);
    if (n > 64)
        return false; // raw-return-ok:prefix-too-long
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (!isxdigit(c))
            return false; // raw-return-ok:non-hex-prefix
        out[i] = (char)tolower(c);
    }
    out[n] = '\0';
    *len_out = n;
    return true;
}

static bool ckv_validate_filter(const struct coins_kv_dump_filter *f,
                                char prefix_out[65], size_t *prefix_len,
                                uint32_t *limit_out, char *why, size_t why_cap)
{
    if (f->has_min_height && f->min_height < 0) {
        snprintf(why, why_cap, "min_height must be non-negative");
        return false;
    }
    if (f->has_max_height && f->max_height < 0) {
        snprintf(why, why_cap, "max_height must be non-negative");
        return false;
    }
    if (f->has_min_height && f->has_max_height && f->min_height > f->max_height) {
        snprintf(why, why_cap, "min_height must be <= max_height");
        return false;
    }
    if (!ckv_normalize_prefix(f->txid_prefix, prefix_out, prefix_len)) {
        snprintf(why, why_cap, "txid_prefix must be 1..64 hexadecimal characters");
        return false;
    }
    uint32_t lim = f->limit == 0 ? COINS_KV_DUMP_DEFAULT_LIMIT : f->limit;
    if (lim > COINS_KV_DUMP_MAX_LIMIT)
        lim = COINS_KV_DUMP_MAX_LIMIT;
    *limit_out = lim;
    return true;
}

static sqlite3_stmt *ckv_prepare_dump_stmt(sqlite3 *db,
                                           const struct coins_kv_dump_filter *f)
{
    const char *sql =
        "SELECT txid, vout, value, height, is_coinbase FROM coins "
        "WHERE (?1 = 0 OR (txid > ?2 OR (txid = ?2 AND vout > ?3))) "
        "  AND (?4 = 0 OR height >= ?5) "
        "  AND (?6 = 0 OR height <= ?7) "
        "ORDER BY txid ASC, vout ASC";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return NULL;
    int rc = sqlite3_bind_int(st, 1, f->has_after ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_blob(st, 2, f->after_txid, 32, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(st, 3, (sqlite3_int64)f->after_vout);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 4, f->has_min_height ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 5, f->min_height);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 6, f->has_max_height ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(st, 7, f->max_height);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(st);
        return NULL;
    }
    return st;
}

static bool ckv_row_matches_prefix(const uint8_t txid[32],
                                   const char *prefix, size_t prefix_len)
{
    if (prefix_len == 0)
        return true;
    struct uint256 u;
    memcpy(u.data, txid, 32);
    char hex[65];
    uint256_get_hex(&u, hex);
    return memcmp(hex, prefix, prefix_len) == 0;
}

static bool ckv_read_row(sqlite3_stmt *st, struct coins_kv_dump_entry *e)
{
    const void *blob = sqlite3_column_blob(st, 0);
    int blen = sqlite3_column_bytes(st, 0);
    int64_t vout = sqlite3_column_int64(st, 1);
    if (!blob || blen != 32 || vout < 0 || vout > (int64_t)UINT32_MAX)
        return false; // raw-return-ok:malformed-coins-row
    memcpy(e->txid, blob, 32);
    e->vout = (uint32_t)vout;
    e->value = sqlite3_column_int64(st, 2);
    e->height = sqlite3_column_int(st, 3);
    e->is_coinbase = sqlite3_column_int(st, 4) != 0;
    return true;
}

struct zcl_result coins_kv_dump_utxos(sqlite3 *db,
                                      const struct coins_kv_dump_filter *filter,
                                      struct coins_kv_dump_page *out)
{
    if (!db || !filter || !out)
        return ZCL_ERR(EINVAL, "coins_kv_dump_utxos: invalid arguments");
    memset(out, 0, sizeof(*out));
    char prefix[65];
    size_t prefix_len = 0;
    uint32_t limit = 0;
    char why[128] = {0};
    if (!ckv_validate_filter(filter, prefix, &prefix_len, &limit,
                             why, sizeof(why)))
        return ZCL_ERR(EINVAL, "%s", why);

    struct coins_kv_dump_entry *buf = zcl_calloc(limit, sizeof(*buf),
                                                 "coins_kv_dump_entries");
    if (!buf)
        return ZCL_ERR(ENOMEM, "coins_kv_dump_utxos: out of memory");
    sqlite3_stmt *st = ckv_prepare_dump_stmt(db, filter);
    if (!st) {
        free(buf);
        LOG_WARN(CKV_DUMP_SUBSYS, "prepare coins dump query failed: %s",
                 sqlite3_errmsg(db));
        return ZCL_ERR(-1, "failed to prepare coins dump query");
    }

    size_t count = 0;
    bool truncated = false;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) { // raw-sql-ok:progress-kv-kernel-store
        struct coins_kv_dump_entry row;
        if (!ckv_read_row(st, &row)) {
            sqlite3_finalize(st);
            free(buf);
            return ZCL_ERR(-1, "corrupt row in coins table");
        }
        if (!ckv_row_matches_prefix(row.txid, prefix, prefix_len))
            continue;
        if (count == (size_t)limit) {
            truncated = true;
            rc = SQLITE_DONE;
            break;
        }
        buf[count++] = row;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        free(buf);
        LOG_WARN(CKV_DUMP_SUBSYS, "coins dump step failed: rc=%d", rc);
        return ZCL_ERR(-1, "coins dump query failed");
    }
    if (count == 0) {
        free(buf);
        return ZCL_OK;
    }
    out->entries = buf;
    out->count = count;
    out->truncated = truncated;
    memcpy(out->last_txid, buf[count - 1].txid, 32);
    out->last_vout = buf[count - 1].vout;
    return ZCL_OK;
}
