/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * SHA3-256 row digests over a fixed SELECT; see
 * wallet/wallet_sqlite_digest.h for the digest contract. Computation
 * over a caller-owned connection: the file I/O that reaches the
 * database file is the caller's SQLite seam, not a path here. */

#include "wallet/wallet_sqlite_digest.h"

#include "util/ar_step_readonly.h"

#include <string.h>

void wallet_db_digest_hash_be64(struct sha3_256_ctx *ctx, uint64_t v)
{
    unsigned char b[8];
    for (int i = 7; i >= 0; i--, v >>= 8)
        b[i] = (unsigned char)(v & 0xFF);
    sha3_256_write(ctx, b, sizeof(b));
}

/* One row: the column count, then per column the type tag, a 64-bit
 * big-endian length and the bytes. INTEGER is the scalar itself;
 * NULL is the tag with zero bytes; text/blob carry their bytes. */
static void wdd_digest_row(sqlite3_stmt *s, struct sha3_256_ctx *ctx)
{
    int cols = sqlite3_column_count(s);
    wallet_db_digest_hash_be64(ctx, (uint64_t)cols);
    for (int i = 0; i < cols; i++) {
        int ty = sqlite3_column_type(s, i);
        unsigned char tag = (unsigned char)ty;
        sha3_256_write(ctx, &tag, 1);
        if (ty == SQLITE_INTEGER) {
            wallet_db_digest_hash_be64(
                ctx, (uint64_t)sqlite3_column_int64(s, i));
        } else if (ty == SQLITE_FLOAT) {
            double d = sqlite3_column_double(s, i);
            uint64_t bits;
            memcpy(&bits, &d, sizeof(bits));
            wallet_db_digest_hash_be64(ctx, bits);
        } else if (ty == SQLITE_TEXT || ty == SQLITE_BLOB) {
            const void *p = sqlite3_column_blob(s, i);
            int n = sqlite3_column_bytes(s, i);
            wallet_db_digest_hash_be64(ctx, (uint64_t)(n < 0 ? 0 : n));
            if (n > 0 && p)
                sha3_256_write(ctx, p, (size_t)n);
        }
    }
}

struct zcl_result wallet_db_digest_query(sqlite3 *db, const char *sql,
                                         const char *label,
                                         uint8_t out[32], int64_t *rows)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK || !st)
        return ZCL_ERR(-20, "digest: prepare %s failed: %s", label,
                       sqlite3_errmsg(db));
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    int64_t n = 0;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW) {
        wdd_digest_row(st, &ctx);
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE)
        return ZCL_ERR(-21, "digest: read %s failed at row %lld: %s",
                       label, (long long)n, sqlite3_errmsg(db));
    sha3_256_finalize(&ctx, out);
    if (rows)
        *rows = n;
    return ZCL_OK;
}
