/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Deterministic SHA3-256 content digests over SQLite queries -- the
 * verification primitive of the wallet.db / node.db separation
 * (PQ-only: SHA3, no new ECC or lattice). The digest covers typed
 * rows in the order the fixed SELECT yields them, so two tables with
 * equal content and equal explicit column lists produce equal
 * digests.
 *
 * Digest shape: per row, the column count, then per column a type
 * tag (the SQLite value type), the value's length and its bytes.
 * NULL is a lone tag with zero bytes; zero-length text or blob is
 * the same shape with a different type tag, so the two never
 * collide. Integers hash as 64-bit big-endian scalars.
 *
 * The SQL comes from fixed catalogs owned by the caller, never from
 * user input. */

#ifndef ZCL_MODELS_WALLET_DB_DIGEST_H
#define ZCL_MODELS_WALLET_DB_DIGEST_H

#include <stddef.h>
#include <stdint.h>

#include <sqlite3.h>

#include "base/result.h"
#include "sha3/sha3.h"

#define WALLET_DB_DIGEST_LEN 32

/* Hash one 64-bit value as 8 big-endian bytes (domain framing for
 * composite digests). */
void wallet_db_digest_hash_be64(struct sha3_256_ctx *ctx, uint64_t v);

/* Digest every row a fixed SELECT yields and count the rows; fails
 * closed on any prepare or step error. label names the query in
 * error messages; out receives the 32-byte digest; rows (optional)
 * receives the row count. */
struct zcl_result wallet_db_digest_query(sqlite3 *db, const char *sql,
                                         const char *label,
                                         uint8_t out[32], int64_t *rows);

#endif /* ZCL_MODELS_WALLET_DB_DIGEST_H */
