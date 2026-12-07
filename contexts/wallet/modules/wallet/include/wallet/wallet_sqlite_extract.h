/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Verified non-destructive wallet extraction -- slice 1 of the
 * physical wallet.db / node.db separation. Copies every wallet table
 * (and only the wallet-scoped node_state keys) out of an existing
 * node.db into a fresh standalone wallet.db and proves the copy
 * byte-exactly before the destination ever appears under its final
 * name.
 *
 * Safety contract, all fail-closed:
 *   - NEVER overwrites an existing wallet.db: an existing destination
 *     path refuses before a single byte is written.
 *   - NEVER modifies node.db: the source is opened read-only (an
 *     ATTACH with mode=ro), and every statement touching it is a
 *     SELECT.
 *   - Writes only <wallet_db_path>.tmp.<pid> (0600), initializes the
 *     standalone wallet schema, copies the tables inside one
 *     consistent read snapshot of the source, then verifies per-table
 *     row count AND a deterministic SHA3-256 content digest (PQ-only
 *     hash) over BOTH the source and destination rows, runs
 *     PRAGMA integrity_check (must be "ok"), checkpoints the WAL,
 *     fsyncs, and only then atomically renames the temp file into
 *     place without clobbering.
 *   - On ANY error the temp file (and its -wal/-shm) is removed, the
 *     final wallet.db is left absent, and node.db is untouched.
 *
 * The report digest is SHA3-256 over, in catalog order: a version
 * tag, the copied-table count, then per table the NUL-terminated
 * name, the row count and the 32-byte per-table digest, and finally
 * the total row count. tables_copied counts wallet tables present in
 * the source; total_rows also includes the wallet-scoped node_state
 * rows. */

#ifndef ZCL_MODELS_WALLET_DB_EXTRACT_H
#define ZCL_MODELS_WALLET_DB_EXTRACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "base/result.h"

#define WALLET_DB_EXTRACT_DIGEST_LEN 32

struct wallet_db_extract_report {
    uint32_t tables_copied;
    uint64_t total_rows;
    uint8_t digest_sha3_256[WALLET_DB_EXTRACT_DIGEST_LEN];
};

/* Extract a standalone wallet.db from node.db. See the header comment
 * for the fail-closed contract. report_out must be non-NULL; it is
 * zeroed before any work and filled only on success. */
struct zcl_result wallet_db_extract_from_node_db(
    const char *node_db_path, const char *wallet_db_path,
    struct wallet_db_extract_report *report_out);

#endif /* ZCL_MODELS_WALLET_DB_EXTRACT_H */
