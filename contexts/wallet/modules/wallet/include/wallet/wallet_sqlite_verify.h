/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Read-only parity verifier and opt-in separate-wallet resolver --
 * slice 2 of the physical wallet.db / node.db separation. Slice 1
 * (wallet_sqlite_db / wallet_sqlite_extract) built the standalone file
 * and the non-destructive extractor; this layer proves a wallet.db
 * against the node.db it came from WITHOUT writing a byte to either
 * file, and resolves the strictly opt-in -walletdb=separate boot mode.
 *
 * Verification contract, all fail-closed:
 *   - BOTH node.db and wallet.db are opened strictly read-only
 *     (SQLITE_OPEN_READONLY); the verifier never writes a byte, never
 *     creates a file, and never recovers a hot WAL.
 *   - PRAGMA integrity_check on wallet.db must answer "ok".
 *   - Every wallet table present in node.db must exist in wallet.db
 *     with the SAME column list, the SAME row count and the SAME
 *     deterministic SHA3-256 content digest (wallet_sqlite_digest);
 *     wallet-scoped node_state keys (wallet_%) must match the same
 *     way. Hashing logic is reused, never duplicated.
 *   - wallet.db must hold ONLY wallet-room objects: tables from the
 *     catalog of wallet_db_sqlite_tables(), node_state and the exact
 *     SQLite internal tables (sqlite_sequence, sqlite_stat1..4); any
 *     other table -- a chain/block/UTXO/explorer or planted one -- any
 *     view and any trigger is a violation (indexes are derived data,
 *     bound to their tables by integrity_check).
 *   - report_out is zeroed first and filled ONLY on exact parity; any
 *     mismatch (missing row, tampered value, extra row, drifted
 *     schema, corrupt file, missing file) returns a descriptive error
 *     naming the table or cause and leaves it zeroed.
 *
 * The report digest uses the extractor's framing, so a wallet.db that
 * was just extracted verifies to the SAME digest the extraction
 * reported (the slice-2 tests pin this equivalence).
 *
 * The resolver (wallet_db_separate_prepare) is the custody-safe first
 * use of a separate wallet: never overwrites an existing wallet.db,
 * never re-extracts, extracts only when node.db exists and wallet.db
 * does not, always re-verifies the extraction before opening it, and
 * leaves node.db 100% untouched on every path, including failures. */

#ifndef ZCL_MODELS_WALLET_DB_VERIFY_H
#define ZCL_MODELS_WALLET_DB_VERIFY_H

#include <stdbool.h>
#include <stddef.h>

#include "base/result.h"
#include "wallet/wallet_sqlite_db.h"
#include "wallet/wallet_sqlite_extract.h"

/* Physical wallet storage placement. The default is SHARED: wallet
 * tables live inside node.db exactly as before, and default node boot
 * is byte-for-byte unchanged. SEPARATE is the strict opt-in
 * (-walletdb=separate): the standalone custody-hardened wallet.db. */
enum wallet_db_mode {
    WALLET_DB_MODE_SHARED = 0,
    WALLET_DB_MODE_SEPARATE = 1,
};

/* Parse one -walletdb value. NULL or empty defaults to
 * WALLET_DB_MODE_SHARED (the never-changed default boot). Accepts
 * exactly "shared" and "separate"; anything else is an error and
 * leaves *out untouched. */
struct zcl_result wallet_db_mode_parse(const char *val,
                                       enum wallet_db_mode *out);

/* Verify a standalone wallet.db against the node.db it must mirror.
 * See the header comment for the fail-closed contract. report_out must
 * be non-NULL; it is zeroed before any work and filled only on exact
 * parity. */
struct zcl_result wallet_db_verify_against_node_db(
    const char *node_db_path, const char *wallet_db_path,
    struct wallet_db_extract_report *report_out);

/* Resolve the wallet database for a -walletdb=separate datadir.
 *
 *   wallet.db exists        -> open it (create_if_missing=false);
 *                              never overwritten, never re-extracted;
 *                              *extracted_out = false.
 *   wallet.db absent,
 *   node.db exists          -> wallet_db_extract_from_node_db (node.db
 *                              read-only), then verify the result with
 *                              wallet_db_verify_against_node_db and
 *                              require the identical SHA3-256 digest,
 *                              then open it; *extracted_out = true.
 *   neither exists          -> create a fresh wallet.db (0600, custody
 *                              pragmas, wallet schema);
 *                              *extracted_out = false.
 *
 *   - On any error the wallet_db is left closed and zeroed, report_out
 * zeroed, *extracted_out false, and node.db untouched -- and a
 * wallet.db this call just extracted but could not verify is removed,
 * so no unverified file is ever left for a later call to open as
 * "existing". report_out may be NULL when the extraction report is not
 * wanted. */
struct zcl_result wallet_db_separate_prepare(
    const char *datadir, struct wallet_db_sqlite *wdb_out,
    struct wallet_db_extract_report *report_out, bool *extracted_out);

#endif /* ZCL_MODELS_WALLET_DB_VERIFY_H */
