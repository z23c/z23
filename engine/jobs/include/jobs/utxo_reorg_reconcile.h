/* purpose: Persist and consume displaced-chain reconciliation work. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZCL_JOBS_UTXO_REORG_RECONCILE_H
#define ZCL_JOBS_UTXO_REORG_RECONCILE_H
#include <stdbool.h>
#include <stdint.h>
#include <sqlite3.h>

struct utxo_reorg_record {
    int32_t fork_height, first_height, last_height;
    uint8_t first_hash[32], last_hash[32];
};
typedef bool (*utxo_reorg_reconcile_fn)(const struct utxo_reorg_record *,
                                        void *, bool relay);
void utxo_reorg_reconcile_bind(utxo_reorg_reconcile_fn fn, void *ctx);
bool utxo_reorg_reconcile_is_bound(void);
bool utxo_reorg_record_write(sqlite3 *db, const struct utxo_reorg_record *r);
bool utxo_reorg_record_pending(sqlite3 *db, bool *pending);
bool utxo_reorg_reconcile_blocks_finalize(sqlite3 *db);
/* Restore callers can already hold cs_main: refuse rather than wait for the
 * progress lock, and otherwise consult the same pending predicate. */
bool utxo_reorg_reconcile_blocks_restore(sqlite3 *db);
bool utxo_reorg_reconcile_consume(sqlite3 *db, bool relay);
#endif
