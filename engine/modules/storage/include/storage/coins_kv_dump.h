/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded, deterministically sorted UTXO set dump over coins_kv
 * for cross-node parity diffing by height range, display txid prefix, and
 * keyset cursor pagination. */
#ifndef STORAGE_COINS_KV_DUMP_H
#define STORAGE_COINS_KV_DUMP_H

#include "util/result.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct sqlite3;

#define COINS_KV_DUMP_DEFAULT_LIMIT 1000u
#define COINS_KV_DUMP_MAX_LIMIT     10000u

/* Optional filter and keyset pagination cursor for coins_kv_dump_utxos().
 * Results are ordered by the durable PRIMARY KEY (txid, vout) ascending. */
struct coins_kv_dump_filter {
    bool has_min_height;
    int32_t min_height;         /* inclusive when has_min_height */
    bool has_max_height;
    int32_t max_height;         /* inclusive when has_max_height */
    const char *txid_prefix;    /* optional 1..64 hex display txid prefix */
    bool has_after;             /* strictly after (after_txid, after_vout) */
    uint8_t after_txid[32];     /* internal byte order */
    uint32_t after_vout;
    uint32_t limit;             /* 0 -> DEFAULT_LIMIT; clamped to MAX_LIMIT */
};

struct coins_kv_dump_entry {
    uint8_t txid[32];           /* internal byte order */
    uint32_t vout;
    int64_t value;              /* exact zatoshi */
    int32_t height;
    bool is_coinbase;
    uint8_t *script;            /* heap copy owned by page; NULL when len == 0 */
    size_t script_len;
};

struct coins_kv_dump_page {
    struct coins_kv_dump_entry *entries; /* owned by caller; free via coins_kv_dump_page_free */
    size_t count;
    bool truncated;
    uint8_t last_txid[32];      /* valid iff count > 0 */
    uint32_t last_vout;         /* valid iff count > 0 */
};

/* Non-blocking pinned WAL view over progress_store (coins.db).
 * When the in-RAM overlay is inactive and an independent WAL reader can be
 * opened, owns a dedicated query_only SQLite handle in a deferred BEGIN
 * transaction so long scans (e.g. getstatefingerprint, dumputxoset) never
 * hold progress_store_tx_lock(). Falls back to locking progress_store_db()
 * when the in-RAM overlay is active or no reader path exists (e.g. tests). */
struct coins_kv_wal_view {
    struct sqlite3 *db;
    bool owned;
};

bool coins_kv_wal_view_open(struct coins_kv_wal_view *out);
void coins_kv_wal_view_close(struct coins_kv_wal_view *view);

/* Query live UTXOs from `coins` in deterministic PRIMARY KEY (txid, vout)
 * order. Refuses NULL args, invalid height ranges, or non-hex txid_prefix. */
struct zcl_result coins_kv_dump_utxos(struct sqlite3 *db,
                                      const struct coins_kv_dump_filter *filter,
                                      struct coins_kv_dump_page *out);

void coins_kv_dump_page_free(struct coins_kv_dump_page *page);

#endif /* STORAGE_COINS_KV_DUMP_H */
