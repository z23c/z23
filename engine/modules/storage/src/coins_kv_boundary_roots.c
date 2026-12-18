/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bulk range-scan loader and binary-search table for persisted
 * mmb_utxo_root:<height> boundary roots in progress_meta. */
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <limits.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CKV_BR_PREFIX     "mmb_utxo_root:"
#define CKV_BR_PREFIX_LEN (sizeof(CKV_BR_PREFIX) - 1u)
#define CKV_BR_UPPER      "mmb_utxo_root;"

/* ── Per-boundary UTXO root table (keystone reproducibility anchor) ──────
 *
 * Stored under a per-height key "mmb_utxo_root:<height>" as a raw 32-byte
 * blob. progress_meta is the right home: it is the same handle every leaf
 * builder already reaches (progress_store_db()), so catch-up and rebuild can
 * read the boundary root the live connect path stamped without re-folding the
 * historical UTXO set. The blob is the literal coins_kv_commitment output —
 * no integer encoding to drift across hosts. */

static void coins_kv_boundary_root_key(int32_t height, char *buf, size_t cap)
{
    snprintf(buf, cap, CKV_BR_PREFIX "%d", (int)height);
}

bool coins_kv_boundary_root_set(sqlite3 *db, int32_t height,
                                const uint8_t utxo_root[32])
{
    if (!db || !utxo_root || height < 0) return false;
    char key[40];
    coins_kv_boundary_root_key(height, key, sizeof(key));
    return progress_meta_set(db, key, utxo_root, 32);
}

/* In-tx variant: run the INSERT inside the caller's ALREADY-OPEN transaction.
 * The tip_finalize reducer step calls this from inside the stage's batch
 * BEGIN IMMEDIATE + per-step SAVEPOINT, so the own-BEGIN _set above would fail
 * with "cannot start a transaction within a transaction". progress_meta_set_in_tx
 * issues no inner BEGIN/COMMIT, so the boundary root commits atomically with the
 * finalize log row in the same step transaction. */
bool coins_kv_boundary_root_set_in_tx(sqlite3 *db, int32_t height,
                                      const uint8_t utxo_root[32])
{
    if (!db || !utxo_root || height < 0) return false;
    char key[40];
    coins_kv_boundary_root_key(height, key, sizeof(key));
    return progress_meta_set_in_tx(db, key, utxo_root, 32);
}

bool coins_kv_boundary_root_get(sqlite3 *db, int32_t height,
                                uint8_t out_utxo_root[32], bool *found)
{
    if (found) *found = false;
    if (!db || !out_utxo_root || height < 0) return false;
    char key[40];
    coins_kv_boundary_root_key(height, key, sizeof(key));
    uint8_t blob[32] = {0};
    size_t n = 0;
    bool f = false;
    if (!progress_meta_get(db, key, blob, sizeof(blob), &n, &f))
        return false;
    if (f && n == 32) {
        memcpy(out_utxo_root, blob, 32);
        if (found) *found = true;
    }
    return true;
}

void coins_kv_boundary_roots_free(struct coins_kv_boundary_roots *roots)
{
    if (!roots)
        return;
    free(roots->entries);
    roots->entries = NULL;
    roots->count = 0;
}

static bool ckv_br_parse_height(const char *s, int32_t *out)
{
    if (!s || !s[0])
        return false; // raw-return-ok:malformed-height-key
    if (s[0] == '0' && s[1] != '\0')
        return false; // raw-return-ok:leading-zero-key
    int64_t val = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < '0' || *p > '9')
            return false; // raw-return-ok:non-digit-height-key
        val = val * 10 + (int64_t)(*p - '0');
        if (val > (int64_t)INT32_MAX)
            return false; // raw-return-ok:height-key-overflow
    }
    *out = (int32_t)val;
    return true;
}

static int ckv_br_cmp_entry(const void *a, const void *b)
{
    const struct coins_kv_boundary_root_entry *ea = a;
    const struct coins_kv_boundary_root_entry *eb = b;
    if (ea->height < eb->height)
        return -1;
    if (ea->height > eb->height)
        return 1;
    return 0;
}

static bool ckv_br_append(struct coins_kv_boundary_root_entry **arr,
                          size_t *count, size_t *cap,
                          int32_t height, const uint8_t root[32])
{
    if (*count == *cap) {
        size_t next = *cap == 0 ? 64u : (*cap <= SIZE_MAX / 2u ? *cap * 2u : 0u);
        if (next == 0 || next > SIZE_MAX / sizeof(**arr))
            return false; // raw-return-ok:capacity-overflow
        struct coins_kv_boundary_root_entry *grown =
            zcl_realloc(*arr, next * sizeof(**arr), "coins_kv_boundary_roots");
        if (!grown)
            return false; // raw-return-ok:oom
        *arr = grown;
        *cap = next;
    }
    (*arr)[*count].height = height;
    memcpy((*arr)[*count].root, root, 32);
    (*count)++;
    return true;
}

static bool ckv_br_step_row(sqlite3_stmt *stmt,
                            struct coins_kv_boundary_root_entry **arr,
                            size_t *count, size_t *cap)
{
    const unsigned char *k = sqlite3_column_text(stmt, 0);
    int klen = sqlite3_column_bytes(stmt, 0);
    const void *v = sqlite3_column_blob(stmt, 1);
    int vlen = sqlite3_column_bytes(stmt, 1);
    if (!k || klen <= (int)CKV_BR_PREFIX_LEN || !v || vlen != 32)
        return true;
    int32_t height = 0;
    if (!ckv_br_parse_height((const char *)k + CKV_BR_PREFIX_LEN, &height))
        return true;
    return ckv_br_append(arr, count, cap, height, (const uint8_t *)v);
}

bool coins_kv_boundary_roots_load_all(sqlite3 *db,
                                      struct coins_kv_boundary_roots *out)
{
    if (!out)
        return false;
    out->entries = NULL;
    out->count = 0;
    if (!db)
        return false;

    struct coins_kv_boundary_root_entry *arr = NULL;
    size_t count = 0;
    size_t cap = 0;
    bool ok = true;

    progress_store_tx_lock();
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT key, value FROM progress_meta "
        "WHERE key >= ?1 AND key < ?2",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        ok = false;
    } else {
        rc = sqlite3_bind_text(stmt, 1, CKV_BR_PREFIX, -1, SQLITE_STATIC);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_text(stmt, 2, CKV_BR_UPPER, -1, SQLITE_STATIC);
        if (rc != SQLITE_OK) {
            ok = false;
        } else {
            while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) { // raw-sql-ok:kernel-primitive
                if (!ckv_br_step_row(stmt, &arr, &count, &cap)) {
                    ok = false;
                    break;
                }
            }
            if (ok && rc != SQLITE_DONE)
                ok = false;
        }
        sqlite3_finalize(stmt);
    }
    progress_store_tx_unlock();

    if (!ok) {
        free(arr);
        LOG_WARN("coins_kv", "boundary_roots bulk load failed (rc=%d)", rc);
        return false;
    }
    if (count > 1)
        qsort(arr, count, sizeof(*arr), ckv_br_cmp_entry);
    out->entries = arr;
    out->count = count;
    return true;
}

bool coins_kv_boundary_roots_find(const struct coins_kv_boundary_roots *roots,
                                  int32_t height, uint8_t out_utxo_root[32])
{
    if (!roots || !roots->entries || roots->count == 0 || !out_utxo_root ||
        height < 0)
        return false;
    size_t lo = 0;
    size_t hi = roots->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int32_t mh = roots->entries[mid].height;
        if (mh == height) {
            memcpy(out_utxo_root, roots->entries[mid].root, 32);
            return true;
        }
        if (mh < height)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return false;
}
