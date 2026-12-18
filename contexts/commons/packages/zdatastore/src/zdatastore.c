/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zdatastore implementation: bounded, caller-owned, zero-heap game
 * persistence. Strict zero-on-failure: validate, then mutate. C23.
 */
#include "zdatastore/zdatastore.h"

#include <string.h>

#define ZDS_FNV_BASIS UINT64_C(0xcbf29ce484222325)
#define ZDS_FNV_PRIME UINT64_C(0x100000001b3)

uint64_t zds_fnv1a64(const void *data, uint32_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = ZDS_FNV_BASIS;
    for (uint32_t i = 0; p != NULL && i < len; ++i)
        h = (h ^ p[i]) * ZDS_FNV_PRIME;
    return h;
}

static int zds_text_ok(const char *s, uint32_t cap)
{
    return s != NULL && s[0] != '\0' && strlen(s) < (size_t)cap;
}

static void zds_text_set(char *dst, const char *src)
{
    memmove(dst, src, strlen(src) + 1u);
}

static long zds_find_entry(const zds_store *s, const char *key)
{
    for (uint32_t i = 0; i < ZDS_STORE_MAX; ++i)
        if (s->entries[i].used && strcmp(s->entries[i].key, key) == 0)
            return (long)i;
    return -1;
}

static long zds_free_entry(const zds_store *s)
{
    for (uint32_t i = 0; i < ZDS_STORE_MAX; ++i)
        if (!s->entries[i].used)
            return (long)i;
    return -1;
}

static long zds_find_lease(const zds_store *s, const char *key)
{
    for (uint32_t i = 0; i < ZDS_LEASE_MAX; ++i)
        if (s->leases[i].used && strcmp(s->leases[i].key, key) == 0)
            return (long)i;
    return -1;
}

static long zds_free_lease(const zds_store *s)
{
    for (uint32_t i = 0; i < ZDS_LEASE_MAX; ++i)
        if (!s->leases[i].used || s->leases[i].expires_tick <= s->now_tick)
            return (long)i;
    return -1;
}

/* 1 when a live lease for key exists and owner is not its holder. */
static int zds_lease_blocks(const zds_store *s, const char *key,
                            const char *owner)
{
    long i = zds_find_lease(s, key);
    if (i < 0)
        return 0;
    if (s->leases[i].expires_tick <= s->now_tick)
        return 0;
    if (owner == NULL)
        return 1;
    return strcmp(s->leases[i].owner, owner) != 0;
}

int zds_store_init(zds_store *store, uint32_t schema_version)
{
    if (store == NULL || schema_version == 0u)
        return ZDS_ERR_ARGS;
    memset(store, 0, sizeof *store);
    store->schema_version = schema_version;
    return ZDS_OK;
}

uint32_t zds_store_schema(const zds_store *store)
{
    return (store == NULL) ? 0u : store->schema_version;
}

int zds_advance_tick(zds_store *store, uint64_t now_tick)
{
    if (store == NULL)
        return ZDS_ERR_ARGS;
    if (now_tick < store->now_tick)
        return ZDS_ERR_TICK;
    store->now_tick = now_tick;
    return ZDS_OK;
}

int zds_get(const zds_store *s, const char *key, uint8_t *out, uint32_t cap,
            uint32_t *out_len, uint64_t *out_version, uint32_t *out_schema)
{
    long i;
    if (s == NULL || !zds_text_ok(key, ZDS_KEY_MAX) || out == NULL ||
        out_len == NULL || out_version == NULL || out_schema == NULL)
        return ZDS_ERR_ARGS;
    i = zds_find_entry(s, key);
    if (i < 0)
        return ZDS_ERR_MISSING;
    if (s->entries[i].len > cap)
        return ZDS_ERR_BOUNDS;
    memmove(out, s->entries[i].value, s->entries[i].len);
    *out_len = s->entries[i].len;
    *out_version = s->entries[i].version;
    *out_schema = s->entries[i].schema;
    return ZDS_OK;
}

int zds_put_cas(zds_store *s, const char *key, const void *value,
                uint32_t len, uint64_t expected_version, const char *owner)
{
    long i;
    zds_entry entry = {0};
    if (s == NULL || !zds_text_ok(key, ZDS_KEY_MAX) || value == NULL ||
        len == 0u || len > ZDS_VALUE_MAX)
        return ZDS_ERR_ARGS;
    if (expected_version == 0u) {
        if (zds_find_entry(s, key) >= 0)
            return ZDS_ERR_CAS;
        i = zds_free_entry(s);
        if (i < 0)
            return ZDS_ERR_FULL;
        expected_version = s->retired_version;
    } else {
        i = zds_find_entry(s, key);
        if (i < 0)
            return ZDS_ERR_MISSING;
        if (s->entries[i].version != expected_version)
            return ZDS_ERR_CAS;
    }
    if (expected_version == UINT64_MAX)
        return ZDS_ERR_BOUNDS;
    if (zds_lease_blocks(s, key, owner))
        return ZDS_ERR_LOCKED;
    zds_text_set(entry.key, key);
    memcpy(entry.value, value, len);
    entry.len = len;
    entry.version = expected_version + 1u;
    entry.schema = s->schema_version;
    entry.used = 1u;
    s->entries[i] = entry;
    return ZDS_OK;
}

int zds_delete_cas(zds_store *s, const char *key, uint64_t expected_version,
                   const char *owner)
{
    long i;
    if (s == NULL || !zds_text_ok(key, ZDS_KEY_MAX))
        return ZDS_ERR_ARGS;
    i = zds_find_entry(s, key);
    if (i < 0)
        return ZDS_ERR_MISSING;
    if (s->entries[i].version != expected_version)
        return ZDS_ERR_CAS;
    if (zds_lease_blocks(s, key, owner))
        return ZDS_ERR_LOCKED;
    if (expected_version > s->retired_version)
        s->retired_version = expected_version;
    memset(&s->entries[i], 0, sizeof s->entries[i]);
    return ZDS_OK;
}

int zds_acquire_lease(zds_store *s, const char *key, const char *owner,
                      uint64_t ttl_ticks)
{
    long i;
    if (s == NULL || !zds_text_ok(key, ZDS_KEY_MAX) ||
        !zds_text_ok(owner, ZDS_OWNER_MAX) || ttl_ticks == 0u)
        return ZDS_ERR_ARGS;
    if (ttl_ticks > UINT64_MAX - s->now_tick)
        return ZDS_ERR_TICK;
    i = zds_find_lease(s, key);
    if (i >= 0 && s->leases[i].expires_tick > s->now_tick) {
        if (strcmp(s->leases[i].owner, owner) != 0)
            return ZDS_ERR_LOCKED;
    } else if (i < 0) {
        i = zds_free_lease(s);
        if (i < 0)
            return ZDS_ERR_FULL;
    }
    zds_lease lease = {.expires_tick = s->now_tick + ttl_ticks, .used = 1u};
    zds_text_set(lease.owner, owner);
    zds_text_set(lease.key, key);
    s->leases[i] = lease;
    return ZDS_OK;
}

int zds_release_lease(zds_store *s, const char *key, const char *owner)
{
    long i;
    if (s == NULL || !zds_text_ok(key, ZDS_KEY_MAX) ||
        !zds_text_ok(owner, ZDS_OWNER_MAX))
        return ZDS_ERR_ARGS;
    i = zds_find_lease(s, key);
    if (i < 0)
        return ZDS_ERR_MISSING;
    if (s->leases[i].expires_tick <= s->now_tick)
        return ZDS_ERR_MISSING;
    if (strcmp(s->leases[i].owner, owner) != 0)
        return ZDS_ERR_LOCKED;
    memset(&s->leases[i], 0, sizeof s->leases[i]);
    return ZDS_OK;
}

/* --- Ordered leaderboard --- */

int zds_board_init(zds_board *board)
{
    if (board == NULL)
        return ZDS_ERR_ARGS;
    memset(board, 0, sizeof *board);
    return ZDS_OK;
}

int zds_board_upsert(zds_board *board, const char *player, long long score)
{
    long slot = -1;
    if (board == NULL || board->count > ZDS_BOARD_MAX ||
        !zds_text_ok(player, ZDS_PLAYER_MAX))
        return ZDS_ERR_ARGS;
    for (uint32_t i = 0; i < board->count; ++i)
        if (strcmp(board->rows[i].player, player) == 0) {
            slot = (long)i;
            break;
        }
    if (slot < 0) {
        if (board->count >= ZDS_BOARD_MAX)
            return ZDS_ERR_FULL;
        slot = (long)board->count;
        board->count = board->count + 1u;
    }
    zds_text_set(board->rows[slot].player, player);
    board->rows[slot].score = score;
    return ZDS_OK;
}

/* Strict output order: score primary, player id ascending on ties. */
static int zds_row_precedes(const zds_board_row *a, const zds_board_row *b,
                            int descending)
{
    if (a->score != b->score)
        return descending ? (a->score > b->score) : (a->score < b->score);
    return strcmp(a->player, b->player) < 0;
}

int zds_board_top_k(const zds_board *board, int descending,
                    zds_board_row *out, uint32_t k, uint32_t *out_n)
{
    zds_board_row tmp[ZDS_BOARD_MAX];
    uint32_t n;
    if (board == NULL || board->count > ZDS_BOARD_MAX ||
        out == NULL || out_n == NULL || k > ZDS_BOARD_MAX)
        return ZDS_ERR_ARGS;
    memcpy(tmp, board->rows, sizeof board->rows);
    n = board->count;
    for (uint32_t i = 1u; i < n; ++i) {
        zds_board_row cur = tmp[i];
        uint32_t j = i;
        while (j > 0u && zds_row_precedes(&cur, &tmp[j - 1u], descending)) {
            tmp[j] = tmp[j - 1u];
            --j;
        }
        if (j != i)
            tmp[j] = cur;
    }
    if (k < n)
        n = k;
    memcpy(out, tmp, (size_t)n * sizeof tmp[0]);
    *out_n = n;
    return ZDS_OK;
}

/* --- Ephemeral TTL memory ring --- */

int zds_mem_init(zds_mem *ring)
{
    if (ring == NULL)
        return ZDS_ERR_ARGS;
    memset(ring, 0, sizeof *ring);
    return ZDS_OK;
}

/* Single deterministic scan: key hit, first free slot, first expired
 * slot, and the earliest-expiry eviction slot (lowest index on ties),
 * probed from the FNV-1a-64 home slot around the ring. */
static void zds_mem_scan(const zds_mem *r, const char *key, uint64_t now,
                         long *hit, long *free_i, long *expired_i,
                         long *evict_i)
{
    uint32_t home =
        (uint32_t)(zds_fnv1a64(key, (uint32_t)strlen(key)) % ZDS_MEM_MAX);
    *hit = -1;
    *free_i = -1;
    *expired_i = -1;
    *evict_i = 0;
    for (uint32_t off = 0; off < ZDS_MEM_MAX; ++off) {
        uint32_t idx = (home + off) % ZDS_MEM_MAX;
        const zds_mem_slot *sl = &r->slots[idx];
        if (sl->used && strcmp(sl->key, key) == 0) {
            *hit = (long)idx;
            return;
        }
        if (!sl->used && *free_i < 0)
            *free_i = (long)idx;
        if (sl->used && sl->expires_tick <= now && *expired_i < 0)
            *expired_i = (long)idx;
        uint64_t earliest = r->slots[*evict_i].expires_tick;
        if (sl->expires_tick < earliest ||
            (sl->expires_tick == earliest && (long)idx < *evict_i))
            *evict_i = (long)idx;
    }
}

int zds_mem_set(zds_mem *r, const char *key, const void *value, uint32_t len,
                uint64_t now_tick, uint64_t ttl_ticks)
{
    long hit, free_i, expired_i, evict_i, slot;
    if (r == NULL || !zds_text_ok(key, ZDS_KEY_MAX) || value == NULL ||
        len == 0u || len > ZDS_MEM_VALUE_MAX || ttl_ticks == 0u)
        return ZDS_ERR_ARGS;
    if (now_tick < r->now_tick || ttl_ticks > UINT64_MAX - now_tick)
        return ZDS_ERR_TICK;
    zds_mem_scan(r, key, now_tick, &hit, &free_i, &expired_i, &evict_i);
    slot = (hit >= 0)   ? hit : (free_i >= 0) ? free_i
           : (expired_i >= 0) ? expired_i : evict_i;
    zds_mem_slot item = {.len = len, .expires_tick = now_tick + ttl_ticks,
                         .used = 1u};
    zds_text_set(item.key, key);
    memcpy(item.value, value, len);
    r->slots[slot] = item;
    r->now_tick = now_tick;
    return ZDS_OK;
}

int zds_mem_get(const zds_mem *r, const char *key, uint8_t *out, uint32_t cap,
                uint32_t *out_len, uint64_t now_tick)
{
    uint32_t home;
    if (r == NULL || !zds_text_ok(key, ZDS_KEY_MAX) || out == NULL ||
        out_len == NULL)
        return ZDS_ERR_ARGS;
    if (now_tick < r->now_tick)
        return ZDS_ERR_TICK;
    home = (uint32_t)(zds_fnv1a64(key, (uint32_t)strlen(key)) % ZDS_MEM_MAX);
    for (uint32_t off = 0; off < ZDS_MEM_MAX; ++off) {
        uint32_t idx = (home + off) % ZDS_MEM_MAX;
        const zds_mem_slot *sl = &r->slots[idx];
        if (!sl->used || strcmp(sl->key, key) != 0)
            continue;
        if (sl->expires_tick <= now_tick)
            return ZDS_ERR_MISSING;
        if (sl->len > cap)
            return ZDS_ERR_BOUNDS;
        memmove(out, sl->value, sl->len);
        *out_len = sl->len;
        return ZDS_OK;
    }
    return ZDS_ERR_MISSING;
}

int zds_mem_expire(zds_mem *r, uint64_t now_tick, uint32_t *out_expired)
{
    uint32_t n = 0u;
    if (r == NULL || out_expired == NULL)
        return ZDS_ERR_ARGS;
    if (now_tick < r->now_tick)
        return ZDS_ERR_TICK;
    r->now_tick = now_tick;
    for (uint32_t i = 0; i < ZDS_MEM_MAX; ++i)
        if (r->slots[i].used && r->slots[i].expires_tick <= now_tick) {
            memset(&r->slots[i], 0, sizeof r->slots[i]);
            n = n + 1u;
        }
    *out_expired = n;
    return ZDS_OK;
}
