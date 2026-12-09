/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Private broadcast of this wallet's own sends. See
 * services/wallet_private_relay.h for the contract and its limits. */

#include "services/wallet_private_relay.h"

#include "chain/chainparams.h"
#include "coins/coins_view.h"
#include "core/serialize.h"
#include "crypto/random_secret.h"
#include "models/wallet_tx.h"
#include "net/connman.h"
#include "net/net.h"
#include "net/netaddr.h"
#include "net/tor_integration.h"
#include "platform/clock.h"
#include "util/authority_receipt.h"
#include "platform/directory_transaction.h"
#include "platform/positioned_file.h"
#include "primitives/transaction.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/accept_to_mempool.h"
#include "validation/contextual_check_tx.h"
#include "validation/main_state.h"
#include "wallet/wallet.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#define WPR_PENDING_FILE "wallet_private_relay.pending"
#define WPR_PENDING_HEADER "# wallet_private_relay v1\n"

enum wpr_push_result {
    WPR_PUSH_OK,
    WPR_PUSH_NO_ROUTE,
    WPR_PUSH_NO_TX,
    WPR_PUSH_QUEUE_FAILED,
};

static int64_t wpr_default_now_ms(void)
{
    int64_t now = clock_now_monotonic_ns();
    return now < 0 ? -1 : now / 1000000;
}

static bool wpr_default_random(uint8_t *out, size_t n)
{
    return zcl_random_secret_bytes(out, n, "wallet_private_relay");
}

const char *wpr_state_name(enum wpr_state state)
{
    switch (state) {
    case WPR_WAITING_FOR_ROUTE: return "waiting_for_route";
    case WPR_EXPIRED: return "expired";
    case WPR_PREPARED:          return "preparing";
    /* The public relay sent it to every peer. Status readers treat `sent`
     * as no longer waiting to go out; next_step says how it was sent. */
    case WPR_PUBLIC:            return "sent";
    case WPR_SCHEDULED:         return "scheduled";
    case WPR_SENT:              return "sent";
    case WPR_SEEN:              return "seen";
    }
    return "unknown";
}

const char *wpr_mode_name(enum wpr_mode mode)
{
    return mode == WPR_MODE_PRIVATE ? "private" : "public";
}

/* The portable mutex wrappers return void. A broken mutex leaves no safe
 * way to continue wallet processing or to claim a state change succeeded. */
static void wpr_sync_check(int rc)
{
    if (rc != 0) {
        LOG_ERROR("wallet_private_relay", "relay synchronization failed");
        abort();
    }
}

static void wpr_lock(zcl_mutex_t *lock)
{
#ifdef _WIN32
    zcl_mutex_lock(lock);
#else
    wpr_sync_check(pthread_mutex_lock(lock));
#endif
}

static void wpr_unlock(zcl_mutex_t *lock)
{
#ifdef _WIN32
    zcl_mutex_unlock(lock);
#else
    wpr_sync_check(pthread_mutex_unlock(lock));
#endif
}

static void wpr_lock_init(zcl_mutex_t *lock)
{
#ifdef _WIN32
    zcl_mutex_init(lock);
#else
    pthread_mutexattr_t attr;
    wpr_sync_check(pthread_mutexattr_init(&attr));
    wpr_sync_check(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE));
    wpr_sync_check(pthread_mutex_init(lock, &attr));
    wpr_sync_check(pthread_mutexattr_destroy(&attr));
#endif
}

void wpr_init(struct wpr *r)
{
    memset(r, 0, sizeof(*r));
    wpr_lock_init(&r->lock);
    r->env.datadir = r->datadir;
    tx_mempool_init(&r->pool, 0);
    if (!r->pool.entries || !r->pool.next_tx || !r->pool.deltas) {
        LOG_ERROR("wallet_private_relay", "private pool initialization failed");
        abort();
    }
    r->mode = WPR_MODE_PUBLIC;
    r->now_ms = wpr_default_now_ms;
    r->random_bytes = wpr_default_random;
}

void wpr_free(struct wpr *r)
{
    tx_mempool_free(&r->pool);
#ifdef _WIN32
    zcl_mutex_destroy(&r->lock);
#else
    wpr_sync_check(pthread_mutex_destroy(&r->lock));
#endif
}

static struct wpr g_wpr;
static pthread_once_t g_wpr_once = PTHREAD_ONCE_INIT;

static void wpr_global_init(void)
{
    wpr_init(&g_wpr);
}

struct wpr *wpr_global(void)
{
    wpr_sync_check(pthread_once(&g_wpr_once, wpr_global_init));
    return &g_wpr;
}

void wpr_configure(struct wpr *r, enum wpr_mode mode,
                   const struct wpr_env *env)
{
    wpr_lock(&r->lock);
    r->mode = mode;
    if (env) {
        char path[sizeof(r->datadir)];
        int n = snprintf(path, sizeof(path), "%s", env->datadir ? env->datadir : "");
        bool blocked = n > 0 && (size_t)n < sizeof(path) &&
                       !r->env.datadir && strcmp(path, r->datadir) == 0;
        r->env = *env;
        if (n < 0 || (size_t)n >= sizeof(path)) {
            r->datadir[0] = '\0';
            r->env.datadir = NULL;
            LOG_WARN("wallet_private_relay", "pending directory configuration invalid");
        } else {
            /* A same-directory reconfiguration must retain a resume refusal. */
            memcpy(r->datadir, path, (size_t)n + 1);
            r->env.datadir = blocked ? NULL : r->datadir;
        }
        r->pool.min_relay_fee = r->env.min_relay_fee;
    }
    wpr_unlock(&r->lock);
}

enum wpr_mode wpr_get_mode(struct wpr *r)
{
    wpr_lock(&r->lock);
    enum wpr_mode m = r->mode;
    wpr_unlock(&r->lock);
    return m;
}

static struct wpr_env wpr_env_snapshot(struct wpr *r)
{
    wpr_lock(&r->lock);
    struct wpr_env env = r->env;
    wpr_unlock(&r->lock);
    return env;
}

struct tx_mempool *wpr_pool(struct wpr *r)
{
    return &r->pool;
}

/* ── peers ──────────────────────────────────────────────────────────── */

bool wpr_peer_eligible(const struct p2p_node *n)
{
    return n && n->id >= 0 && !tor_integration_service_violated() && !n->inbound &&
           net_addr_is_tor(&n->addr.svc.addr) &&
           n->state >= PEER_HANDSHAKE_COMPLETE && !n->disconnect &&
           n->relay_txes;
}

size_t wpr_count_eligible_peers(struct connman *cm)
{
    if (!cm)
        return 0;
    size_t count = 0;
    wpr_lock(&cm->manager.cs_nodes);
    for (size_t i = 0; i < cm->manager.num_nodes; i++)
        if (wpr_peer_eligible(cm->manager.nodes[i]))
            count++;
    wpr_unlock(&cm->manager.cs_nodes);
    return count;
}

/* ── persistence ────────────────────────────────────────────────────── */

static bool wpr_txid_equal(const struct uint256 *a, const struct uint256 *b)
{
    volatile unsigned diff = 0;
    for (size_t i = 0; i < sizeof(a->data); ++i)
        diff = diff | (unsigned)(a->data[i] ^ b->data[i]);
    return diff == 0;
}

/* Caller holds r->lock. A resume refusal disables writes even with a path. */
static bool wpr_persistence_ready(const struct wpr *r)
{
    return r->env.datadir && r->datadir[0];
}

/* Caller holds r->lock. Records every transaction not yet seen back. */
static bool wpr_persist_locked(struct wpr *r)
{
    if (!wpr_persistence_ready(r))
        return false; // raw-return-ok:caller_handles_unavailable_storage
    char buf[sizeof(WPR_PENDING_HEADER) + WPR_MAX_ENTRIES * 66];
    size_t len = 0;
    memcpy(buf, WPR_PENDING_HEADER, sizeof(WPR_PENDING_HEADER) - 1);
    len = sizeof(WPR_PENDING_HEADER) - 1;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; i++) {
        const struct wpr_entry *e = &r->entries[i];
        if (!e->used || e->state == WPR_SEEN)
            continue;
        if (e->state == WPR_EXPIRED)
            buf[len++] = 'x';
        else if (e->state == WPR_PUBLIC)
            buf[len++] = 'p';
        else if (e->handed)
            buf[len++] = 'a';
        uint256_get_hex(&e->txid, buf + len);
        len += 64;
        buf[len++] = '\n';
    }
    if (!authority_receipt_write_atomic(r->datadir, WPR_PENDING_FILE,
                                        (const uint8_t *)buf, len, NULL, 0)) {
        LOG_WARN("wallet_private_relay", "pending set write failed");
        return false;
    }
    r->persist_dirty = false;
    return true;
}

static bool wpr_hex_line_valid(const char *s)
{
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex)
            return false;
    }
    return true;
}

static struct platform_positioned_file_snapshot wpr_pending_file_identity_snapshot(
    const struct platform_directory_child_info *info)
{
    return (struct platform_positioned_file_snapshot) {
        .size = info->size, .volume = info->volume,
        .file_low = info->file_low, .file_high = info->file_high,
        .modified_seconds = info->modified_seconds,
        .modified_nanoseconds = info->modified_nanoseconds,
        .changed_seconds = info->changed_seconds,
        .changed_nanoseconds = info->changed_nanoseconds,
    };
}

static bool wpr_pending_same_file(const struct platform_directory_child_info *a,
                                  const struct platform_directory_child_info *b)
{
    struct platform_positioned_file_snapshot left = wpr_pending_file_identity_snapshot(a);
    struct platform_positioned_file_snapshot right = wpr_pending_file_identity_snapshot(b);
    return platform_positioned_file_snapshot_equal(&left, &right);
}

/* Read only the retained, permission-checked child. The requested size was
 * bounded by the pending-table capacity before reaching this read. */
static bool wpr_pending_read_bytes(const struct platform_directory_child *file,
                                   char *buf, size_t size)
{
#ifdef _WIN32
    OVERLAPPED offset = {0};
    DWORD got = 0;
    return ReadFile((HANDLE)file->native, buf, (DWORD)size, &got, &offset) &&
           (size_t)got == size;
#else
    ssize_t got;
    do {
        got = pread((int)file->native, buf, size, 0);
    } while (got < 0 && errno == EINTR);
    return got >= 0 && (size_t)got == size;
#endif
}

static enum wpr_pending_read_status wpr_pending_read_file(const char *datadir,
    char *buf, size_t cap, size_t *length)
{
    struct platform_directory_transaction dir;
    platform_directory_transaction_init(&dir);
    if (!platform_directory_transaction_open(&dir, datadir)) return WPR_PENDING_IO_ERROR;
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    enum platform_directory_result opened = platform_directory_child_open_result(
        &dir, WPR_PENDING_FILE, false, false, &file, NULL);
    if (opened != PLATFORM_DIRECTORY_OK) {
        platform_directory_transaction_close(&dir);
        return opened == PLATFORM_DIRECTORY_MISSING ? WPR_PENDING_ABSENT : WPR_PENDING_IO_ERROR;
    }
    struct platform_directory_child_info before, after;
    bool ok = platform_directory_child_info(&file, &before) && before.current_user_only;
    enum wpr_pending_read_status status = WPR_PENDING_IO_ERROR;
    if (ok && before.size > cap) status = WPR_PENDING_OVERFLOW;
    else if (ok && wpr_pending_read_bytes(&file, buf, (size_t)before.size) &&
             platform_directory_child_info(&file, &after) && wpr_pending_same_file(&before, &after)) {
        *length = (size_t)before.size;
        status = WPR_PENDING_OK;
    }
    platform_directory_child_close(&file);
    platform_directory_transaction_close(&dir);
    return status;
}

/* One line: 64 hex digits, optionally after one mark: 'x' expired, 'a'
 * handed to an onion peer, 'p' a public send recorded only for expiry. */
static enum wpr_pending_read_status wpr_pending_parse_line(char *line, size_t len,
    struct wpr_pending_record *out)
{
    char mark = len == 65 ? line[0] : '\0';
    bool marked = mark == 'x' || mark == 'a' || mark == 'p';
    const char *id = marked ? line + 1 : line;
    if ((len != 64 && !marked) || !wpr_hex_line_valid(id))
        return WPR_PENDING_MALFORMED;
    char hex[65]; memcpy(hex, id, 64); hex[64] = '\0';
    uint256_set_hex(&out->txid, hex);
    out->expired = mark == 'x';
    out->handed = mark == 'a';
    out->public_relay = mark == 'p';
    return WPR_PENDING_OK;
}

static enum wpr_pending_read_status wpr_pending_parse(char *buf, size_t len,
    struct wpr_pending_record *out, size_t cap, size_t *count)
{
    const size_t header = sizeof(WPR_PENDING_HEADER) - 1;
    if (len < header || memcmp(buf, WPR_PENDING_HEADER, header) != 0 ||
        memchr(buf, '\0', len)) return WPR_PENDING_MALFORMED;
    size_t n = 0, offset = header;
    while (offset < len) {
        char *newline = memchr(buf + offset, '\n', len - offset);
        if (!newline) return WPR_PENDING_MALFORMED;
        if (n >= cap) return WPR_PENDING_OVERFLOW;
        size_t line_len = (size_t)(newline - (buf + offset));
        enum wpr_pending_read_status s = wpr_pending_parse_line(buf + offset, line_len, &out[n]);
        if (s != WPR_PENDING_OK) return s;
        for (size_t i = 0; i < n; ++i)
            if (wpr_txid_equal(&out[i].txid, &out[n].txid)) return WPR_PENDING_MALFORMED;
        ++n;
        offset += line_len + 1;
    }
    *count = n;
    return WPR_PENDING_OK;
}

static enum wpr_pending_read_status wpr_pending_snapshot_locked(struct wpr *r,
    struct wpr_pending_record *out, size_t cap, size_t *count)
{
    char buf[sizeof(WPR_PENDING_HEADER) + WPR_MAX_ENTRIES * 66];
    size_t len = 0;
    if (!r->datadir[0])
        return r->env.datadir ? WPR_PENDING_ABSENT : WPR_PENDING_IO_ERROR;
    enum wpr_pending_read_status status =
        wpr_pending_read_file(r->datadir, buf, sizeof(buf), &len);
    return status == WPR_PENDING_OK ? wpr_pending_parse(buf, len, out, cap, count) : status;
}

enum wpr_pending_read_status wpr_pending_snapshot(struct wpr *r,
    struct wpr_pending_record *out, size_t cap, size_t *count)
{
    if (count) *count = 0;
    if (!r || !count || (!out && cap)) return WPR_PENDING_IO_ERROR;
    wpr_lock(&r->lock);
    enum wpr_pending_read_status status = wpr_pending_snapshot_locked(r, out, cap, count);
    wpr_unlock(&r->lock);
    return status;
}

static bool wpr_pending_memory_matches(const struct wpr *r,
    const struct wpr_pending_record *rows, size_t count)
{
    if (r->persist_dirty || !r->env.datadir) return false;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; ++i) {
        const struct wpr_entry *entry = &r->entries[i];
        if (!entry->used || entry->state == WPR_SEEN) continue;
        bool found = false;
        for (size_t j = 0; j < count; ++j) {
            if (!wpr_txid_equal(&entry->txid, &rows[j].txid)) continue;
            bool expired = entry->state == WPR_EXPIRED;
            bool public_relay = entry->state == WPR_PUBLIC;
            found = rows[j].expired == expired && rows[j].public_relay == public_relay &&
                    (expired || rows[j].handed == entry->handed);
            break;
        }
        if (!found) return false;
    }
    return true;
}

static bool wpr_pending_proof_args_valid(struct wpr *r, struct wpr_pending_guard *guard,
    struct wpr_pending_record *out, size_t cap, size_t *count)
{
    return r && guard && !guard->relay && count && (out || !cap);
}

enum wpr_pending_read_status wpr_pending_proof_begin(struct wpr *r,
    struct wpr_pending_guard *guard, struct wpr_pending_record *out, size_t cap, size_t *count)
{
    if (count) *count = 0;
    if (!wpr_pending_proof_args_valid(r, guard, out, cap, count)) return WPR_PENDING_IO_ERROR;
    if (cap > WPR_MAX_ENTRIES) cap = WPR_MAX_ENTRIES;
#ifdef _WIN32
    if (!zcl_mutex_trylock(&r->lock)) return WPR_PENDING_BUSY;
#else
    int rc = pthread_mutex_trylock(&r->lock);
    if (rc == EBUSY) return WPR_PENDING_BUSY;
    wpr_sync_check(rc);
#endif
    enum wpr_pending_read_status status = wpr_pending_snapshot_locked(r, out, cap, count);
    if ((status == WPR_PENDING_OK || status == WPR_PENDING_ABSENT) &&
        !wpr_pending_memory_matches(r, out, *count)) status = WPR_PENDING_IO_ERROR;
    if (status == WPR_PENDING_OK || status == WPR_PENDING_ABSENT) {
        guard->relay = r;
        guard->count = *count;
        if (*count) memcpy(guard->records, out, *count * sizeof(*out));
    } else {
        *count = 0;
        wpr_unlock(&r->lock);
    }
    return status;
}

void wpr_pending_proof_end(struct wpr_pending_guard *guard)
{
    if (!guard || !guard->relay) return;
    struct wpr *r = guard->relay;
    guard->relay = NULL;
    guard->count = 0;
    wpr_unlock(&r->lock);
}

/* ── scheduling ─────────────────────────────────────────────────────── */

/* A negative deadline stays parked until the entry can be rescheduled. */
static int64_t wpr_deadline(int64_t now, int64_t delay)
{
    return now >= 0 && delay >= 0 && now <= INT64_MAX - delay ? now + delay : -1;
}

static bool wpr_due(int64_t now, int64_t deadline)
{
    return deadline >= 0 && now >= deadline;
}

static int64_t wpr_elapsed(int64_t now, int64_t then)
{
    return then >= 0 && now > then ? now - then : 0;
}

static bool wpr_random_u64(struct wpr *r, uint64_t *out)
{
    uint8_t raw[8];
    if (!r->random_bytes(raw, sizeof(raw)))
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(raw); i++)
        v = (v << 8) | raw[i];
    *out = v;
    return true;
}

static int64_t wpr_draw_deadline(struct wpr *r, int64_t now)
{
    uint64_t v;
    if (!wpr_random_u64(r, &v))
        return -1;
    const uint64_t span = (uint64_t)(WPR_DELAY_MAX_MS - WPR_DELAY_MIN_MS) + 1u;
    return wpr_deadline(now, WPR_DELAY_MIN_MS + (int64_t)(v % span));
}

static struct wpr_entry *wpr_find_locked(struct wpr *r,
                                         const struct uint256 *txid)
{
    for (size_t i = 0; i < WPR_MAX_ENTRIES; i++)
        if (r->entries[i].used &&
            wpr_txid_equal(&r->entries[i].txid, txid))
            return &r->entries[i];
    return NULL;
}

/* A free slot, or when full the oldest seen-back record, then the oldest
 * expired record. A reclaimed slot is returned untouched: the caller saves it
 * and restores it if the new record cannot be written, so a refused insert
 * loses nothing. A successful write drops the reclaimed row from the store,
 * which is rewritten whole from the table. */
static struct wpr_entry *wpr_alloc_locked(struct wpr *r)
{
    struct wpr_entry *oldest_seen = NULL;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; i++) {
        struct wpr_entry *e = &r->entries[i];
        if (!e->used)
            return e;
        bool terminal = e->state == WPR_SEEN || e->state == WPR_EXPIRED;
        if (terminal && (!oldest_seen ||
            (e->state == WPR_SEEN && oldest_seen->state == WPR_EXPIRED) ||
            (e->state == oldest_seen->state &&
             e->seen_ms < oldest_seen->seen_ms)))
            oldest_seen = e;
    }
    return oldest_seen;
}

static void wpr_fill_entry(struct wpr_entry *e, const struct uint256 *txid,
                           const struct transaction *tx, int64_t due_ms,
                           bool in_pool)
{
    memset(e, 0, sizeof(*e));
    e->used = true;
    e->in_pool = in_pool;
    e->txid = *txid;
    e->has_expiry = tx->overwintered && tx->expiry_height > 0;
    e->expiry_height = tx->expiry_height;
    e->last_attempt_ms = -1;
    e->state = in_pool ? WPR_SCHEDULED : WPR_WAITING_FOR_ROUTE;
    e->due_ms = due_ms;
}

struct zcl_result wpr_prepare(struct wpr *r, const struct uint256 *txid)
{
    if (!r || !txid)
        return ZCL_ERR(-1, "private relay: NULL relay or transaction id");
    wpr_lock(&r->lock);
    if (!wpr_persistence_ready(r)) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-4, "private relay: pending storage unavailable");
    }
    int64_t now = r->now_ms();
    if (now < 0) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-3, "private relay: scheduling clock unavailable");
    }
    if (wpr_find_locked(r, txid)) {
        bool durable = !r->persist_dirty || wpr_persist_locked(r);
        wpr_unlock(&r->lock);
        return durable ? ZCL_OK : ZCL_ERR(-4, "private relay: cannot record the pending set");
    }
    struct wpr_entry *e = wpr_alloc_locked(r);
    if (!e) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-2, "private relay: pending queue is full");
    }
    const struct wpr_entry reclaimed = *e;
    memset(e, 0, sizeof(*e));
    e->used = true;
    e->txid = *txid;
    e->state = WPR_PREPARED;
    e->last_attempt_ms = -1;
    e->seen_ms = now;
    if (!wpr_persist_locked(r)) {
        *e = reclaimed;
        wpr_unlock(&r->lock);
        return ZCL_ERR(-4, "private relay: cannot record the pending set");
    }
    wpr_unlock(&r->lock);
    return ZCL_OK;
}

/* Caller holds r->lock. A public send: its expiry from the exact bytes, never
 * in the private pool, nothing scheduled. */
static void wpr_fill_public_locked(struct wpr *r, struct wpr_entry *e,
                                   const struct transaction *tx)
{
    wpr_fill_entry(e, &tx->hash, tx, 0, false);
    e->state = WPR_PUBLIC;
    e->seen_ms = r->now_ms();
}

struct zcl_result wpr_record_public(struct wpr *r, const struct transaction *tx)
{
    if (!r || !tx)
        return ZCL_ERR(-1, "public send record: NULL relay or transaction");
    wpr_lock(&r->lock);
    if (wpr_find_locked(r, &tx->hash)) {
        wpr_unlock(&r->lock);
        return ZCL_OK;
    }
    struct wpr_entry *e = wpr_alloc_locked(r);
    if (!e) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-2, "public send record: the pending table is full "
                           "of unfinished sends");
    }
    wpr_fill_public_locked(r, e, tx);
    /* The send is already in the node's mempool: keep the entry so it still
     * expires in this process, and write it again on the next tick. */
    bool written = wpr_persist_locked(r);
    if (!written)
        r->persist_dirty = true;
    wpr_unlock(&r->lock);
    return written ? ZCL_OK
                   : ZCL_ERR(-4, "public send record: the pending file could "
                                 "not be written; kept in memory and retried");
}

void wpr_mark_held(struct wpr *r, const struct uint256 *txid, bool held)
{
    if (!r || !txid)
        return;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e)
        e->held = held;
    wpr_unlock(&r->lock);
}

void wpr_set_disk_retry(struct wpr *r, const struct uint256 *txid, bool on)
{
    if (!r || !txid)
        return;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e)
        e->disk_retry = on;
    wpr_unlock(&r->lock);
}

bool wpr_disk_retry(struct wpr *r, const struct uint256 *txid)
{
    bool on = false;
    if (!r || !txid)
        return false;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    on = e && e->disk_retry;
    wpr_unlock(&r->lock);
    return on;
}

struct zcl_result wpr_enqueue(struct wpr *r, const struct transaction *tx)
{
    if (!r || !tx)
        return ZCL_ERR(-1, "private relay: NULL relay or transaction");
    wpr_lock(&r->lock);
    if (!wpr_persistence_ready(r)) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-4, "private relay: pending storage unavailable");
    }
    struct wpr_entry *e = wpr_find_locked(r, &tx->hash);
    if (e && e->state != WPR_PREPARED) {
        bool durable = !r->persist_dirty || wpr_persist_locked(r);
        wpr_unlock(&r->lock);
        return durable ? ZCL_OK : ZCL_ERR(-4, "private relay: cannot record the pending set");
    }
    if (!e)
        e = wpr_alloc_locked(r);
    if (!e) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-2, "private relay: pending queue is full");
    }
    /* A recorded send, a reclaimed terminal record or a free slot: whatever
     * the slot held comes back if the new record cannot be written. */
    const struct wpr_entry saved = *e;
    int64_t due = wpr_draw_deadline(r, r->now_ms());
    if (due < 0) {
        wpr_unlock(&r->lock);
        return ZCL_ERR(-3, "private relay: scheduling deadline unavailable");
    }
    wpr_fill_entry(e, &tx->hash, tx, due, true);
    if (!wpr_persist_locked(r)) {
        /* A recorded send stays recorded: the wallet may still hold it. */
        *e = saved;
        wpr_unlock(&r->lock);
        return ZCL_ERR(-4, "private relay: cannot record the pending set");
    }
    wpr_unlock(&r->lock);
    return ZCL_OK;
}

/* Caller holds r->lock. The in-memory change stands; when the write fails the
 * record on disk still names the send as live, so it is kept dirty and the
 * next tick writes it again. */
static void wpr_persist_or_retry_locked(struct wpr *r)
{
    if (!wpr_persist_locked(r))
        r->persist_dirty = true;
}

static void wpr_clear_locked(struct wpr *r, struct wpr_entry *e)
{
    tx_mempool_remove(&r->pool, &e->txid);
    memset(e, 0, sizeof(*e));
}

static bool wpr_wallet_confirmed(struct wpr *r, const struct uint256 *txid);

static bool wpr_is_public(struct wpr *r, const struct uint256 *txid)
{
    wpr_lock(&r->lock);
    const struct wpr_entry *e = wpr_find_locked(r, txid);
    bool is_public = e && e->state == WPR_PUBLIC;
    wpr_unlock(&r->lock);
    return is_public;
}

void wpr_note_seen(struct wpr *r, const struct uint256 *txid)
{
    if (!r || !txid)
        return;
    /* A public send is on the network from the start: a peer offering it
     * back says nothing new, and a seen record is not saved, so only a
     * confirmation may retire it. */
    bool confirmed = wpr_is_public(r, txid) && wpr_wallet_confirmed(r, txid);
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e && e->state != WPR_SEEN && e->state != WPR_EXPIRED &&
        !e->disk_retry && (e->state != WPR_PUBLIC || confirmed)) {
        e->state = WPR_SEEN;
        e->seen_ms = r->now_ms();
        e->in_pool = false;
        e->mined = false;
        tx_mempool_remove(&r->pool, txid);
        wpr_persist_or_retry_locked(r);
    }
    wpr_unlock(&r->lock);
}

void wpr_mark_expired(struct wpr *r, const struct uint256 *txid)
{
    if (!r || !txid)
        return;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e) {
        tx_mempool_remove(&r->pool, txid);
        e->state = WPR_EXPIRED;
        e->in_pool = false;
        e->expired = false;
        e->held = false;
        e->disk_retry = false;
        e->seen_ms = r->now_ms();
        wpr_persist_or_retry_locked(r);
    }
    wpr_unlock(&r->lock);
}

void wpr_forget(struct wpr *r, const struct uint256 *txid)
{
    if (!r || !txid)
        return;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e) {
        wpr_clear_locked(r, e);
        wpr_persist_or_retry_locked(r);
    }
    wpr_unlock(&r->lock);
}

/* ── validation into the private pool ───────────────────────────────── */

static bool wpr_admit(struct wpr *r, struct transaction *tx)
{
    struct wpr_env env = wpr_env_snapshot(r);
    if (!env.coins_tip || !env.main_state || !env.params)
        return false;
    char detail[128];
    enum mempool_accept_result ar = accept_to_mempool_detailed(
        &r->pool, env.coins_tip, env.main_state, env.params, tx,
        detail, sizeof(detail));
    return ar == MEMPOOL_ACCEPT_OK || ar == MEMPOOL_ACCEPT_DUPLICATE;
}

enum wpr_wallet_lookup {
    WPR_WALLET_MISSING, WPR_WALLET_FOUND, WPR_WALLET_ERROR,
};

/* A failed copy can also mean allocation failed. Resolve a genuine miss
 * under the same recursive wallet lock before retiring any pending record. */
static enum wpr_wallet_lookup wpr_wallet_copy(struct wallet *wallet,
    const struct uint256 *txid, struct wallet_tx *out)
{
    if (!wallet)
        return WPR_WALLET_ERROR;
    wpr_lock(&wallet->cs);
    bool copied = wallet_get_tx_copy(wallet, txid, out);
    bool missing = !copied && wallet_find_slot_scan(wallet, txid) == MAX_WALLET_TX;
    wpr_unlock(&wallet->cs);
    if (copied)
        return WPR_WALLET_FOUND;
    return missing ? WPR_WALLET_MISSING : WPR_WALLET_ERROR;
}

static bool wpr_disk_absence_read(struct node_db *db, void *ctx)
{
    const struct uint256 *txid = ctx;
    return db_wallet_tx_presence_checked(db, txid->data) == DB_WALLET_TX_ABSENT;
}

static bool wpr_wallet_disk_absent(const struct wpr_env *env,
                                   const struct uint256 *txid)
{
    struct uint256 id = *txid;
    return env->node_db &&
           wallet_db_read_snapshot(env->node_db, wpr_disk_absence_read, &id);
}

static bool wpr_reservation_read(struct node_db *db, void *ctx)
{
    const struct transaction *tx = ctx;
    for (size_t i = 0; i < tx->num_shielded_spend; ++i)
        if (db_sapling_note_reservation_probe(
                db, tx->v_shielded_spend[i].nullifier.data, tx->hash.data)
                != DB_NOTE_RESERVATION_SAME_TX)
            return false;
    return true;
}

/* The reservation callback returns void. Confirm the durable state before
 * admitting a restored shielded transaction to the private pool. */
static bool wpr_reserve(const struct wpr_env *env, struct transaction *tx,
                        bool live)
{
    if (env->reserve)
        env->reserve(env, tx);
    return !live || !env->node_db || tx->num_shielded_spend == 0 ||
           wallet_db_read_snapshot(env->node_db, wpr_reservation_read, tx);
}

/* During resume every durable row gets its own slot. */
static struct wpr_entry *wpr_resume_slot_locked(struct wpr *r,
    const struct uint256 *txid)
{
    struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e)
        return e;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; ++i)
        if (!r->entries[i].used)
            return &r->entries[i];
    return NULL;
}

static bool wpr_restore_expired(struct wpr *r, const struct uint256 *txid)
{
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_resume_slot_locked(r, txid);
    if (e) {
        tx_mempool_remove(&r->pool, txid);
        memset(e, 0, sizeof(*e));
        e->used = true;
        e->txid = *txid;
        e->state = WPR_EXPIRED;
        e->last_attempt_ms = -1;
        e->seen_ms = r->now_ms();
    }
    wpr_unlock(&r->lock);
    return e != NULL;
}

static bool wpr_restore_live(struct wpr *r, const struct wpr_pending_record *row,
    struct wallet_tx *wtx, bool adopting)
{
    bool private_send = !row->public_relay;
    bool in_pool = private_send && wpr_admit(r, &wtx->tx);
    wpr_lock(&r->lock);
    struct wpr_entry *e = adopting ? wpr_find_locked(r, &row->txid)
                                   : wpr_resume_slot_locked(r, &row->txid);
    bool restored = e && (!adopting || e->state == WPR_PREPARED);
    if (restored && private_send) {
        int64_t now = r->now_ms();
        int64_t due = in_pool ? wpr_draw_deadline(r, now) : -1;
        wpr_fill_entry(e, &row->txid, &wtx->tx, due, in_pool);
        if (due < 0)
            e->state = WPR_WAITING_FOR_ROUTE;
        e->retry_ms = now < 0 ? 0 : wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
        e->handed = row->handed;
    } else if (restored) {
        wpr_fill_public_locked(r, e, &wtx->tx);
    } else if (in_pool && (!e || !e->in_pool)) {
        tx_mempool_remove(&r->pool, &row->txid);
    }
    wpr_unlock(&r->lock);
    return restored;
}

static void wpr_retire_restored(struct wpr *r, const struct wpr_pending_record *row,
    const struct wallet_tx *wtx, bool adopting, bool confirmed)
{
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &row->txid);
    if (e && (!adopting || e->state == WPR_PREPARED)) {
        wpr_clear_locked(r, e);
        if (confirmed) {
            wpr_fill_entry(e, &row->txid, &wtx->tx, 0, false);
            e->state = WPR_SEEN;
            e->mined = true;
            e->seen_ms = r->now_ms();
        }
        if (adopting)
            wpr_persist_or_retry_locked(r);
    }
    wpr_unlock(&r->lock);
}

static bool wpr_resume_row(struct wpr *r, const struct wpr_pending_record *row,
    bool adopting)
{
    if (row->expired)
        return wpr_restore_expired(r, &row->txid);
    struct wallet_tx wtx = {0};
    struct wpr_env env = wpr_env_snapshot(r);
    enum wpr_wallet_lookup lookup = wpr_wallet_copy(env.wallet, &row->txid, &wtx);
    if (lookup == WPR_WALLET_ERROR)
        return false;
    if (lookup == WPR_WALLET_MISSING && !wpr_wallet_disk_absent(&env, &row->txid))
        return false;
    bool live = lookup == WPR_WALLET_FOUND && wtx.confirms <= 0;
    bool ok = lookup == WPR_WALLET_MISSING || wpr_reserve(&env, &wtx.tx, live);
    if (ok && live)
        ok = wpr_restore_live(r, row, &wtx, adopting);
    else if (ok)
        wpr_retire_restored(r, row, &wtx, adopting, lookup == WPR_WALLET_FOUND);
    transaction_free(&wtx.tx);
    return ok;
}

struct zcl_result wpr_resume(struct wpr *r)
{
    if (!r)
        return ZCL_ERR(-1, "private relay resume: NULL relay");
    struct wpr_pending_record rows[WPR_MAX_ENTRIES];
    size_t count = 0;
    char datadir[sizeof(r->datadir)];
    wpr_lock(&r->lock);
    memcpy(datadir, r->datadir, sizeof(datadir));
    struct wallet *wallet = r->env.wallet;
    enum wpr_pending_read_status status =
        wpr_pending_snapshot_locked(r, rows, WPR_MAX_ENTRIES, &count);
    if (status == WPR_PENDING_ABSENT && !datadir[0]) {
        wpr_unlock(&r->lock);
        return ZCL_OK;  /* No persistence configured and no records to restore. */
    }
    /* A failed resume must leave the original bytes available for recovery.
     * Block writes and pushes until the entire record has been restored. */
    r->env.datadir = NULL;
    wpr_unlock(&r->lock);
    if (status != WPR_PENDING_OK && status != WPR_PENDING_ABSENT)
        return ZCL_ERR(-2, "private relay resume: cannot read the pending set");
    for (size_t i = 0; i < count; ++i)
        if (!wpr_resume_row(r, &rows[i], false))
            return ZCL_ERR(-2, "private relay resume: cannot restore the pending set");

    wpr_lock(&r->lock);
    bool ok = strcmp(datadir, r->datadir) == 0 && wallet == r->env.wallet;
    if (ok) {
        r->env.datadir = r->datadir;
        wpr_persist_or_retry_locked(r);
        ok = !r->persist_dirty;
    }
    wpr_unlock(&r->lock);
    return ok ? ZCL_OK
              : ZCL_ERR(-2, "private relay resume: cannot record pending set");
}

/* ── push ───────────────────────────────────────────────────────────── */

static bool wpr_tried_contains(const struct wpr_entry *e, uint32_t id)
{
    for (size_t i = 0; i < e->num_tried; i++)
        if (e->tried[i] == id)
            return true;
    return false;
}

/* The single place that decides which peer may receive an attempt. Returns
 * -1 when the peer must not be used, otherwise a rank where lower is
 * preferred. Rules: the peer must be eligible; the peer that received the
 * previous attempt is never reused; a peer not yet tried beats one tried
 * earlier. */
static int wpr_peer_rank(const struct wpr_entry *e, const struct p2p_node *n)
{
    if (!wpr_peer_eligible(n))
        return -1;
    uint32_t id = (uint32_t)n->id;
    if (e->num_tried) {
        uint32_t last =
            e->tried[(e->tried_next + WPR_MAX_TRIED - 1) % WPR_MAX_TRIED];
        if (id == last)
            return -1;
    }
    return wpr_tried_contains(e, id) ? 1 : 0;
}

/* Caller holds cs_nodes. Count all best-ranked peers before drawing. */
static int wpr_best_peer_rank(struct connman *cm, const struct wpr_entry *e,
                              size_t *count)
{
    int best_rank = 2;
    *count = 0;
    for (size_t i = 0; i < cm->manager.num_nodes; ++i) {
        int rank = wpr_peer_rank(e, cm->manager.nodes[i]);
        if (rank < 0 || rank > best_rank)
            continue;
        if (rank < best_rank) {
            best_rank = rank;
            *count = 0;
        }
        ++*count;
    }
    return best_rank;
}

static struct p2p_node *wpr_choose_peer(struct wpr *r, struct connman *cm,
                                        const struct wpr_entry *e)
{
    if (e->num_tried > WPR_MAX_TRIED || e->tried_next >= WPR_MAX_TRIED)
        return NULL;
    size_t count;
    int best_rank = wpr_best_peer_rank(cm, e, &count);
    uint64_t draw;
    if (!count || !wpr_random_u64(r, &draw))
        return NULL;
    /* Reject the incomplete tail of the draw range. */
    uint64_t tail = (UINT64_MAX % count + 1u) % count;
    if (draw > UINT64_MAX - tail)
        return NULL;
    size_t chosen = (size_t)(draw % count);
    for (size_t i = 0; i < cm->manager.num_nodes; ++i) {
        struct p2p_node *n = cm->manager.nodes[i];
        if (wpr_peer_rank(e, n) == best_rank) {
            if (chosen == 0)
                return n;
            --chosen;
        }
    }
    return NULL;
}

static enum wpr_push_result wpr_serialize(struct wpr *r,
    const struct uint256 *txid, struct byte_stream *bs)
{
    struct transaction tx;
    transaction_init(&tx);
    /* The pool lookup reports presence even if its transaction copy fails. */
    uint64_t allocation_epoch = zcl_alloc_failure_count();
    bool found = tx_mempool_lookup(&r->pool, txid, &tx);
    bool copied = zcl_alloc_failure_count() == allocation_epoch &&
                  wpr_txid_equal(&tx.hash, txid);
    bool serialized = found && copied && !bs->error && transaction_serialize_wire(&tx, bs);
    transaction_free(&tx);
    if (!found)
        return WPR_PUSH_NO_TX;
    if (!serialized || bs->error || bs->size == 0 ||
        bs->size > MAX_PROTOCOL_MESSAGE_LENGTH) {
        LOG_WARN("wallet_private_relay", "relay message serialization failed");
        return WPR_PUSH_QUEUE_FAILED;
    }
    return WPR_PUSH_OK;
}

/* ── tick ───────────────────────────────────────────────────────────── */

static bool wpr_wallet_confirmed(struct wpr *r, const struct uint256 *txid)
{
    struct wallet *wallet = wpr_env_snapshot(r).wallet;
    if (!wallet)
        return false;
    wpr_lock(&wallet->cs);
    size_t slot = wallet_find_slot_indexed(wallet, txid);
    bool confirmed = slot < MAX_WALLET_TX && wallet->map_wallet[slot].confirms > 0;
    wpr_unlock(&wallet->cs);
    return confirmed;
}

/* The expiry test of the consensus predicate, on the exact bytes. */
static bool wpr_entry_expired(struct wpr *r, const struct wpr_entry *e,
                              int wallet_height)
{
    if (!e->has_expiry || wallet_height < 0 ||
        (int64_t)wallet_height <=
            (int64_t)e->expiry_height + WPR_EXPIRY_MARGIN_BLOCKS)
        return false;
    struct wallet_tx wtx = {0};
    struct wpr_env env = wpr_env_snapshot(r);
    enum wpr_wallet_lookup lookup = wpr_wallet_copy(env.wallet, &e->txid, &wtx);
    if (lookup != WPR_WALLET_FOUND)
        return lookup == WPR_WALLET_MISSING && env.node_db &&
               (e->disk_retry || wpr_wallet_disk_absent(&env, &e->txid));
    /* The margin already puts the tip beyond expiry. Clamp the next height
     * when it cannot be represented by the consensus API. */
    int next_height = wallet_height < INT_MAX ? wallet_height + 1 : INT_MAX;
    bool expired = is_expired_tx(&wtx.tx, next_height);
    transaction_free(&wtx.tx);
    return expired;
}

static void wpr_schedule_locked(struct wpr *r, struct wpr_entry *e, int64_t now)
{
    e->due_ms = wpr_draw_deadline(r, now);
    e->state = e->due_ms < 0 ? WPR_WAITING_FOR_ROUTE : WPR_SCHEDULED;
}

static bool wpr_same_attempt(const struct wpr_entry *e, const struct wpr_entry *snap)
{
    return e && e->state == snap->state && e->due_ms == snap->due_ms &&
           e->in_pool == snap->in_pool && e->last_attempt_ms == snap->last_attempt_ms &&
           !e->expired && !e->held && !e->disk_retry;
}

static void wpr_revalidate(struct wpr *r, const struct wpr_entry *snap,
                           int64_t now)
{
    struct wallet_tx wtx = {0};
    struct wpr_env env = wpr_env_snapshot(r);
    enum wpr_wallet_lookup lookup = wpr_wallet_copy(env.wallet, &snap->txid, &wtx);
    bool absent = lookup == WPR_WALLET_MISSING && wpr_wallet_disk_absent(&env, &snap->txid);
    bool admitted = lookup == WPR_WALLET_FOUND && wpr_reserve(&env, &wtx.tx, true) &&
                    wpr_admit(r, &wtx.tx);
    transaction_free(&wtx.tx);
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
    if (wpr_same_attempt(e, snap)) {
        if (absent) {
            wpr_clear_locked(r, e);
            wpr_persist_or_retry_locked(r);
        } else if (admitted) {
            e->in_pool = true;
            wpr_schedule_locked(r, e, now);
        } else {
            e->retry_ms = wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
        }
    } else if (admitted && (!e || !e->in_pool)) {
        tx_mempool_remove(&r->pool, &snap->txid);
    }
    wpr_unlock(&r->lock);
}

/* Caller holds r->lock. A push requires a durable intent. */
static bool wpr_record_handed_intent(struct wpr *r, struct wpr_entry *e,
                                     int64_t now)
{
    bool was_handed = e->handed;
    if (was_handed && wpr_persistence_ready(r) && !r->persist_dirty)
        return true;
    e->handed = true;
    if (wpr_persist_locked(r))
        return true;
    e->handed = was_handed;
    e->due_ms = wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
    return false;
}

static void wpr_finish_push(struct wpr_entry *e, enum wpr_push_result res,
    uint32_t peer, int64_t now, struct wpr_tick_result *out)
{
    if (res == WPR_PUSH_OK) {
        if (e->attempts < UINT32_MAX)
            ++e->attempts;
        e->last_attempt_ms = now;
        e->tried[e->tried_next] = peer;
        e->tried_next = (uint8_t)((e->tried_next + 1u) % WPR_MAX_TRIED);
        if (e->num_tried < WPR_MAX_TRIED)
            ++e->num_tried;
        e->state = WPR_SENT;
        e->due_ms = wpr_deadline(now, (int64_t)WPR_RESEND_AFTER_S * 1000);
        ++out->pushed;
    } else {
        e->state = WPR_WAITING_FOR_ROUTE;
        if (res == WPR_PUSH_NO_TX) {
            e->in_pool = false;
            e->retry_ms = wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
        }
    }
}

static enum wpr_push_result wpr_send_to_peer(const struct chain_params *params,
    struct p2p_node *peer, const struct byte_stream *bs)
{
    if (!wpr_peer_eligible(peer))
        return WPR_PUSH_NO_ROUTE;
    if (!p2p_node_begin_message(peer, "tx", params->pchMessageStart))
        return WPR_PUSH_QUEUE_FAILED;
    p2p_node_write_message_data(peer, bs->data, bs->size);
    return p2p_node_end_message(peer) ? WPR_PUSH_OK : WPR_PUSH_QUEUE_FAILED;
}

static struct p2p_node *wpr_acquire_peer(struct wpr *r, struct connman *cm,
                                        const struct wpr_entry *snap)
{
    wpr_lock(&cm->manager.cs_nodes);
    struct p2p_node *peer = wpr_choose_peer(r, cm, snap);
    if (peer)
        p2p_node_add_ref(peer);
    wpr_unlock(&cm->manager.cs_nodes);
    return peer;
}

static void wpr_attempt_push(struct wpr *r, const struct wpr_entry *snap,
                             int64_t now, struct wpr_tick_result *out)
{
    struct wpr_env env = wpr_env_snapshot(r);
    struct byte_stream bs = {0};
    enum wpr_push_result res = WPR_PUSH_NO_ROUTE;
    if (env.connman && env.params) {
        stream_init(&bs, 512);
        res = wpr_serialize(r, &snap->txid, &bs);
    }
    struct p2p_node *peer = res == WPR_PUSH_OK ?
                            wpr_acquire_peer(r, env.connman, snap) : NULL;

    /* The peer reference spans the durable write. The relay lock keeps a
     * concurrent state change from revoking this attempt during handoff. */
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
    if (r->mode == WPR_MODE_PRIVATE && r->env.datadir &&
        r->env.connman == env.connman && r->env.params == env.params &&
        wpr_same_attempt(e, snap)) {
        if (peer) {
            bool was_handed = e->handed;
            if (wpr_record_handed_intent(r, e, now)) {
                res = wpr_send_to_peer(env.params, peer, &bs);
                wpr_finish_push(e, res, (uint32_t)peer->id, now, out);
                if (res != WPR_PUSH_OK && !was_handed) {
                    e->handed = false;
                    wpr_persist_or_retry_locked(r);
                }
            }
        } else {
            wpr_finish_push(e, res == WPR_PUSH_OK ? WPR_PUSH_NO_ROUTE : res,
                            0, now, out);
        }
    }
    wpr_unlock(&r->lock);
    if (peer)
        p2p_node_release(peer);
    stream_free(&bs);
}

static void wpr_reschedule(struct wpr *r, const struct wpr_entry *snap, int64_t now)
{
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
    if (wpr_same_attempt(e, snap))
        wpr_schedule_locked(r, e, now);
    wpr_unlock(&r->lock);
}

static void wpr_tick_live(struct wpr *r, const struct wpr_entry *snap,
                          int64_t now, struct wpr_tick_result *out)
{
    if (now < snap->last_attempt_ms || snap->held || snap->disk_retry)
        return;
    if (!snap->in_pool) {
        if (wpr_due(now, snap->retry_ms))
            wpr_revalidate(r, snap, now);
        return;
    }
    if (snap->state == WPR_WAITING_FOR_ROUTE) {
        out->held++;
        if (wpr_get_mode(r) == WPR_MODE_PRIVATE &&
            wpr_count_eligible_peers(wpr_env_snapshot(r).connman) > 0) {
            wpr_reschedule(r, snap, now);
        }
    } else if (snap->state == WPR_SENT) {
        if (wpr_due(now, snap->due_ms))
            wpr_reschedule(r, snap, now);
    } else if (snap->state == WPR_SCHEDULED && wpr_due(now, snap->due_ms)) {
        if (wpr_get_mode(r) != WPR_MODE_PRIVATE)
            out->held++;
        else
            wpr_attempt_push(r, snap, now, out);
    }
}

/* Drop a finished entry once its retention has passed. */
static void wpr_prune_terminal(struct wpr *r, const struct wpr_entry *snap,
                               int64_t now)
{
    int64_t keep_s = snap->state == WPR_SEEN ? WPR_SEEN_RETAIN_S
                                             : WPR_EXPIRED_RETAIN_S;
    if (wpr_elapsed(now, snap->seen_ms) <= keep_s * 1000)
        return;
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
    if (e && e->state == snap->state && e->seen_ms == snap->seen_ms) {
        e->used = false;
        if (e->state == WPR_EXPIRED && !wpr_persist_locked(r))
            e->used = true;
        else
            memset(e, 0, sizeof(*e));
    }
    wpr_unlock(&r->lock);
}

/* Entries that need no push: a finished one is pruned after its retention; a
 * recorded send that was never queued is adopted once the grace has passed
 * when the wallet holds it, and dropped when the wallet never admitted it.
 * Returns true when the entry was one of these. */
static bool wpr_tick_settled(struct wpr *r, const struct wpr_entry *snap,
                             int64_t now)
{
    if (snap->state == WPR_PREPARED) {
        if (wpr_elapsed(now, snap->seen_ms) > (int64_t)WPR_PREPARE_GRACE_S * 1000 &&
            wpr_due(now, snap->retry_ms)) {
            struct wpr_pending_record row = { .txid = snap->txid, .handed = snap->handed };
            if (!wpr_resume_row(r, &row, true)) {
                wpr_lock(&r->lock);
                struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
                if (e && e->state == WPR_PREPARED)
                    e->retry_ms = wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
                wpr_unlock(&r->lock);
            }
        }
        return true;
    }
    if (snap->state != WPR_SEEN && snap->state != WPR_EXPIRED)
        return false;
    if (snap->state == WPR_SEEN && !snap->mined) {
        /* Seen back but not yet in a block: the record stays, with a status,
         * until the wallet shows it mined. A send that is dropped and then
         * passes its expiry is not settled: it falls through to the expiry
         * check so its coins are released. */
        bool confirmed = wpr_wallet_confirmed(r, &snap->txid);
        if (!confirmed)
            return false;
        wpr_lock(&r->lock);
        struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
        if (e && e->state == WPR_SEEN) {
            e->mined = true;
            e->seen_ms = now;
        }
        wpr_unlock(&r->lock);
        return true;
    }
    wpr_prune_terminal(r, snap, now);
    return true;
}

static void wpr_report_expiry(struct wpr *r, const struct wpr_entry *snap,
    int64_t now, struct wpr_tick_result *out)
{
    wpr_lock(&r->lock);
    struct wpr_entry *e = wpr_find_locked(r, &snap->txid);
    if (r->env.datadir && e && e->state == snap->state && e->expiry_height == snap->expiry_height &&
        (!e->expired || wpr_due(now, e->retry_ms)) &&
        out->num_expired < WPR_MAX_ENTRIES) {
        e->expired = true;
        e->retry_ms = wpr_deadline(now, (int64_t)WPR_RETRY_S * 1000);
        out->expired[out->num_expired++] = e->txid;
    }
    wpr_unlock(&r->lock);
}

static void wpr_tick_entry(struct wpr *r, size_t slot, int wallet_height,
                           int64_t now, struct wpr_tick_result *out)
{
    wpr_lock(&r->lock);
    struct wpr_entry snap = r->entries[slot];
    wpr_unlock(&r->lock);
    if (!snap.used)
        return;

    if (wpr_tick_settled(r, &snap, now))
        return;
    if (wpr_wallet_confirmed(r, &snap.txid)) {
        wpr_note_seen(r, &snap.txid);
        return;
    }
    if (wpr_entry_expired(r, &snap, wallet_height)) {
        wpr_report_expiry(r, &snap, now, out);
        return;
    }
    if (snap.expired)
        return;
    /* Seen back, or relayed publicly: nothing to push or pool, only the
     * expiry above. */
    if (snap.state == WPR_SEEN || snap.state == WPR_PUBLIC)
        return;
    wpr_tick_live(r, &snap, now, out);
}

void wpr_tick(struct wpr *r, int wallet_height, struct wpr_tick_result *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!r)
        return;
    wpr_lock(&r->lock);
    int64_t now = r->now_ms();
    if (r->persist_dirty && r->env.datadir)
        wpr_persist_or_retry_locked(r);
    bool ready = r->env.datadir != NULL;
    wpr_unlock(&r->lock);
    if (!ready || now < 0)
        return;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; i++)
        wpr_tick_entry(r, i, wallet_height, now, out);
}

/* ── status ─────────────────────────────────────────────────────────── */

bool wpr_entry_state(struct wpr *r, const struct uint256 *txid,
                     enum wpr_state *state, bool *handed)
{
    if (!r || !txid)
        return false;
    wpr_lock(&r->lock);
    const struct wpr_entry *e = wpr_find_locked(r, txid);
    if (e) {
        if (state)
            *state = e->state;
        if (handed)
            *handed = e->handed;
    }
    wpr_unlock(&r->lock);
    return e != NULL;
}

void wpr_status_snapshot(struct wpr *r, struct wpr_status *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!r)
        return;
    out->eligible_peers = wpr_count_eligible_peers(wpr_env_snapshot(r).connman);
    wpr_lock(&r->lock);
    int64_t now = r->now_ms();
    out->mode = r->mode;
    for (size_t i = 0; i < WPR_MAX_ENTRIES; i++) {
        const struct wpr_entry *e = &r->entries[i];
        if (!e->used)
            continue;
        struct wpr_status_entry *s = &out->entries[out->num_entries++];
        s->txid = e->txid;
        s->state = e->state;
        s->attempts = e->attempts;
        s->seconds_since_attempt =
            e->last_attempt_ms < 0 ? -1 : wpr_elapsed(now, e->last_attempt_ms) / 1000;
        s->held = e->held;
        s->disk_retry = e->disk_retry;
        s->handed = e->handed;
        s->mined = e->mined;
        s->has_expiry = e->has_expiry;
        s->past_expiry = e->expired;
        if (e->state == WPR_EXPIRED)
            out->expired++;
        else if (e->state != WPR_SEEN && e->state != WPR_PUBLIC)
            out->pending++;  /* pending private sends only */
    }
    wpr_unlock(&r->lock);
}
