/* purpose: Persist and consume post-commit wallet and mempool reorg work. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
// repair-rung-ok:chain_reorg_adoption
#include "jobs/utxo_reorg_reconcile.h"
#include "base/serialize_le.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/log_throttle.h"
#include "platform/time_compat.h"
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#define REORG_KEY "utxo_apply.pending_reconcile.v1"
enum { RECORD_SIZE = 76 };
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_consume_lock = PTHREAD_MUTEX_INITIALIZER;
static utxo_reorg_reconcile_fn g_hook;
static void *g_context;
static _Atomic bool g_gate_logged;
static bool record_read(sqlite3 *db, struct utxo_reorg_record *r, bool *found);

void utxo_reorg_reconcile_bind(utxo_reorg_reconcile_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_lock);
    g_hook = fn;
    g_context = ctx;
    pthread_mutex_unlock(&g_lock);
}

bool utxo_reorg_reconcile_is_bound(void)
{
    pthread_mutex_lock(&g_lock);
    bool bound = g_hook != NULL;
    pthread_mutex_unlock(&g_lock);
    return bound;
}

bool utxo_reorg_record_write(sqlite3 *db, const struct utxo_reorg_record *r)
{
    struct utxo_reorg_record existing;
    bool found = false;
    if (!record_read(db, &existing, &found))
        return false; /* raw-return-ok:record_read logs the failure */
    if (found) {
        static struct log_throttle throttle = LOG_THROTTLE_INIT;
        uint64_t repeats = 0;
        if (log_throttle_should_emit(&throttle, 0, platform_time_wall_unix(),
                                     60, &repeats))
            LOG_WARN("utxo_apply", "reorg record already pending; refusing fork=%d first=%d last=%d; an earlier chain change still needs follow-up processing; wait for it to finish before retrying this chain change",
                     r->fork_height, r->first_height, r->last_height);
        return false;
    }
    uint8_t data[RECORD_SIZE];
    zcl_write_u32_le(data, (uint32_t)r->fork_height);
    zcl_write_u32_le(data + 4, (uint32_t)r->first_height);
    zcl_write_u32_le(data + 8, (uint32_t)r->last_height);
    memcpy(data + 12, r->first_hash, 32);
    memcpy(data + 44, r->last_hash, 32);
    bool ok = progress_meta_set_in_tx(db, REORG_KEY, data, sizeof(data));
    if (!ok)
        LOG_WARN("utxo_apply", "reorg record write failed fork=%d first=%d last=%d; could not save follow-up work for this chain change; check the preceding database diagnostics before retrying",
                 r->fork_height, r->first_height, r->last_height);
    return ok;
}

static bool record_refuse(unsigned reason, const char *detail)
{
    static struct log_throttle throttles[] = {
        LOG_THROTTLE_INIT, LOG_THROTTLE_INIT, LOG_THROTTLE_INIT
    };
    uint64_t repeats = 0;
    if (log_throttle_should_emit(&throttles[reason], 0,
                                 platform_time_wall_unix(), 60, &repeats))
        LOG_WARN("utxo_apply", "reorg record %s: %s; nothing deleted; report key repeats=%llu; saved chain-change follow-up work could not be read safely; include this key and the preceding database diagnostics when reporting stalled sync",
                 REORG_KEY, detail, (unsigned long long)repeats);
    return false;
}

static bool record_read(sqlite3 *db, struct utxo_reorg_record *r, bool *found)
{
    uint8_t data[RECORD_SIZE];
    size_t n = 0;
    if (!progress_meta_get_blob_exact(db, REORG_KEY, data, sizeof(data), &n, found))
        return record_refuse(0, "read failed or invalid storage class");
    if (!*found) return true;
    if (n != sizeof(data))
        return record_refuse(1, "invalid length");
    r->fork_height = (int32_t)zcl_read_u32_le(data);
    r->first_height = (int32_t)zcl_read_u32_le(data + 4);
    r->last_height = (int32_t)zcl_read_u32_le(data + 8);
    memcpy(r->first_hash, data + 12, 32);
    memcpy(r->last_hash, data + 44, 32);
    if (r->fork_height < -1 || r->fork_height == INT32_MAX ||
        r->first_height != r->fork_height + 1 ||
        r->last_height < r->first_height)
        return record_refuse(2, "invalid heights");
    return true;
}

bool utxo_reorg_record_pending(sqlite3 *db, bool *pending)
{
    struct utxo_reorg_record r;
    return record_read(db, &r, pending);
}

bool utxo_reorg_reconcile_blocks_finalize(sqlite3 *db)
{
    bool pending = false;
    bool blocked = utxo_reorg_reconcile_is_bound() &&
        (!db || !utxo_reorg_record_pending(db, &pending) || pending);
    if (blocked && !atomic_exchange(&g_gate_logged, true))
        LOG_WARN("tip_finalize", "finalization held for %s; chain-change follow-up work is pending or its saved status could not be read; wait for processing to finish, and check preceding database diagnostics if sync stays paused", REORG_KEY);
    if (!blocked) atomic_store(&g_gate_logged, false);
    return blocked;
}

bool utxo_reorg_reconcile_blocks_restore(sqlite3 *db)
{
    if (!utxo_reorg_reconcile_is_bound()) return false;
    if (!progress_store_tx_trylock()) return true;
    bool blocked = utxo_reorg_reconcile_blocks_finalize(db);
    progress_store_tx_unlock();
    return blocked;
}

bool utxo_reorg_reconcile_consume(sqlite3 *db, bool relay)
{
    struct utxo_reorg_record r;
    bool found = false;
    pthread_mutex_lock(&g_consume_lock);
    bool ok = record_read(db, &r, &found);
    pthread_mutex_lock(&g_lock);
    utxo_reorg_reconcile_fn hook = g_hook;
    void *context = g_context;
    pthread_mutex_unlock(&g_lock);
    if (ok && found && hook) {
        ok = hook(&r, context, relay);
        /* A pending record prevents any writer from replacing this one. */
        if (ok) ok = progress_meta_delete(db, REORG_KEY);
        static struct log_throttle throttle = LOG_THROTTLE_INIT;
        uint64_t repeats = 0;
        if (!ok && log_throttle_should_emit(&throttle, 0,
                platform_time_wall_unix(), 60, &repeats))
            LOG_WARN("utxo_apply", "reorg reconcile pending fork=%d first=%d last=%d; chain-change follow-up processing or removal of its completed record failed; check the preceding diagnostics if sync stays paused",
                     r.fork_height, r.first_height, r.last_height);
    }
    pthread_mutex_unlock(&g_consume_lock);
    return ok;
}
