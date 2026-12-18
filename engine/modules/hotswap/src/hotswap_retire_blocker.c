/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Naming surface for an undrained retired hot-swap generation. See
 * hotswap/hotswap_retire_blocker.h for why this exists and why the reason
 * string carries no volatile data.
 */

#include "hotswap/hotswap_retire_blocker.h"

#include "util/blocker.h"
#include "util/log_macros.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>

/* Fixed reason text. Deliberately carries NO retained count / handle /
 * generation: blocker_set folds the reason into fault identity, so varying
 * it per occurrence would re-anchor the escape deadline on every retention
 * and the blocker would never converge. */
static const char *const RETIRE_REASON =
    "superseded module mapping retained: dispatch drain unconfirmed "
    "within the bounded window";

static _Atomic unsigned long g_retained;
/* Serialize count transitions with registry set/clear. The callback runs
 * unlocked since it can report individual releases and new retentions. */
static pthread_mutex_t g_retire_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long g_raise_epoch;
static hotswap_reclaim_fn g_reclaim_fn;
static void *g_reclaim_ctx;

unsigned long hotswap_retire_blocker_retained(void)
{
    return atomic_load(&g_retained);
}

void hotswap_retire_blocker_set_reclaimer(hotswap_reclaim_fn fn, void *ctx)
{
    pthread_mutex_lock(&g_retire_lock);
    g_reclaim_ctx = ctx;
    g_reclaim_fn = fn;
    pthread_mutex_unlock(&g_retire_lock);
}

/* Escape: one bounded reclaim retry. A reclaimer that reports "everything
 * drained" clears the blocker; anything else leaves it standing, because a
 * mapping that is still retained is still a live fault and saying otherwise
 * would be the silent stop this blocker exists to prevent. */
static void hotswap_reclaim_retry_escape(const struct blocker_snapshot *snap)
{
    (void)snap;
    pthread_mutex_lock(&g_retire_lock);
    hotswap_reclaim_fn fn = g_reclaim_fn;
    void *ctx = g_reclaim_ctx;
    unsigned long epoch = g_raise_epoch;
    pthread_mutex_unlock(&g_retire_lock);
    if (!fn) {
        LOG_WARN("hotswap.retire",
                 "escape %s: no reclaim path installed; the old module remains "
                 "loaded. Use a reviewed restart to release it",
                 HOTSWAP_RETIRE_ESCAPE_ACTION);
        return;
    }
    if (fn(ctx)) {
        pthread_mutex_lock(&g_retire_lock);
        if (epoch != g_raise_epoch) {
            pthread_mutex_unlock(&g_retire_lock);
            return; /* A newer retention owns the blocker now. */
        }
        atomic_store(&g_retained, 0UL);
        blocker_clear(HOTSWAP_RETIRE_UNDRAINED_BLOCKER_ID);
        pthread_mutex_unlock(&g_retire_lock);
        LOG_INFO("hotswap.retire",
                 "escape %s: every retained mapping reclaimed; old modules "
                 "have been released",
                 HOTSWAP_RETIRE_ESCAPE_ACTION);
        return;
    }
    LOG_WARN("hotswap.retire",
             "escape %s: reclaim retry did not drain every mapping "
             "(retained=%lu); old modules remain loaded. If cleanup remains "
             "blocked, use a reviewed restart to release them",
             HOTSWAP_RETIRE_ESCAPE_ACTION, atomic_load(&g_retained));
}

void hotswap_retire_blocker_register_escape(void)
{
    if (blocker_lookup_escape(HOTSWAP_RETIRE_ESCAPE_ACTION))
        return;  /* already registered — idempotent by design */
    /* Registered with the literal, not HOTSWAP_RETIRE_ESCAPE_ACTION: the
     * gates (check-blocker-escape-registered, check-blocker-remedy's
     * ESCAPE(...) row resolution) match the literal at the registration
     * site, same as chain_activation_service.c's "activation_drive_connect".
     * The macro above is the single definition every other use reads. */
    (void)blocker_register_escape("hotswap_reclaim_retry",
                                  hotswap_reclaim_retry_escape);
}

void hotswap_retire_blocker_raise(void)
{
    /* Self-registering: the escape is armed by the raise that needs it, so
     * there is no boot-order coupling to forget and no window where a live
     * blocker names an action the sweep cannot resolve. Idempotent. */
    hotswap_retire_blocker_register_escape();

    struct blocker_record r;
    if (!blocker_init(&r, HOTSWAP_RETIRE_UNDRAINED_BLOCKER_ID,
                      "hotswap.activate", BLOCKER_DEPENDENCY, RETIRE_REASON))
        return;  /* blocker_init already logged via LOG_FAIL */
    r.escape_deadline_secs = HOTSWAP_RETIRE_ESCAPE_DEADLINE_SECS;
    snprintf(r.escape_action, sizeof(r.escape_action), "%s",
             HOTSWAP_RETIRE_ESCAPE_ACTION);
    r.retry_budget = -1;  /* the reclaim retry is never auto-expired */
    pthread_mutex_lock(&g_retire_lock);
    g_raise_epoch++;
    atomic_fetch_add(&g_retained, 1UL);
    (void)blocker_set(&r);
    pthread_mutex_unlock(&g_retire_lock);
}

void hotswap_retire_blocker_note_reclaimed(void)
{
    pthread_mutex_lock(&g_retire_lock);
    if (atomic_load(&g_retained) && atomic_fetch_sub(&g_retained, 1UL) == 1)
        blocker_clear(HOTSWAP_RETIRE_UNDRAINED_BLOCKER_ID);
    pthread_mutex_unlock(&g_retire_lock);
}

void hotswap_retire_blocker_reset_for_testing(void)
{
    atomic_store(&g_retained, 0UL);
    hotswap_retire_blocker_set_reclaimer(NULL, NULL);
}
