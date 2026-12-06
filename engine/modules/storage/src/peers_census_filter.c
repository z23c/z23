/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * peers_census_filter - which census endpoints had a success appended by THIS
 * process, so peers_projection.c can prove a failed-dial frame folds to
 * nothing and skip appending it.
 *
 * Sibling TU of peers_projection.c. apply_census_observed() folds a
 * success=false observation as an UPDATE of an EXISTING node_census row; rows
 * are created only by success=true and never deleted. A failed dial with no
 * earlier success for its endpoint in the log is therefore a no-op on live
 * catch-up and on a rebuild from offset 0 alike. This file supplies one half
 * of that proof: every success appended through the bound log after the
 * binding was noted here before its append (peers_census_filter_note_success
 * runs first), so an endpoint absent here has no success at an offset at or
 * past the binding base. peers_projection.c supplies the other half: its
 * committed rows cover every offset below that base.
 *
 * Fail closed: a 64-bit key collision reads as "seen", and once the record
 * is full every endpoint reads as "seen" until the next rebind, so the emitter
 * appends exactly as it did before this filter existed.
 */

// one-result-type-ok:peers-census-filter-bookkeeping - no fallible surface.
// The record is fixed-size process memory; every call is infallible and the
// lookup answers with a sentinel, never a status.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "peers_census_filter.h"

#include "platform/thread_compat.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define CENSUS_SEEN_SLOTS 16384u
#define CENSUS_SEEN_MAX   8192u

static pthread_mutex_t g_census_lock = PTHREAD_MUTEX_INITIALIZER;
static event_log_t *g_census_log;      /* guarded by g_census_lock */
static uint64_t g_census_base;         /* guarded by g_census_lock */
static uint32_t g_census_seen_count;   /* guarded by g_census_lock */
static bool g_census_seen_full;        /* guarded by g_census_lock */
static uint64_t g_census_seen[CENSUS_SEEN_SLOTS];  /* 0 = empty slot */

void peers_census_filter_rebind(event_log_t *log)
{
    pthread_mutex_lock(&g_census_lock);
    if (log != g_census_log) {
        memset(g_census_seen, 0, sizeof(g_census_seen));
        g_census_seen_count = 0;
        g_census_seen_full = false;
        g_census_log = log;
        g_census_base = event_log_size(log);
    }
    pthread_mutex_unlock(&g_census_lock);
}

static uint64_t census_endpoint_key(const uint8_t ip[16], uint16_t port)
{
    uint64_t h = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < 16; i++) {
        h ^= ip[i];
        h *= UINT64_C(1099511628211);
    }
    h ^= (uint64_t)port;
    h *= UINT64_C(1099511628211);
    return h ? h : 1u;
}

/* Slot holding `key`, or the empty slot where it belongs. Lock held; the
 * table is never more than half full, so the probe always terminates. */
static size_t census_seen_slot(uint64_t key)
{
    size_t slot = (size_t)(key & (CENSUS_SEEN_SLOTS - 1u));
    while (g_census_seen[slot] && g_census_seen[slot] != key)
        slot = (slot + 1u) & (CENSUS_SEEN_SLOTS - 1u);
    return slot;
}

void peers_census_filter_note_success(event_log_t *log, const uint8_t ip[16],
                                      uint16_t port)
{
    if (!ip) return;
    uint64_t key = census_endpoint_key(ip, port);
    pthread_mutex_lock(&g_census_lock);
    if (log == g_census_log && !g_census_seen_full) {
        size_t slot = census_seen_slot(key);
        if (g_census_seen[slot] == 0 && g_census_seen_count >= CENSUS_SEEN_MAX)
            g_census_seen_full = true;
        else if (g_census_seen[slot] == 0) {
            g_census_seen[slot] = key;
            g_census_seen_count++;
        }
    }
    pthread_mutex_unlock(&g_census_lock);
}

uint64_t peers_census_filter_unseen_base(event_log_t *log, const uint8_t ip[16],
                                         uint16_t port)
{
    if (!log || !ip) return UINT64_MAX;
    uint64_t key = census_endpoint_key(ip, port);
    pthread_mutex_lock(&g_census_lock);
    bool maybe = log != g_census_log || g_census_seen_full ||
                 g_census_seen[census_seen_slot(key)] != 0;
    uint64_t base = maybe ? UINT64_MAX : g_census_base;
    pthread_mutex_unlock(&g_census_lock);
    return base;
}
