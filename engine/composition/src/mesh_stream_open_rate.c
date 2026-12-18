/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Bound inbound mesh stream OPEN cadence under the stream lane lock. */

#include "mesh_stream_internal.h"

#include <string.h>

/* Per-peer OPEN cadence. An authenticated peer may not make this node run
 * a service's admission work — pairing reads, spawns — faster than this. */
struct mesh_stream_open_rate {
    bool used;
    uint8_t peer_static[32];
    int64_t window_unix;
    uint32_t opens;
};
static struct mesh_stream_open_rate g_open_rate[MESH_STREAM_PER_PEER_MAX];
static struct mesh_stream_open_rate
    g_open_rate_paired[MESH_STREAM_PER_PEER_MAX];

/* Bounded per-peer OPEN cadence, evaluated before any service admission
 * work. Two tables, each one slot per peer: a peer whose OPEN has passed a
 * pairing-gated service's admission holds a slot in the paired table, every
 * other peer in the unpaired table. An unpaired peer can only ever fill the
 * unpaired table, so a flood of strangers can neither take a paired peer's
 * slot nor evict it, and the pairing reads the cadence protects stay
 * bounded by both tables' slots times the per-second allowance. */
static struct mesh_stream_open_rate *stream_rate_find(
    struct mesh_stream_open_rate *table, const uint8_t peer_static[32])
{
    for (size_t i = 0; i < MESH_STREAM_PER_PEER_MAX; i++)
        if (table[i].used &&
            memcmp(table[i].peer_static, peer_static, 32) == 0)
            return &table[i];
    return NULL;
}

/* A slot no live window needs: unused, else the one whose window ended
 * longest ago. NULL when every slot belongs to this second. */
static struct mesh_stream_open_rate *stream_rate_reusable(
    struct mesh_stream_open_rate *table, int64_t now_unix)
{
    struct mesh_stream_open_rate *best = NULL;
    for (size_t i = 0; i < MESH_STREAM_PER_PEER_MAX; i++) {
        struct mesh_stream_open_rate *r = &table[i];
        if (!r->used)
            return r;
        if (r->window_unix != now_unix &&
            (!best || r->window_unix < best->window_unix))
            best = r;
    }
    return best;
}

static bool stream_rate_charge(struct mesh_stream_open_rate *r,
                               int64_t now_unix, uint32_t limit)
{
    if (now_unix != r->window_unix) {
        r->window_unix = now_unix;
        r->opens = 0;
    }
    if (r->opens >= limit)
        return false;
    r->opens++;
    return true;
}

/* Pairing reads shared by every peer that holds no cadence slot, per
 * second. Only OPENs that reach a pairing read spend it. */
static struct {
    int64_t window_unix;
    uint32_t reads;
} g_open_overflow;

bool mesh_stream_open_overflow_charge_locked(int64_t now_unix)
{
    if (now_unix != g_open_overflow.window_unix) {
        g_open_overflow.window_unix = now_unix;
        g_open_overflow.reads = 0;
    }
    if (g_open_overflow.reads >= MESH_STREAM_OPEN_OVERFLOW_PER_SECOND)
        return false;
    g_open_overflow.reads++;
    return true;
}

/* Cadence for one inbound OPEN. A peer with a slot is charged there. A
 * peer with none takes a free or expired unpaired slot. When the unpaired
 * table has none either, the OPEN is not refused here: `*overflow` is set,
 * and the service stage lets it through a pairing read charged to the
 * shared overflow budget, so strangers filling the table cannot lock out
 * a paired peer. No state is kept for an overflow peer. */
bool mesh_stream_open_admit_locked(const uint8_t peer_static[32],
                                     int64_t now_unix, bool *overflow)
{
    *overflow = false;
    struct mesh_stream_open_rate *r =
        stream_rate_find(g_open_rate_paired, peer_static);
    if (r)
        return stream_rate_charge(r, now_unix,
                                  MESH_STREAM_PAIRED_OPEN_RATE_PER_SECOND);
    r = stream_rate_find(g_open_rate, peer_static);
    if (r)
        return stream_rate_charge(r, now_unix,
                                  MESH_STREAM_OPEN_RATE_PER_SECOND);
    r = stream_rate_reusable(g_open_rate, now_unix);
    if (!r) {
        *overflow = true;
        return true;
    }
    memset(r, 0, sizeof(*r));
    r->used = true;
    memcpy(r->peer_static, peer_static, 32);
    r->window_unix = now_unix;
    r->opens = 1;
    return true;
}

/* The peer's OPEN passed a pairing-gated service's admission: move its
 * cadence slot, count and all, to the paired table. When every paired slot
 * belongs to this second the peer simply stays where it is. */
void mesh_stream_open_promote_locked(const uint8_t peer_static[32],
                                       int64_t now_unix)
{
    if (stream_rate_find(g_open_rate_paired, peer_static))
        return;
    struct mesh_stream_open_rate *from =
        stream_rate_find(g_open_rate, peer_static);
    struct mesh_stream_open_rate *to =
        stream_rate_reusable(g_open_rate_paired, now_unix);
    if (!to)
        return;
    if (from) {
        *to = *from;
        memset(from, 0, sizeof(*from));
        return;
    }
    /* An overflow OPEN proved the pairing: it takes a paired slot, its
     * cadence count starting at this OPEN. */
    memset(to, 0, sizeof(*to));
    to->used = true;
    memcpy(to->peer_static, peer_static, 32);
    to->window_unix = now_unix;
    to->opens = 1;
}

void mesh_stream_open_demote_locked(const uint8_t peer_static[32],
                                      int64_t now_unix)
{
    struct mesh_stream_open_rate *from =
        stream_rate_find(g_open_rate_paired, peer_static);
    if (!from)
        return;
    struct mesh_stream_open_rate *to =
        stream_rate_reusable(g_open_rate, now_unix);
    if (to)
        *to = *from;
    memset(from, 0, sizeof(*from));
}

void mesh_stream_open_rate_clear_locked(void)
{
    memset(&g_open_overflow, 0, sizeof(g_open_overflow));
    memset(g_open_rate, 0, sizeof(g_open_rate));
    memset(g_open_rate_paired, 0, sizeof(g_open_rate_paired));
}
