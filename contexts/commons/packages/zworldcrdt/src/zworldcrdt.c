// SPDX-License-Identifier: Apache-2.0
#include "zworldcrdt/zworldcrdt.h"

#include <string.h>

int zcrdt_hlc_cmp(zcrdt_hlc a, zcrdt_hlc b)
{
    if (a.phys_ms != b.phys_ms) return a.phys_ms > b.phys_ms ? 1 : -1;
    if (a.logical != b.logical) return a.logical > b.logical ? 1 : -1;
    return (a.peer_id > b.peer_id) - (a.peer_id < b.peer_id);
}

zcrdt_status zcrdt_init(zcrdt_state *s, uint64_t peer_id, uint64_t max_drift_ms)
{
    if (!s) return ZCRDT_INVALID;
    *s = (zcrdt_state){0};
    if (!peer_id) return ZCRDT_INVALID;
    s->peer_id = peer_id;
    s->max_drift_ms = max_drift_ms;
    return ZCRDT_OK;
}

static bool ahead(const zcrdt_state *s, uint64_t time, uint64_t now)
{
    return time > now && time - now > s->max_drift_ms;
}

static zcrdt_status next_stamp(const zcrdt_state *s, uint64_t now, zcrdt_hlc *out)
{
    zcrdt_hlc h = s->clock;
    if (ahead(s, h.phys_ms, now)) return ZCRDT_DRIFT;
    if (now > h.phys_ms) {
        h.phys_ms = now;
        h.logical = 0;
    } else {
        if (h.logical == UINT64_MAX) return ZCRDT_OVERFLOW;
        ++h.logical;
    }
    h.peer_id = s->peer_id;
    *out = h;
    return ZCRDT_OK;
}

zcrdt_status zcrdt_tick(zcrdt_state *s, uint64_t now)
{
    if (!s || !s->peer_id) return ZCRDT_INVALID;
    return next_stamp(s, now, &s->clock);
}

static size_t position(const zcrdt_state *s, uint64_t key)
{
    size_t i = 0;
    while (i < s->count && s->records[i].key < key) ++i;
    return i;
}

const zcrdt_delta *zcrdt_find(const zcrdt_state *s, uint64_t key)
{
    if (!s) return NULL;
    size_t i = position(s, key);
    return i < s->count && s->records[i].key == key ? &s->records[i] : NULL;
}

// A put or delete starts a generation. Within one generation each writer
// owns a cumulative component, so replay never adds an increment twice.
static bool join(zcrdt_delta *a, const zcrdt_delta *b)
{
    int cmp = zcrdt_hlc_cmp(a->reset, b->reset);
    if (!cmp) cmp = (int)a->deleted - (int)b->deleted;
    if (!cmp) cmp = (a->value > b->value) - (a->value < b->value);
    if (cmp > 0) return false;
    if (cmp < 0) {
        *a = *b;
        return true;
    }
    bool changed = zcrdt_hlc_cmp(b->latest, a->latest) > 0;
    if (changed) a->latest = b->latest;
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i) {
        if (a->increments[i] < b->increments[i]) {
            a->increments[i] = b->increments[i];
            changed = true;
        }
    }
    return changed;
}

static bool valid(const zcrdt_delta *d)
{
    if (!d || !d->reset.peer_id || !d->latest.peer_id) return false;
    int cmp = zcrdt_hlc_cmp(d->latest, d->reset);
    if (cmp < 0 || (d->deleted && d->value)) return false;
    bool added = false;
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        if (d->increments[i]) added = true;
    if (!added) return cmp == 0;
    return !d->deleted && cmp > 0 && d->latest.peer_id <= ZCRDT_WRITERS
        && d->increments[d->latest.peer_id - 1] != 0;
}

static zcrdt_status enqueue(zcrdt_state *s, uint64_t key)
{
    for (size_t i = 0; i < s->pending_count; ++i)
        if (s->pending[i] == key) return ZCRDT_OK;
    if (s->pending_count == ZCRDT_PENDING) return ZCRDT_BACKPRESSURE;
    s->pending[s->pending_count++] = key;
    return ZCRDT_OK;
}

static zcrdt_status apply(zcrdt_state *s, zcrdt_delta d)
{
    size_t i = position(s, d.key);
    bool insert = i == s->count || s->records[i].key != d.key;
    if (insert && s->count == ZCRDT_KEYS) return ZCRDT_FULL;
    zcrdt_hlc observed = d.latest;
    bool changed = true;
    if (!insert) {
        zcrdt_delta current = s->records[i];
        changed = join(&current, &d);
        d = current;
    }
    if (changed) {
        zcrdt_status result = enqueue(s, d.key);
        if (result != ZCRDT_OK) return result;
        if (insert) {
            memmove(s->records + i + 1, s->records + i, (s->count - i) * sizeof d);
            ++s->count;
        }
        s->records[i] = d;
    }
    if (zcrdt_hlc_cmp(observed, s->clock) > 0) s->clock = observed;
    return ZCRDT_OK;
}

zcrdt_status zcrdt_merge_delta(zcrdt_state *s, const zcrdt_delta *d, uint64_t now)
{
    if (!s || !s->peer_id || !valid(d)) return ZCRDT_INVALID;
    if (ahead(s, d->latest.phys_ms, now)) return ZCRDT_DRIFT;
    if (zcrdt_hlc_cmp(d->latest, s->horizon) <= 0) return ZCRDT_EXPIRED;
    // A pruned generation cannot be revived by a post-checkpoint increment.
    if (zcrdt_hlc_cmp(d->reset, s->horizon) <= 0 && !zcrdt_find(s, d->key))
        return ZCRDT_EXPIRED;
    return apply(s, *d);
}

static zcrdt_status replace(zcrdt_state *s, uint64_t key, uint64_t value,
                            bool deleted, uint64_t now)
{
    if (!s || !s->peer_id) return ZCRDT_INVALID;
    zcrdt_delta d = {.key = key, .value = value, .deleted = deleted};
    zcrdt_status result = next_stamp(s, now, &d.reset);
    if (result != ZCRDT_OK) return result;
    d.latest = d.reset;
    return apply(s, d);
}

zcrdt_status zcrdt_put(zcrdt_state *s, uint64_t key, uint64_t value, uint64_t now)
{
    return replace(s, key, value, false, now);
}

zcrdt_status zcrdt_delete(zcrdt_state *s, uint64_t key, uint64_t now)
{
    return replace(s, key, 0, true, now);
}

zcrdt_status zcrdt_add(zcrdt_state *s, uint64_t key, uint64_t amount, uint64_t now)
{
    const zcrdt_delta *old = zcrdt_find(s, key);
    if (!old || old->deleted || !amount || !s->peer_id || s->peer_id > ZCRDT_WRITERS)
        return ZCRDT_INVALID;
    zcrdt_delta d = *old;
    uint64_t *part = &d.increments[s->peer_id - 1];
    if (amount > UINT64_MAX - *part) return ZCRDT_OVERFLOW;
    *part += amount;
    zcrdt_status result = next_stamp(s, now, &d.latest);
    if (result != ZCRDT_OK) return result;
    return apply(s, d);
}

zcrdt_status zcrdt_total(const zcrdt_delta *d, uint64_t *out)
{
    if (!out) return ZCRDT_INVALID;
    *out = 0;
    if (!valid(d) || d->deleted) return ZCRDT_INVALID;
    uint64_t total = d->value;
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i) {
        if (UINT64_MAX - total < d->increments[i]) return ZCRDT_OVERFLOW;
        total += d->increments[i];
    }
    *out = total;
    return ZCRDT_OK;
}

size_t zcrdt_diff_since(const zcrdt_state *s, zcrdt_hlc since, zcrdt_delta *out)
{
    size_t n = 0;
    if (!s || !out) return 0;
    for (size_t i = 0; i < s->count; ++i)
        if (zcrdt_hlc_cmp(s->records[i].latest, since) > 0) out[n++] = s->records[i];
    return n;
}

size_t zcrdt_drain(zcrdt_state *s, zcrdt_delta *out, size_t capacity)
{
    if (!s || !out) return 0;
    size_t n = capacity < s->pending_count ? capacity : s->pending_count;
    for (size_t i = 0; i < n; ++i) out[i] = *zcrdt_find(s, s->pending[i]);
    s->pending_count -= n;
    memmove(s->pending, s->pending + n, s->pending_count * sizeof *s->pending);
    return n;
}

zcrdt_status zcrdt_compact_epoch(zcrdt_state *s, zcrdt_hlc through)
{
    if (!s || !through.peer_id || zcrdt_hlc_cmp(through, s->clock) > 0
        || zcrdt_hlc_cmp(through, s->horizon) < 0) return ZCRDT_INVALID;
    if (s->pending_count) return ZCRDT_BACKPRESSURE;
    size_t n = 0;
    for (size_t i = 0; i < s->count; ++i) {
        const zcrdt_delta *d = &s->records[i];
        if (!d->deleted || zcrdt_hlc_cmp(d->reset, through) > 0)
            s->records[n++] = *d;
    }
    s->count = n;
    s->horizon = through;
    return ZCRDT_OK;
}

static uint64_t word(uint64_t hash, uint64_t x)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (x & 255)) * UINT64_C(1099511628211);
        x >>= 8;
    }
    return hash;
}

static uint64_t stamp(uint64_t hash, zcrdt_hlc h)
{
    return word(word(word(hash, h.phys_ms), h.logical), h.peer_id);
}

uint64_t zcrdt_state_digest(const zcrdt_state *s)
{
    if (!s) return 0;
    uint64_t hash = stamp(UINT64_C(14695981039346656037), s->horizon);
    hash = word(hash, s->count);
    for (size_t i = 0; i < s->count; ++i) {
        const zcrdt_delta *d = &s->records[i];
        hash = word(word(word(hash, d->key), d->value), d->deleted);
        hash = stamp(stamp(hash, d->reset), d->latest);
        for (size_t j = 0; j < ZCRDT_WRITERS; ++j) hash = word(hash, d->increments[j]);
    }
    return hash;
}

static bool checkpoint_record(const zcrdt_delta *d, size_t index, zcrdt_hlc horizon)
{
    if (!valid(d) || (index && d[-1].key >= d->key)) return false;
    return !d->deleted || zcrdt_hlc_cmp(d->reset, horizon) > 0;
}

static bool valid_horizon(zcrdt_hlc h)
{
    return h.peer_id || (!h.phys_ms && !h.logical);
}

zcrdt_status zcrdt_restore(zcrdt_state *s, zcrdt_hlc horizon, const zcrdt_delta *records,
                           size_t count, uint64_t digest, uint64_t now)
{
    if (!s || !s->peer_id || count > ZCRDT_KEYS || (count && !records))
        return ZCRDT_INVALID;
    if (!valid_horizon(horizon)) return ZCRDT_INVALID;
    if (zcrdt_hlc_cmp(horizon, s->horizon) < 0) return ZCRDT_EXPIRED;
    if (s->pending_count) return ZCRDT_BACKPRESSURE;
    zcrdt_state next = {.peer_id = s->peer_id, .max_drift_ms = s->max_drift_ms,
                        .clock = horizon, .horizon = horizon, .count = count};
    for (size_t i = 0; i < count; ++i) {
        const zcrdt_delta *d = records + i;
        if (!checkpoint_record(d, i, horizon)) return ZCRDT_INVALID;
        next.records[i] = *d;
        if (zcrdt_hlc_cmp(d->latest, next.clock) > 0) next.clock = d->latest;
    }
    if (ahead(s, next.clock.phys_ms, now)) return ZCRDT_DRIFT;
    if (zcrdt_state_digest(&next) != digest) return ZCRDT_INVALID;
    if (zcrdt_hlc_cmp(s->clock, next.clock) > 0) next.clock = s->clock;
    *s = next;
    return ZCRDT_OK;
}
