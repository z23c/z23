/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpeerratio/zpeerratio.h"

#include <stdckdint.h>
#include <string.h>

#define ZPR_NONE UINT32_MAX

/* Every table index is a uint32_t and ZPR_NONE marks "no entry", so the
 * capacity can never reach the sentinel. */
static_assert(ZPR_MAX_PEERS < ZPR_NONE, "ZPR_NONE must stay out of the index range");

static uint64_t min_u64(uint64_t a, uint64_t b)
{ return a < b ? a : b; }

/* A 64-bit byte count times 1000 fits in 74 bits. Apply any penalty
 * before narrowing so a large earned allowance is never truncated early. */
static uint64_t milli_div(uint64_t up, uint64_t down, uint32_t penalty)
{
    if (!down) return up ? UINT64_MAX : 0;
    if (penalty >= 74u) return 0;
    typedef unsigned _BitInt(74) wide;
    wide value = ((wide)up * 1000u / down) >> penalty;
    return value > UINT64_MAX ? UINT64_MAX : (uint64_t)value;
}

static uint32_t peer_ratio(const struct zpr_peer *p)
{
    if (p->faults >= 32u) return 0;
    uint64_t ratio = milli_div(p->uploaded, p->downloaded, 0);
    return (uint32_t)min_u64(ratio, UINT32_MAX) >> p->faults;
}

/* Bytes the peer may still take: up to the grace line, or as far as its
 * uploads keep it at min_ratio_milli (halved per fault). */
static uint64_t allowance(const struct zpr_ledger *l, const struct zpr_peer *p)
{
    uint64_t limit = UINT64_MAX;
    if (p->slot == ZPR_SLOT_OPTIMISTIC) limit = l->cfg.grace_bytes;
    else if (l->cfg.min_ratio_milli) {
        limit = milli_div(p->uploaded, l->cfg.min_ratio_milli, p->faults);
        if (limit < l->cfg.grace_bytes) limit = l->cfg.grace_bytes;
    }
    return limit > p->downloaded ? limit - p->downloaded : 0;
}

static bool eligible(const struct zpr_ledger *l, const struct zpr_peer *p)
{
    return !p->cooldown_overflow && l->round >= p->cooldown_until &&
           allowance(l, p) != 0;
}

static bool ready(const struct zpr_ledger *l)
{ return l && l->cfg.global_bps_cap && l->peer_count <= ZPR_MAX_PEERS; }

static uint32_t find_peer(const struct zpr_ledger *l, const uint8_t *id)
{
    if (!ready(l) || !id) return ZPR_NONE;
    for (uint32_t i = 0; i < l->peer_count; ++i)
        if (memcmp(l->peers[i].id, id, ZPR_ID_BYTES) == 0) return i;
    return ZPR_NONE;
}

static uint32_t free_index(const struct zpr_ledger *l)
{
    if (l->peer_count < ZPR_MAX_PEERS) return l->peer_count;
    uint32_t best = ZPR_NONE;
    for (uint32_t i = 0; i < ZPR_MAX_PEERS; ++i) {
        const struct zpr_peer *p = &l->peers[i];
        if (p->uploaded || p->downloaded || p->faults ||
            p->slot != ZPR_SLOT_CHOKED)
            continue;
        if (best == ZPR_NONE || p->added_seq < l->peers[best].added_seq)
            best = i;
    }
    return best;
}

/* The peer's entry, created if needed; NULL when the table cannot take it. */
static struct zpr_peer *obtain(struct zpr_ledger *l, const uint8_t *id)
{
    if (!ready(l) || !id) return NULL;
    uint32_t i = find_peer(l, id);
    if (i != ZPR_NONE) return &l->peers[i];
    i = free_index(l);
    if (i == ZPR_NONE || l->next_seq == UINT64_MAX) return NULL;
    struct zpr_peer *p = &l->peers[i];
    *p = (struct zpr_peer){.added_seq = l->next_seq++};
    memcpy(p->id, id, ZPR_ID_BYTES);
    if (i == l->peer_count) ++l->peer_count;
    return p;
}

bool zpr_init(struct zpr_ledger *l, const struct zpr_config *cfg)
{
    if (!l) return false;
    struct zpr_config c = cfg ? *cfg : (struct zpr_config){0};
    memset(l, 0, sizeof(*l));
    if (!c.global_bps_cap || !c.peer_bps_cap || !c.grace_bytes ||
        !c.unchoke_slots || c.unchoke_slots > ZPR_MAX_PEERS)
        return false;
    l->cfg = c;
    return true;
}

bool zpr_add_peer(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES])
{ return obtain(l, id) != NULL; }

/* The sum is checked before obtain() so a rejection changes nothing. */
static bool record(struct zpr_ledger *l, const uint8_t *id, uint64_t bytes,
                   bool upload)
{
    uint32_t i = find_peer(l, id);
    uint64_t have = 0, sum;
    if (i != ZPR_NONE)
        have = upload ? l->peers[i].uploaded : l->peers[i].downloaded;
    if (!bytes || ckd_add(&sum, have, bytes)) return false;
    struct zpr_peer *p = obtain(l, id);
    if (!p) return false;
    if (!upload) { p->downloaded = sum; return true; }
    p->uploaded = sum;
    if (ckd_add(&p->recent_uploaded, p->recent_uploaded, bytes))
        p->recent_uploaded = UINT64_MAX;
    return true;
}

bool zpr_record_upload(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                       uint64_t bytes)
{ return record(l, id, bytes, true); }

bool zpr_record_download(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                         uint64_t bytes)
{ return record(l, id, bytes, false); }

bool zpr_record_fault(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES])
{
    struct zpr_peer *p = obtain(l, id);
    if (!p) return false;
    if (p->faults < UINT32_MAX) ++p->faults;
    uint32_t shift = p->faults < 16u ? p->faults : 16u; /* backoff cap */
    p->cooldown_overflow = ckd_add(&p->cooldown_until, l->round, UINT64_C(1) << shift);
    if (p->cooldown_overflow)
        p->cooldown_until = UINT64_MAX;
    p->slot = ZPR_SLOT_CHOKED;
    p->budget = 0;
    p->recent_uploaded = 0;
    return true;
}

bool zpr_peer_ratio_milli(const struct zpr_ledger *l,
                          const uint8_t id[ZPR_ID_BYTES], uint32_t *out)
{
    if (!out) return false;
    *out = 0;
    uint32_t i = find_peer(l, id);
    if (i == ZPR_NONE) return false;
    *out = peer_ratio(&l->peers[i]);
    return true;
}

bool zpr_peer_slot(const struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                   enum zpr_slot *out)
{
    if (!out) return false;
    *out = ZPR_SLOT_CHOKED;
    uint32_t i = find_peer(l, id);
    if (i == ZPR_NONE) return false;
    *out = l->peers[i].slot;
    return true;
}

/* Recent contribution first: a tiny upload gives a huge ratio for free, so
 * ratio alone must not displace peers who are actually sending. */
static bool outranks(const struct zpr_peer *a, const struct zpr_peer *b)
{
    if (a->recent_uploaded != b->recent_uploaded)
        return a->recent_uploaded > b->recent_uploaded;
    uint32_t ra = peer_ratio(a), rb = peer_ratio(b);
    if (ra != rb) return ra > rb;
    return a->uploaded > b->uploaded;
}

static uint32_t pick_reciprocal(const struct zpr_ledger *l)
{
    uint32_t best = ZPR_NONE;
    for (uint32_t i = 0; i < l->peer_count; ++i) {
        const struct zpr_peer *p = &l->peers[i];
        if (p->slot != ZPR_SLOT_CHOKED || !p->uploaded || !eligible(l, p))
            continue;
        if (best == ZPR_NONE || outranks(p, &l->peers[best])) best = i;
    }
    return best;
}

/* Round-robin over fault-free peers still inside the grace allowance. */
static uint32_t pick_optimistic(const struct zpr_ledger *l)
{
    for (uint32_t n = 0; n < l->peer_count; ++n) {
        uint32_t i = (l->next_optimistic + n) % l->peer_count;
        const struct zpr_peer *p = &l->peers[i];
        if (p->slot == ZPR_SLOT_CHOKED && !p->faults &&
            p->downloaded < l->cfg.grace_bytes && eligible(l, p))
            return i;
    }
    return ZPR_NONE;
}

static void assign_budgets(struct zpr_ledger *l, const struct zpr_round *r)
{
    const struct zpr_config *c = &l->cfg;
    uint64_t probe = 0, share = 0;
    if (r->optimistic)
        probe = min_u64(c->peer_bps_cap,
                        c->global_bps_cap / (c->unchoke_slots + 1u));
    if (r->optimistic && !probe) probe = 1;
    if (r->reciprocal)
        share = min_u64(c->peer_bps_cap,
                        (c->global_bps_cap - probe) / r->reciprocal);
    for (uint32_t i = 0; i < l->peer_count; ++i) {
        struct zpr_peer *p = &l->peers[i];
        if (p->slot == ZPR_SLOT_RECIPROCAL)
            p->budget = share;
        else if (p->slot == ZPR_SLOT_OPTIMISTIC)
            p->budget = probe;
    }
}

bool zpr_schedule_round(struct zpr_ledger *l, struct zpr_round *out)
{
    if (out) *out = (struct zpr_round){0};
    if (!out || !ready(l) || l->round == UINT64_MAX) return false;
    ++l->round;
    l->tokens = l->cfg.global_bps_cap;
    for (uint32_t i = 0; i < l->peer_count; ++i) {
        l->peers[i].slot = ZPR_SLOT_CHOKED;
        l->peers[i].budget = 0;
    }
    while (out->reciprocal < l->cfg.unchoke_slots &&
           out->reciprocal < l->tokens) {
        uint32_t i = pick_reciprocal(l);
        if (i == ZPR_NONE) break;
        l->peers[i].slot = ZPR_SLOT_RECIPROCAL;
        ++out->reciprocal;
    }
    uint32_t i = ZPR_NONE;
    if (l->tokens > out->reciprocal)
        i = pick_optimistic(l);
    if (i != ZPR_NONE) {
        l->peers[i].slot = ZPR_SLOT_OPTIMISTIC;
        l->next_optimistic = i + 1u;
        out->optimistic = 1;
    }
    assign_budgets(l, out);
    for (i = 0; i < l->peer_count; ++i)
        l->peers[i].recent_uploaded = 0;
    return true;
}

bool zpr_admit_request(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                       uint64_t bytes, uint64_t *granted)
{
    if (!granted) return false;
    *granted = 0;
    uint32_t i = find_peer(l, id);
    if (i == ZPR_NONE) return false;
    struct zpr_peer *p = &l->peers[i];
    if (p->slot == ZPR_SLOT_CHOKED || !eligible(l, p)) return false;
    uint64_t n = min_u64(min_u64(bytes, p->budget),
                         min_u64(l->tokens, allowance(l, p)));
    if (!n) return false;
    p->budget -= n;
    l->tokens -= n;
    p->downloaded += n;
    *granted = n;
    return true;
}

bool zpr_store_init(struct zpr_store *s, uint64_t quota_bytes)
{
    if (!s) return false;
    memset(s, 0, sizeof(*s));
    s->quota_bytes = quota_bytes;
    return quota_bytes != 0;
}

static bool store_ready(const struct zpr_store *s)
{ return s && s->quota_bytes && s->count <= ZPR_MAX_OBJECTS; }

static uint32_t find_object(const struct zpr_store *s, const uint8_t *root)
{
    for (uint32_t i = 0; i < s->count; ++i)
        if (memcmp(s->objects[i].root, root, ZPR_ID_BYTES) == 0) return i;
    return ZPR_NONE;
}

static uint32_t pick_victim(const struct zpr_store *s)
{
    uint32_t best = ZPR_NONE;
    for (uint32_t i = 0; i < s->count; ++i) {
        const struct zpr_object *o = &s->objects[i];
        if (o->pinned) continue;
        const struct zpr_object *b = best == ZPR_NONE ? NULL : &s->objects[best];
        if (!b || o->last_touch_tick < b->last_touch_tick ||
            (o->last_touch_tick == b->last_touch_tick &&
             o->rarity_score < b->rarity_score))
            best = i;
    }
    return best;
}

static void drop_object(struct zpr_store *s, uint32_t i,
                        struct zpr_evicted *evicted)
{
    memcpy(evicted->roots[evicted->count++], s->objects[i].root, ZPR_ID_BYTES);
    s->used_bytes -= s->objects[i].bytes;
    s->objects[i] = s->objects[--s->count];
}

/* Feasibility is decided before the first eviction: all or nothing. */
static bool make_room(struct zpr_store *s, uint64_t need, bool need_slot,
                      struct zpr_evicted *evicted)
{
    if (need > s->quota_bytes - s->pinned_bytes) return false;
    if (need_slot && s->count == ZPR_MAX_OBJECTS && pick_victim(s) == ZPR_NONE)
        return false;
    while (need > s->quota_bytes - s->used_bytes ||
           (need_slot && s->count == ZPR_MAX_OBJECTS)) {
        uint32_t i = pick_victim(s);
        if (i == ZPR_NONE) return false;
        drop_object(s, i, evicted);
    }
    return true;
}

bool zpr_store_evict_lru(struct zpr_store *s, uint64_t need_bytes,
                         struct zpr_evicted *evicted)
{
    if (!evicted) return false;
    memset(evicted, 0, sizeof(*evicted));
    return store_ready(s) && make_room(s, need_bytes, false, evicted);
}

bool zpr_store_admit(struct zpr_store *s, const uint8_t root[ZPR_ID_BYTES],
                     uint64_t bytes, uint32_t rarity_score, uint64_t tick,
                     struct zpr_evicted *evicted)
{
    if (!evicted) return false;
    memset(evicted, 0, sizeof(*evicted));
    if (!store_ready(s) || !root || !bytes) return false;
    uint32_t i = find_object(s, root);
    if (i != ZPR_NONE) {
        struct zpr_object *o = &s->objects[i];
        if (o->bytes != bytes) return false;
        o->rarity_score = rarity_score;
        if (tick > o->last_touch_tick)
            o->last_touch_tick = tick;
        return true;
    }
    if (!make_room(s, bytes, true, evicted)) return false;
    struct zpr_object *o = &s->objects[s->count++];
    *o = (struct zpr_object){.bytes = bytes, .last_touch_tick = tick,
                             .rarity_score = rarity_score};
    memcpy(o->root, root, ZPR_ID_BYTES);
    s->used_bytes += bytes;
    return true;
}

bool zpr_store_pin(struct zpr_store *s, const uint8_t root[ZPR_ID_BYTES],
                   bool pinned)
{
    if (!store_ready(s) || !root) return false;
    uint32_t i = find_object(s, root);
    if (i == ZPR_NONE) return false;
    struct zpr_object *o = &s->objects[i];
    if (o->pinned == pinned) return true;
    o->pinned = pinned;
    s->pinned_bytes = pinned ? s->pinned_bytes + o->bytes
                             : s->pinned_bytes - o->bytes;
    return true;
}
