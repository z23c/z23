/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"

#include <string.h>

static int word_compare(uint64_t a, uint64_t b)
{
    return (a > b) - (a < b);
}

static int semantic_compare(const zcp_patch *a, const zcp_patch *b)
{
    int cmp = word_compare(a->flags & ~ZCP_ANCHORED_TOMBSTONE,
                           b->flags & ~ZCP_ANCHORED_TOMBSTONE);
    if (cmp) return cmp;
    cmp = word_compare(a->subject_id, b->subject_id);
    if (cmp) return cmp;
    cmp = word_compare(a->structure, b->structure);
    if (cmp) return cmp;
    cmp = word_compare(a->property, b->property);
    if (cmp) return cmp;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t av, bv;
        memcpy(&av, &a->transform.position[i], 8);
        memcpy(&bv, &b->transform.position[i], 8);
        cmp = word_compare(av, bv);
        if (cmp) return cmp;
        memcpy(&av, &a->transform.scale[i], 8);
        memcpy(&bv, &b->transform.scale[i], 8);
        cmp = word_compare(av, bv);
        if (cmp) return cmp;
    }
    for (size_t i = 0; i < 4; ++i) {
        uint64_t av, bv;
        memcpy(&av, &a->transform.rotation[i], 8);
        memcpy(&bv, &b->transform.rotation[i], 8);
        cmp = word_compare(av, bv);
        if (cmp) return cmp;
    }
    return memcmp(a->asset_hash, b->asset_hash, ZAG_HASH_LEN);
}

int zcp_patch_compare(const zcp_patch *a, const zcp_patch *b)
{
    int cmp = zcrdt_hlc_cmp(a->delta.reset, b->delta.reset);
    if (cmp) return cmp;
    cmp = (int)a->delta.deleted - (int)b->delta.deleted;
    if (cmp) return cmp;
    cmp = word_compare(a->delta.value, b->delta.value);
    return cmp ? cmp : semantic_compare(a, b);
}

static bool is_base_entity(const zcp_base_cell *base, uint64_t id)
{
    bool found;
    (void)zcp_base_position(base, id, &found);
    return found;
}

static bool should_anchor(const zcp_overlay *o, const zcp_patch *p, zcrdt_hlc horizon)
{
    return p->delta.deleted && is_base_entity(o->base, p->delta.key) &&
           ((p->flags & ZCP_ANCHORED_TOMBSTONE) ||
            zcrdt_hlc_cmp(p->delta.reset, horizon) <= 0);
}

static const zcp_patch *take_patch(const zcp_overlay *o, size_t *index, uint64_t id)
{
    if (*index == o->count || o->patches[*index].delta.key != id) return NULL;
    return &o->patches[(*index)++];
}

static uint64_t patch_key(const zcp_overlay *o, size_t index)
{
    return o && index < o->count ? o->patches[index].delta.key : UINT64_MAX;
}

static zcp_patch select_patch(const zcp_overlay *o, const zcp_patch *a,
                              const zcp_patch *b, zcrdt_hlc horizon)
{
    const zcp_patch *winner = a ? a : b;
    if (a && b) {
        int cmp = zcp_patch_compare(a, b);
        /* Preserve a legacy anchor on a tie, regardless of merge direction. */
        if (cmp < 0 || (cmp == 0 && (b->flags & ZCP_ANCHORED_TOMBSTONE))) winner = b;
    }
    zcp_patch result = *winner;
    if (should_anchor(o, winner, horizon)) result.flags = ZCP_ANCHORED_TOMBSTONE;
    return result;
}

static bool stale_spawn(const zcp_patch *patch, const zcp_overlay *source,
                        const zcp_overlay *checkpoint)
{
    /* An absent key in a newer checkpoint covers older spawn generations. */
    return checkpoint && (patch->flags & ZCP_IS_SPAWN) && !patch->delta.deleted &&
           zcrdt_hlc_cmp(source->crdt.horizon, checkpoint->crdt.horizon) < 0 &&
           zcrdt_hlc_cmp(patch->delta.reset, checkpoint->crdt.horizon) <= 0;
}

static zcp_status union_patches(const zcp_overlay *a, const zcp_overlay *b,
                                zcrdt_hlc horizon, zcp_patch *out,
                                size_t capacity, size_t *count)
{
    size_t ai = 0, bi = 0, n = 0;
    size_t ac = a->count, bc = b ? b->count : 0;
    while (ai < ac || bi < bc) {
        uint64_t aid = patch_key(a, ai);
        uint64_t bid = patch_key(b, bi);
        uint64_t id = aid < bid ? aid : bid;
        const zcp_patch *ap = take_patch(a, &ai, id);
        const zcp_patch *bp = b ? take_patch(b, &bi, id) : NULL;
        if (!bp && stale_spawn(ap, a, b)) continue;
        if (!ap && stale_spawn(bp, b, a)) continue;
        if (n == capacity) return ZCP_ERR_FULL;
        out[n++] = select_patch(a, ap, bp, horizon);
    }
    *count = n;
    return ZCP_OK;
}

static zcp_status add_regular(zcp_overlay *staged, const zcp_overlay *o,
                              uint64_t now_ms)
{
    for (size_t i = 0; i < o->count; ++i) {
        const zcp_patch *p = &o->patches[i];
        if (p->flags & ZCP_ANCHORED_TOMBSTONE) continue;
        bool found;
        size_t at = zcp_patch_position(staged, p->delta.key, &found);
        if (!found || (staged->patches[at].flags & ZCP_ANCHORED_TOMBSTONE)) continue;
        zcrdt_status status = zcrdt_merge_delta(&staged->crdt, &p->delta, now_ms);
        if (status != ZCRDT_OK) return zcp_from_crdt(status);
    }
    return ZCP_OK;
}

static zcp_status normalize_crdt(zcrdt_state *crdt, zcrdt_hlc through)
{
    zcrdt_delta drained[ZCP_MAX_PATCHES];
    (void)zcrdt_drain(crdt, drained, ZCP_MAX_PATCHES);
    if (!through.peer_id && !through.phys_ms && !through.logical) return ZCP_OK;
    return zcp_from_crdt(zcrdt_compact_epoch(crdt, through));
}

static zcp_status synchronize(zcp_overlay *staged, zcrdt_hlc through)
{
    zcp_status status = normalize_crdt(&staged->crdt, through);
    if (status != ZCP_OK) return status;
    size_t n = 0;
    for (size_t i = 0; i < staged->count; ++i) {
        zcp_patch p = staged->patches[i];
        if (!(p.flags & ZCP_ANCHORED_TOMBSTONE)) {
            const zcrdt_delta *delta = zcrdt_find(&staged->crdt, p.delta.key);
            if (!delta) {
                if (!p.delta.deleted) return ZCP_ERR_CRDT;
                continue;
            }
            p.delta = *delta;
        }
        if (!zcp_patch_valid(staged, &p)) return ZCP_ERR_CORRUPT;
        staged->patches[n++] = p;
    }
    staged->count = n;
    return ZCP_OK;
}

static zcp_status stage(zcp_overlay *o, const zcp_overlay *peer,
                        zcrdt_hlc through, zcp_patch *scratch,
                        size_t capacity, uint64_t now_ms,
                        zcp_overlay *staged)
{
    size_t count = 0;
    zcp_status status = union_patches(o, peer, through, scratch, capacity, &count);
    if (status != ZCP_OK) return status;
    if (count > o->capacity) return ZCP_ERR_FULL;
    *staged = *o;
    staged->patches = scratch;
    staged->count = count;
    if (zcrdt_init(&staged->crdt, o->crdt.peer_id,
                   o->crdt.max_drift_ms) != ZCRDT_OK) return ZCP_ERR_CRDT;
    status = add_regular(staged, o, now_ms);
    if (status == ZCP_OK && peer)
        status = add_regular(staged, peer, now_ms);
    if (status != ZCP_OK) return status;
    staged->crdt.clock = o->crdt.clock;
    if (peer && zcrdt_hlc_cmp(peer->crdt.clock, staged->crdt.clock) > 0)
        staged->crdt.clock = peer->crdt.clock;
    return synchronize(staged, through);
}

static bool scratch_alias(const zcp_overlay *o, const zcp_overlay *peer,
                          const zcp_patch *scratch, size_t scratch_capacity)
{
    uintptr_t begin = (uintptr_t)scratch;
    uintptr_t end = begin + scratch_capacity * sizeof *scratch;
    uintptr_t ob = (uintptr_t)o->patches;
    if (begin < ob + o->capacity * sizeof *scratch && ob < end) return true;
    if (!peer) return false;
    uintptr_t pb = (uintptr_t)peer->patches;
    return begin < pb + peer->capacity * sizeof *scratch && pb < end;
}

static bool entity_changed(const zcp_entity *a, const zcp_entity *b)
{
    return a->entity_id != b->entity_id || a->subject_id != b->subject_id ||
           a->structure != b->structure || a->property != b->property ||
           memcmp(&a->transform, &b->transform, sizeof a->transform) ||
           memcmp(a->asset_hash, b->asset_hash, ZAG_HASH_LEN);
}

static size_t changed_subjects(const zcp_overlay *o, const zcp_overlay *staged,
                               uint32_t *subjects)
{
    size_t count = 0, oi = 0, si = 0;
    while (oi < o->count || si < staged->count) {
        uint64_t old_key = patch_key(o, oi), new_key = patch_key(staged, si);
        uint64_t id = old_key < new_key ? old_key : new_key;
        oi += id == old_key;
        si += id == new_key;
        zcp_entity before, after;
        bool present;
        (void)zcp_resolve(o, id, &before, &present);
        (void)zcp_resolve(staged, id, &after, &present);
        if (!entity_changed(&before, &after)) continue;
        if (before.subject_id) subjects[count++] = before.subject_id;
        if (after.subject_id && after.subject_id != before.subject_id)
            subjects[count++] = after.subject_id;
    }
    return count;
}

static zcp_status commit_stage(zcp_overlay *o, zcp_overlay *staged,
                               zcp_effects *effects)
{
    if (zcp_overlay_digest(o) == zcp_overlay_digest(staged)) return ZCP_OK;
    uint32_t subjects[3 * ZCP_MAX_PATCHES];
    size_t count = effects ? changed_subjects(o, staged, subjects) : 0;
    zcp_status status = zcp_dirty_with_effects(o, subjects, count, effects);
    if (status != ZCP_OK) return status;
    memcpy(o->patches, staged->patches, staged->count * sizeof *o->patches);
    o->count = staged->count;
    o->crdt = staged->crdt;
    return ZCP_OK;
}

zcp_status zcp_merge(zcp_overlay *o, const zcp_overlay *peer,
                     zcp_patch *scratch, size_t scratch_capacity,
                     uint64_t now_ms, zcp_effects *effects)
{
    zcp_clear_effects(effects);
    if (!zcp_overlay_valid(o) || !zcp_overlay_valid(peer) || !scratch ||
        !zcp_coord_equal(o->coord, peer->coord) ||
        memcmp(o->base_hash, peer->base_hash, ZAG_HASH_LEN)) return ZCP_ERR_ARG;
    if (o == peer) return ZCP_OK;
    if (scratch_alias(o, peer, scratch, scratch_capacity)) return ZCP_ERR_ARG;
    zcrdt_hlc through = zcrdt_hlc_cmp(o->crdt.horizon, peer->crdt.horizon) >= 0 ?
                        o->crdt.horizon : peer->crdt.horizon;
    zcp_overlay staged;
    zcp_status status = stage(o, peer, through, scratch, scratch_capacity,
                              now_ms, &staged);
    return status == ZCP_OK ? commit_stage(o, &staged, effects) : status;
}

zcp_status zcp_compact(zcp_overlay *o, zcrdt_hlc through,
                       zcp_patch *scratch, size_t scratch_capacity)
{
    if (!zcp_overlay_valid(o) || !scratch || !through.peer_id ||
        zcrdt_hlc_cmp(through, o->crdt.clock) > 0 ||
        zcrdt_hlc_cmp(through, o->crdt.horizon) < 0 ||
        scratch_alias(o, NULL, scratch, scratch_capacity))
        return ZCP_ERR_ARG;
    zcp_overlay staged;
    zcp_status status = stage(o, NULL, through, scratch, scratch_capacity,
                              o->crdt.clock.phys_ms, &staged);
    return status == ZCP_OK ? commit_stage(o, &staged, NULL) : status;
}
