/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"

#include <math.h>
#include <string.h>

#define ZCP_COORD_MAX INT64_C(1099511627775)

bool zcp_coord_valid(zcell_coord c)
{
    return c.x >= -ZCP_COORD_MAX && c.x <= ZCP_COORD_MAX &&
           c.y >= -ZCP_COORD_MAX && c.y <= ZCP_COORD_MAX &&
           c.z >= -ZCP_COORD_MAX && c.z <= ZCP_COORD_MAX;
}

bool zcp_coord_equal(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

bool zcp_transform_valid(const zcp_transform *t)
{
    if (!t) return false;
    for (size_t i = 0; i < 3; ++i)
        if (!isfinite(t->position[i]) || !isfinite(t->scale[i]) ||
            t->scale[i] == 0.0) return false;
    for (size_t i = 0; i < 4; ++i)
        if (!isfinite(t->rotation[i])) return false;
    return true;
}

zcp_transform zcp_identity_transform(void)
{
    return (zcp_transform){.rotation = {0, 0, 0, 1}, .scale = {1, 1, 1}};
}

static bool entity_id_valid(uint64_t id)
{
    return id != 0 && id <= INT64_MAX;
}

bool zcp_base_valid(const zcp_base_cell *base)
{
    if (!base || !base->bytes || !base->byte_count ||
        !zcp_coord_valid(base->coord) || (base->entity_count && !base->entities))
        return false;
    for (size_t i = 0; i < base->entity_count; ++i) {
        const zcp_entity *e = &base->entities[i];
        if (!entity_id_valid(e->entity_id) || !zcp_transform_valid(&e->transform))
            return false;
        if (i && base->entities[i - 1].entity_id >= e->entity_id) return false;
    }
    return true;
}

size_t zcp_base_position(const zcp_base_cell *base, uint64_t id, bool *found)
{
    size_t lo = 0, hi = base->entity_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (base->entities[mid].entity_id < id) lo = mid + 1;
        else hi = mid;
    }
    *found = lo < base->entity_count && base->entities[lo].entity_id == id;
    return lo;
}

size_t zcp_patch_position(const zcp_overlay *o, uint64_t id, bool *found)
{
    size_t lo = 0, hi = o->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (o->patches[mid].delta.key < id) lo = mid + 1;
        else hi = mid;
    }
    *found = lo < o->count && o->patches[lo].delta.key == id;
    return lo;
}

static bool zero_semantics(const zcp_patch *p)
{
    const zcp_transform zero = {0};
    const uint8_t hash[ZAG_HASH_LEN] = {0};
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        if (p->delta.increments[i]) return false;
    return !p->structure && !p->property && !p->subject_id &&
           zcrdt_hlc_cmp(p->delta.latest, p->delta.reset) == 0 &&
           !memcmp(&p->transform, &zero, sizeof zero) &&
           !memcmp(p->asset_hash, hash, sizeof hash);
}

static bool patch_payload_valid(const zcp_patch *p)
{
    if ((p->flags & ZCP_HAS_TRANSFORM) && !zcp_transform_valid(&p->transform))
        return false;
    if (!(p->flags & ZCP_HAS_TRANSFORM) &&
        memcmp(&p->transform, &(zcp_transform){0}, sizeof(zcp_transform)))
        return false;
    if (!(p->flags & ZCP_HAS_STRUCTURE) && p->structure) return false;
    if (!(p->flags & ZCP_HAS_PROPERTY) && p->property) return false;
    if (!(p->flags & ZCP_HAS_ASSET) &&
        memcmp(p->asset_hash, &(uint8_t[ZAG_HASH_LEN]){0}, ZAG_HASH_LEN))
        return false;
    return true;
}

static bool patch_kind_valid(const zcp_patch *p, bool base)
{
    bool spawn = (p->flags & ZCP_IS_SPAWN) != 0;
    if (base == spawn) return false;
    if (p->delta.deleted) {
        uint32_t allowed = base ? ZCP_ANCHORED_TOMBSTONE : ZCP_IS_SPAWN;
        return !(p->flags & ~allowed) && zero_semantics(p);
    }
    const uint32_t spawn_fields = ZCP_HAS_TRANSFORM | ZCP_HAS_ASSET;
    return !(p->flags & ZCP_ANCHORED_TOMBSTONE) &&
           (!spawn || (p->flags & spawn_fields) == spawn_fields) &&
           patch_payload_valid(p);
}

bool zcp_patch_valid(const zcp_overlay *o, const zcp_patch *p)
{
    if (!entity_id_valid(p->delta.key) || (p->flags & ~ZCP_KNOWN_FLAGS) ||
        !p->delta.reset.peer_id || !p->delta.latest.peer_id ||
        zcrdt_hlc_cmp(p->delta.latest, p->delta.reset) < 0 ||
        p->delta.value != zcp_patch_fingerprint(p)) return false;
    bool base;
    (void)zcp_base_position(o->base, p->delta.key, &base);
    return patch_kind_valid(p, base);
}

bool zcp_overlay_ready(const zcp_overlay *o)
{
    return o && o->state == ZCP_LIVE && o->patches && o->capacity &&
           o->capacity <= ZCP_MAX_PATCHES && o->count <= o->capacity &&
           o->cells && o->base && o->crdt.peer_id &&
           zcp_coord_equal(o->coord, o->base->coord) &&
           !memcmp(o->base_hash, o->base->base_hash, ZAG_HASH_LEN);
}

bool zcp_overlay_valid(const zcp_overlay *o)
{
    if (!zcp_overlay_ready(o) || !zcp_base_valid(o->base)) return false;
    for (size_t i = 0; i < o->count; ++i) {
        if (!zcp_patch_valid(o, &o->patches[i])) return false;
        if (i && o->patches[i - 1].delta.key >= o->patches[i].delta.key)
            return false;
    }
    return true;
}

uint64_t zcp_hash_word(uint64_t hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

uint64_t zcp_hash_bytes(uint64_t hash, const uint8_t *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t hash_stamp(uint64_t hash, zcrdt_hlc stamp)
{
    hash = zcp_hash_word(hash, stamp.phys_ms);
    hash = zcp_hash_word(hash, stamp.logical);
    return zcp_hash_word(hash, stamp.peer_id);
}

static uint64_t hash_payload(uint64_t hash, const zcp_patch *p)
{
    hash = zcp_hash_word(hash, p->subject_id);
    hash = zcp_hash_word(hash, p->structure);
    hash = zcp_hash_word(hash, p->property);
    for (size_t i = 0; i < 3; ++i) {
        uint64_t position, scale;
        memcpy(&position, &p->transform.position[i], 8);
        memcpy(&scale, &p->transform.scale[i], 8);
        hash = zcp_hash_word(hash, position);
        hash = zcp_hash_word(hash, scale);
    }
    for (size_t i = 0; i < 4; ++i) {
        uint64_t rotation;
        memcpy(&rotation, &p->transform.rotation[i], 8);
        hash = zcp_hash_word(hash, rotation);
    }
    return zcp_hash_bytes(hash, p->asset_hash, ZAG_HASH_LEN);
}

uint64_t zcp_hash_patch(uint64_t hash, const zcp_patch *p)
{
    hash = zcp_hash_word(hash, p->delta.key);
    hash = zcp_hash_word(hash, p->delta.value);
    hash = hash_stamp(hash, p->delta.reset);
    hash = hash_stamp(hash, p->delta.latest);
    hash = zcp_hash_word(hash, p->delta.deleted);
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        hash = zcp_hash_word(hash, p->delta.increments[i]);
    return hash_payload(zcp_hash_word(hash, p->flags), p);
}

uint64_t zcp_patch_fingerprint(const zcp_patch *p)
{
    if (p->delta.deleted) return 0;
    uint64_t hash = zcp_hash_word(UINT64_C(14695981039346656037),
                                 p->flags & ~ZCP_ANCHORED_TOMBSTONE);
    return hash_payload(hash, p);
}

uint64_t zcp_overlay_digest(const zcp_overlay *o)
{
    if (!zcp_overlay_valid(o)) return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = zcp_hash_word(hash, (uint64_t)o->coord.x);
    hash = zcp_hash_word(hash, (uint64_t)o->coord.y);
    hash = zcp_hash_word(hash, (uint64_t)o->coord.z);
    hash = zcp_hash_bytes(hash, o->base_hash, ZAG_HASH_LEN);
    hash = zcp_hash_word(hash, zcrdt_state_digest(&o->crdt));
    hash = zcp_hash_word(hash, o->count);
    for (size_t i = 0; i < o->count; ++i)
        hash = zcp_hash_patch(hash, &o->patches[i]);
    return hash;
}

static void apply_patch(zcp_entity *e, const zcp_patch *p)
{
    e->entity_id = p->delta.key;
    if (p->subject_id) e->subject_id = p->subject_id;
    if (p->flags & ZCP_HAS_TRANSFORM) e->transform = p->transform;
    if (p->flags & ZCP_HAS_STRUCTURE) e->structure = p->structure;
    if (p->flags & ZCP_HAS_PROPERTY) e->property = p->property;
    if (p->flags & ZCP_HAS_ASSET)
        memcpy(e->asset_hash, p->asset_hash, ZAG_HASH_LEN);
}

void zcp_entity_from_patch(zcp_entity *out, const zcp_patch *patch)
{
    *out = (zcp_entity){0};
    apply_patch(out, patch);
}

zcp_status zcp_resolve(const zcp_overlay *o, uint64_t id, zcp_entity *out,
                       bool *present)
{
    if (!zcp_overlay_ready(o) || !out || !present) return ZCP_ERR_ARG;
    *out = (zcp_entity){0};
    *present = false;
    if (!entity_id_valid(id)) return ZCP_ERR_ENTITY;
    bool base_found, patch_found;
    size_t bi = zcp_base_position(o->base, id, &base_found);
    size_t pi = zcp_patch_position(o, id, &patch_found);
    if (patch_found && o->patches[pi].delta.deleted) return ZCP_OK;
    if (!base_found && (!patch_found || !(o->patches[pi].flags & ZCP_IS_SPAWN)))
        return ZCP_ERR_ENTITY;
    if (patch_found && (o->patches[pi].flags & ZCP_IS_SPAWN))
        zcp_entity_from_patch(out, &o->patches[pi]);
    else {
        *out = o->base->entities[bi];
        if (patch_found) apply_patch(out, &o->patches[pi]);
    }
    *present = true;
    return ZCP_OK;
}

static zcp_status emit_entity(zcp_entity *out, size_t capacity, size_t *count,
                              const zcp_entity *entity)
{
    if (*count == capacity) return ZCP_ERR_FULL;
    out[*count] = *entity;
    ++*count;
    return ZCP_OK;
}

zcp_status zcp_compose(const zcp_overlay *o, zcp_entity *out,
                       size_t capacity, size_t *count)
{
    if (!zcp_overlay_valid(o) || !out || !count) return ZCP_ERR_ARG;
    *count = 0;
    size_t bi = 0, pi = 0;
    while (bi < o->base->entity_count || pi < o->count) {
        uint64_t bid = bi < o->base->entity_count ? o->base->entities[bi].entity_id : UINT64_MAX;
        uint64_t pid = pi < o->count ? o->patches[pi].delta.key : UINT64_MAX;
        zcp_entity entity;
        bool present = false;
        if (bid <= pid) {
            entity = o->base->entities[bi++];
            present = true;
        }
        if (pid <= bid) {
            const zcp_patch *p = &o->patches[pi++];
            if (pid == bid) {
                if (p->delta.deleted) present = false;
                else apply_patch(&entity, p);
            } else if (!p->delta.deleted) {
                zcp_entity_from_patch(&entity, p);
                present = true;
            }
        }
        if (present) {
            zcp_status status = emit_entity(out, capacity, count, &entity);
            if (status != ZCP_OK) { *count = 0; return status; }
        }
    }
    return ZCP_OK;
}

zcp_status zcp_overlay_init(zcp_overlay *o, zcp_patch *patches, size_t capacity,
                            zcell_world *cells, const zcp_base_cell *base,
                            uint64_t peer_id, uint64_t max_drift_ms)
{
    if (!o || !patches || (void *)o == (void *)patches || !cells ||
        !capacity || capacity > ZCP_MAX_PATCHES || !peer_id ||
        !zcp_base_valid(base)) return ZCP_ERR_ARG;
    const zcell_record *record = zcell_find(cells, base->coord);
    if (!record || record->state < ZCELL_RESIDENT || record->state > ZCELL_DORMANT)
        return ZCP_ERR_STATE;
    uint8_t digest[ZAG_HASH_LEN];
    if (zag_sha3_256(base->bytes, base->byte_count, digest) != ZAG_OK)
        return ZCP_ERR_ASSET;
    if (memcmp(digest, base->base_hash, ZAG_HASH_LEN)) return ZCP_ERR_STALE_BASE;
    zcp_overlay next = {.patches = patches, .capacity = capacity, .cells = cells,
                        .base = base, .coord = base->coord, .state = ZCP_LIVE};
    memcpy(next.base_hash, base->base_hash, ZAG_HASH_LEN);
    if (zcrdt_init(&next.crdt, peer_id, max_drift_ms) != ZCRDT_OK) return ZCP_ERR_CRDT;
    memset(patches, 0, capacity * sizeof *patches);
    next.saved_digest = zcp_overlay_digest(&next);
    *o = next;
    return ZCP_OK;
}

zcp_status zcp_from_cell(int status)
{
    if (status == ZCELL_OK) return ZCP_OK;
    if (status == ZCELL_ERR_DIRTY) return ZCP_ERR_DIRTY;
    if (status == ZCELL_ERR_RANGE) return ZCP_ERR_RANGE;
    if (status == ZCELL_ERR_FULL || status == ZCELL_ERR_BUDGET) return ZCP_ERR_FULL;
    if (status == ZCELL_ERR_NOT_FOUND) return ZCP_ERR_NOT_FOUND;
    if (status == ZCELL_ERR_EXISTS) return ZCP_ERR_EXISTS;
    return ZCP_ERR_STATE;
}

zcp_status zcp_mark_dirty(zcp_overlay *o)
{
    zcp_status status = zcp_from_cell(zcell_mark_dirty(o->cells, o->coord));
    if (status == ZCP_OK) o->dirty = true;
    return status;
}

zcp_status zcp_evict(zcp_overlay *o)
{
    if (!zcp_overlay_valid(o)) return ZCP_ERR_ARG;
    const zcell_record *record = zcell_find(o->cells, o->coord);
    if (!record) return ZCP_ERR_NOT_FOUND;
    if (o->dirty || record->dirty) return ZCP_ERR_DIRTY;
    /* Run both transitions on a one-record world before publishing either. */
    size_t index = (size_t)(record - o->cells->records);
    zcell_record staged_record = *record;
    zcell_world staged = *o->cells;
    staged.records = &staged_record;
    staged.capacity = 1;
    zcp_status status = zcp_from_cell(zcell_transition(&staged, o->coord, ZCELL_EVICTING));
    if (status != ZCP_OK) return status;
    status = zcp_from_cell(zcell_transition(&staged, o->coord, ZCELL_UNLOADED));
    if (status != ZCP_OK) return status;
    o->cells->records[index] = staged_record;
    o->cells->resident_bytes = staged.resident_bytes;
    *o = (zcp_overlay){0};
    return ZCP_OK;
}
