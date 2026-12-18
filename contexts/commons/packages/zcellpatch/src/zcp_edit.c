/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"

#include <string.h>

zcp_status zcp_from_crdt(zcrdt_status status)
{
    switch (status) {
    case ZCRDT_OK: return ZCP_OK;
    case ZCRDT_INVALID: return ZCP_ERR_ARG;
    case ZCRDT_DRIFT: return ZCP_ERR_RANGE;
    case ZCRDT_OVERFLOW:
    case ZCRDT_FULL:
    case ZCRDT_BACKPRESSURE: return ZCP_ERR_FULL;
    case ZCRDT_EXPIRED: return ZCP_ERR_STATE;
    }
    return ZCP_ERR_CRDT;
}

static zcp_status asset_status(zag_status status)
{
    if (status == ZAG_OK) return ZCP_OK;
    if (status == ZAG_ERR_FULL || status == ZAG_ERR_RANGE) return ZCP_ERR_FULL;
    return ZCP_ERR_ASSET;
}

void zcp_clear_effects(zcp_effects *effects)
{
    if (!effects) return;
    effects->recook_count = 0;
    effects->light_count = 0;
}

static zcp_status emit_effects(const uint32_t *subjects, size_t count,
                               zcp_effects *effects)
{
    if (!effects || !count) return ZCP_OK;
    if (effects->graph) {
        if (!effects->recook) return ZCP_ERR_ARG;
        if (effects->recook_capacity < effects->graph->node_count) return ZCP_ERR_FULL;
        zag_status status = zag_dirty_recook(effects->graph, subjects, count,
                                             effects->recook,
                                             effects->recook_capacity,
                                             &effects->recook_count);
        if (status != ZAG_OK) return asset_status(status);
    }
    if (effects->lighting) {
        if (!effects->light_invalidations) return ZCP_ERR_ARG;
        if (effects->light_capacity < effects->lighting->tile_count) return ZCP_ERR_FULL;
        zag_status status = zag_lightdep_invalidate(effects->lighting, subjects, count, 1,
                                                    effects->light_invalidations,
                                                    effects->light_capacity,
                                                    &effects->light_count);
        if (status != ZAG_OK) return asset_status(status);
    }
    return ZCP_OK;
}

zcp_status zcp_emit_effects(uint32_t subject_id, zcp_effects *effects)
{
    zcp_clear_effects(effects);
    zcp_status status = emit_effects(&subject_id, subject_id != 0, effects);
    if (status != ZCP_OK) zcp_clear_effects(effects);
    return status;
}

zcp_status zcp_dirty_with_effects(zcp_overlay *o, const uint32_t *subjects,
                                  size_t count, zcp_effects *effects)
{
    const zcell_record *cell = zcell_find(o->cells, o->coord);
    bool cell_dirty = cell && cell->dirty;
    bool overlay_dirty = o->dirty;
    zcp_status status = zcp_mark_dirty(o);
    if (status != ZCP_OK) return status;
    status = emit_effects(subjects, count, effects);
    if (status != ZCP_OK) {
        if (!cell_dirty) (void)zcell_flush(o->cells, o->coord);
        o->dirty = overlay_dirty;
        zcp_clear_effects(effects);
    }
    return status;
}

static bool hash_present(const uint8_t hash[ZAG_HASH_LEN])
{
    const uint8_t zero[ZAG_HASH_LEN] = {0};
    return memcmp(hash, zero, ZAG_HASH_LEN) != 0;
}

static zcp_status mutation_valid(const zcp_mutation *m)
{
    if (!m || m->entity_id == 0 || m->entity_id > INT64_MAX) return ZCP_ERR_ARG;
    switch (m->operation) {
    case ZCP_MOVE:
        return zcp_transform_valid(&m->transform) ? ZCP_OK : ZCP_ERR_ARG;
    case ZCP_SPAWN:
        if (!m->subject_id || !hash_present(m->asset_hash)) return ZCP_ERR_ARG;
        return zcp_transform_valid(&m->transform) ? ZCP_OK : ZCP_ERR_ARG;
    case ZCP_STRUCTURE:
    case ZCP_DELETE:
    case ZCP_PROPERTY:
        return ZCP_OK;
    }
    return ZCP_ERR_ARG;
}

static uint32_t current_subject(const zcp_overlay *o,
                                bool base_found, size_t base_index,
                                bool patch_found, size_t patch_index)
{
    if (patch_found && o->patches[patch_index].subject_id)
        return o->patches[patch_index].subject_id;
    if (base_found) return o->base->entities[base_index].subject_id;
    return 0;
}

static zcp_status locate_editable(const zcp_overlay *o, const zcp_mutation *m,
                                  bool *base_found, size_t *base_index,
                                  bool *patch_found, size_t *patch_index)
{
    *base_index = zcp_base_position(o->base, m->entity_id, base_found);
    *patch_index = zcp_patch_position(o, m->entity_id, patch_found);
    bool live = *patch_found && !o->patches[*patch_index].delta.deleted;
    if (m->operation == ZCP_SPAWN) {
        if (*base_found || live) return ZCP_ERR_EXISTS;
        return ZCP_OK;
    }
    if (!*base_found && !live) return ZCP_ERR_ENTITY;
    if (*patch_found && o->patches[*patch_index].delta.deleted)
        return ZCP_ERR_ENTITY;
    return ZCP_OK;
}

static void make_patch(zcp_patch *next, const zcp_mutation *m, uint32_t subject)
{
    if (m->operation == ZCP_DELETE) {
        *next = (zcp_patch){.delta = {.key = m->entity_id, .deleted = true},
                            .flags = next->flags & ZCP_IS_SPAWN};
        return;
    }
    next->subject_id = subject;
    switch (m->operation) {
    case ZCP_MOVE:
        next->transform = m->transform;
        next->flags |= ZCP_HAS_TRANSFORM;
        break;
    case ZCP_STRUCTURE:
        next->structure = m->structure;
        next->flags |= ZCP_HAS_STRUCTURE;
        break;
    case ZCP_SPAWN:
        next->delta.deleted = false;
        next->transform = m->transform;
        next->structure = m->structure;
        next->property = m->property;
        memcpy(next->asset_hash, m->asset_hash, ZAG_HASH_LEN);
        next->flags = ZCP_IS_SPAWN | ZCP_HAS_TRANSFORM | ZCP_HAS_ASSET;
        if (m->structure) next->flags |= ZCP_HAS_STRUCTURE;
        if (m->property) next->flags |= ZCP_HAS_PROPERTY;
        break;
    case ZCP_PROPERTY:
        next->property = m->property;
        next->flags |= ZCP_HAS_PROPERTY;
        if (hash_present(m->asset_hash)) {
            memcpy(next->asset_hash, m->asset_hash, ZAG_HASH_LEN);
            next->flags |= ZCP_HAS_ASSET;
        }
        break;
    case ZCP_DELETE:
        break;
    }
    next->delta.value = zcp_patch_fingerprint(next);
}

zcp_status zcp_edit(zcp_overlay *o, const zcp_mutation *m, uint64_t now_ms,
                    zcp_effects *effects)
{
    zcp_clear_effects(effects);
    if (!zcp_overlay_valid(o)) return ZCP_ERR_ARG;
    zcp_status status = mutation_valid(m);
    if (status != ZCP_OK) return status;
    bool base_found, patch_found;
    size_t base_index, patch_index;
    status = locate_editable(o, m, &base_found, &base_index, &patch_found, &patch_index);
    if (status != ZCP_OK) return status;
    if (!patch_found && o->count == o->capacity) return ZCP_ERR_FULL;
    zcp_patch next = patch_found ? o->patches[patch_index] :
                     (zcp_patch){.delta = {.key = m->entity_id}};
    uint32_t old_subject = current_subject(o, base_found, base_index,
                                           patch_found, patch_index);
    uint32_t subject = m->subject_id ? m->subject_id : old_subject;
    make_patch(&next, m, subject);
    zcrdt_state crdt = o->crdt;
    zcrdt_status crdt_status = m->operation == ZCP_DELETE ?
        zcrdt_delete(&crdt, next.delta.key, now_ms) :
        zcrdt_put(&crdt, next.delta.key, next.delta.value, now_ms);
    if (crdt_status != ZCRDT_OK) return zcp_from_crdt(crdt_status);
    uint32_t subjects[2];
    size_t count = 0;
    if (old_subject) subjects[count++] = old_subject;
    if (next.subject_id && next.subject_id != old_subject)
        subjects[count++] = next.subject_id;
    status = zcp_dirty_with_effects(o, subjects, count, effects);
    if (status != ZCP_OK) return status;
    next.delta = *zcrdt_find(&crdt, next.delta.key);
    if (!patch_found) {
        memmove(o->patches + patch_index + 1, o->patches + patch_index,
                (o->count - patch_index) * sizeof next);
        ++o->count;
    }
    o->patches[patch_index] = next;
    o->crdt = crdt;
    return ZCP_OK;
}
