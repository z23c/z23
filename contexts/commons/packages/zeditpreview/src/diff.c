/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool created(const zwe_entity *before, const zwe_entity *after)
{
    return after->live && (!before->live || before->generation != after->generation);
}

static bool deleted(const zwe_entity *before, const zwe_entity *after)
{
    return before->live && (!after->live || before->generation != after->generation);
}

static bool modified(const zwe_entity *before, const zwe_entity *after)
{
    return before->live && after->live &&
        before->generation == after->generation && !zep_same_state(before, after);
}

static void include_point(zep_bounds *bounds, const double point[3])
{
    if (bounds->empty) {
        for (unsigned i = 0; i < 3; ++i)
            bounds->min[i] = bounds->max[i] = point[i];
        bounds->empty = false;
        return;
    }
    for (unsigned i = 0; i < 3; ++i) {
        if (point[i] < bounds->min[i])
            bounds->min[i] = point[i];
        if (point[i] > bounds->max[i])
            bounds->max[i] = point[i];
    }
}

static uint32_t properties(const zwe_entity *before, const zwe_entity *after,
                           zep_diff_kind kind)
{
    if (kind != ZEP_DIFF_MODIFY)
        return ZEP_PROP_TRANSFORM | ZEP_PROP_ASSET | ZEP_PROP_TAGS | ZEP_PROP_PARENT;
    uint32_t mask = 0;
    if (memcmp(&before->transform, &after->transform, sizeof before->transform))
        mask |= ZEP_PROP_TRANSFORM;
    if (memcmp(&before->asset, &after->asset, sizeof before->asset))
        mask |= ZEP_PROP_ASSET;
    if (before->tags != after->tags)
        mask |= ZEP_PROP_TAGS;
    if (before->parent != after->parent)
        mask |= ZEP_PROP_PARENT;
    return mask;
}

static void fill_diff(const zep_slot *slot, uint32_t index, zep_diff_kind kind,
                      zep_entity_diff *out)
{
    out->kind = kind;
    out->before = slot->base;
    out->after = slot->current;
    out->properties = properties(&slot->base, &slot->current, kind);
    const zwe_entity *identity = kind == ZEP_DIFF_DELETE ? &slot->base : &slot->current;
    out->handle = zep_handle_at(identity, index);
}

enum zcontract_err zep_diff(const zep_session *session, zep_diff_summary *out)
{
    if (!session || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_output_ok(session, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    zep_diff_summary result = {.affected_bounds.empty = true};
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        const zwe_entity *before = &session->slots[i].base;
        const zwe_entity *after = &session->slots[i].current;
        if (created(before, after)) {
            ++result.created_count;
            include_point(&result.affected_bounds, after->transform.position);
        }
        if (deleted(before, after)) {
            ++result.deleted_count;
            include_point(&result.affected_bounds, before->transform.position);
        }
        if (modified(before, after)) {
            ++result.modified_count;
            include_point(&result.affected_bounds, before->transform.position);
            include_point(&result.affected_bounds, after->transform.position);
        }
    }
    enum zcontract_err status = zep_digest(session, ZEP_VIEW_PREVIEW,
                                           &result.preview_digest);
    if (status != ZCONTRACT_OK)
        return status;
    *out = result;
    return ZCONTRACT_OK;
}

static zep_diff_kind slot_change(const zep_slot *slot, unsigned phase)
{
    bool removes = deleted(&slot->base, &slot->current);
    bool creates = created(&slot->base, &slot->current);
    if (phase == 0 && removes)
        return ZEP_DIFF_DELETE;
    if (creates && phase == (removes ? 1u : 0u))
        return ZEP_DIFF_CREATE;
    if (phase == 0 && modified(&slot->base, &slot->current))
        return ZEP_DIFF_MODIFY;
    return 0;
}

enum zcontract_err zep_diff_next(const zep_session *session, uint32_t *cursor,
                                 zep_entity_diff *out)
{
    if (!session || !cursor || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_output_ok(session, cursor, sizeof *cursor) ||
        !zep_output_ok(session, out, sizeof *out) ||
        zep_ranges_overlap((zep_range){(uintptr_t)cursor, (uintptr_t)cursor + sizeof *cursor},
                           (zep_range){(uintptr_t)out, (uintptr_t)out + sizeof *out}))
        return ZCONTRACT_INVALID_ARG;
    if (session->slot_cap > UINT32_MAX / 2u)
        return ZCONTRACT_OVERFLOW;
    if (*cursor > session->slot_cap * 2u)
        return ZCONTRACT_OUT_OF_RANGE;
    while (*cursor < session->slot_cap * 2u) {
        uint32_t current = *cursor;
        uint32_t slot = current / 2u;
        unsigned phase = current % 2u;
        ++*cursor;
        zep_diff_kind kind = slot_change(&session->slots[slot], phase);
        if (!kind)
            continue;
        zep_entity_diff result;
        fill_diff(&session->slots[slot], slot, kind, &result);
        *out = result;
        return ZCONTRACT_OK;
    }
    return ZCONTRACT_NOT_FOUND;
}
