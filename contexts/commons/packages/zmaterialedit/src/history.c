/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool different_color(const float *a, const float *b, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (a[i] != b[i])
            return true;
    return false;
}

static uint32_t material_mask(const zme_material *a, const zme_material *b)
{
    const zmat_pbr *p = &a->pbr;
    const zmat_pbr *q = &b->pbr;
    return (uint32_t)different_color(p->base_color, q->base_color, 4) << ZME_ALBEDO |
           (uint32_t)(p->metallic != q->metallic) << ZME_METALLIC |
           (uint32_t)(p->roughness != q->roughness) << ZME_ROUGHNESS |
           (uint32_t)(p->reflectance != q->reflectance) << ZME_REFLECTANCE |
           (uint32_t)different_color(p->emissive, q->emissive, 3) << ZME_EMISSIVE |
           (uint32_t)(p->normal_scale != q->normal_scale) << ZME_NORMAL_SCALE |
           (uint32_t)(p->ao_strength != q->ao_strength) << ZME_AO_STRENGTH |
           (uint32_t)(a->ior != b->ior) << ZME_IOR |
           (uint32_t)(a->clearcoat != b->clearcoat) << ZME_CLEARCOAT;
}

static bool vector_diff(zrc_vec3 a, zrc_vec3 b)
{
    return a.x != b.x || a.y != b.y || a.z != b.z;
}

static bool node_diff(zme_node a, zme_node b)
{
    return a.kind != b.kind || a.cells != b.cells ||
           vector_diff(a.even, b.even) || vector_diff(a.odd, b.odd);
}

static bool slot_diff(zme_texture_slot a, zme_texture_slot b)
{
    return a.bound != b.bound || a.set != b.set || a.binding != b.binding ||
           a.type != b.type;
}

static uint32_t state_mask(const zme_state *a, const zme_state *b)
{
    uint32_t mask = material_mask(&a->material, &b->material);
    if (memcmp(a->inputs, b->inputs, sizeof a->inputs) ||
        memcmp(a->channels, b->channels, sizeof a->channels))
        mask |= ZME_CHANGED_LINKS;
    for (unsigned i = 0; i < ZME_MAX_NODES; ++i) {
        if (node_diff(a->nodes[i], b->nodes[i]))
            mask |= ZME_CHANGED_NODES;
        if (slot_diff(a->slots[i], b->slots[i]))
            mask |= ZME_CHANGED_TEXTURE_SLOTS;
    }
    return mask;
}

zme_status zme_get_diff(const zme_session *session, zme_diff *out)
{
    const zme_state *before = zme_committed(session);
    if (!before || !out)
        return ZME_ARGUMENT;
    *out = (zme_diff){
        .changed_field_mask = state_mask(before, &session->staged),
        .before = *before, .after = session->staged
    };
    return ZME_OK;
}

zme_status zme_commit(zme_session *session)
{
    const zme_state *before = zme_committed(session);
    if (!before)
        return ZME_ARGUMENT;
    if (!state_mask(before, &session->staged))
        return ZME_EMPTY;
    if (session->cursor == ZME_HISTORY)
        return ZME_CAPACITY;
    ++session->cursor;
    session->history[session->cursor] = session->staged;
    session->tip = session->cursor;
    return ZME_OK;
}

zme_status zme_discard(zme_session *session)
{
    const zme_state *state = zme_committed(session);
    if (!state)
        return ZME_ARGUMENT;
    return zme_publish_stage(session, state);
}

static zme_status restore(zme_session *session, bool redo)
{
    const zme_state *before = zme_committed(session);
    if (!before)
        return ZME_ARGUMENT;
    if (state_mask(before, &session->staged))
        return ZME_PENDING;
    if (redo ? session->cursor == session->tip : session->cursor == 0)
        return ZME_EMPTY;
    unsigned cursor = redo ? session->cursor + 1 : session->cursor - 1;
    zme_status result = zme_publish_stage(session, &session->history[cursor]);
    if (result == ZME_OK)
        session->cursor = cursor;
    return result;
}

zme_status zme_undo(zme_session *session)
{
    return restore(session, false);
}

zme_status zme_redo(zme_session *session)
{
    return restore(session, true);
}

zme_status zme_clear_history(zme_session *session)
{
    const zme_state *state = zme_committed(session);
    if (!state)
        return ZME_ARGUMENT;
    session->history[0] = *state;
    session->cursor = session->tip = 0;
    return ZME_OK;
}
