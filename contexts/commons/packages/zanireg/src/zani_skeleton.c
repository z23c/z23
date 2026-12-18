/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Skeleton records: parent-index validation, cycle rejection and depth. */
#include "zanireg_internal.h"

/* The parents are already in place. Checks every parent index, then derives
 * each bone's depth below its root. Each walk stops at the first bone whose
 * depth is known, so every bone is visited a bounded number of times. A walk
 * that passes more bones than the skeleton holds must have revisited one. */
int zanir_layout_bones(struct zanir_skeleton *s, uint32_t bones)
{
    for (uint32_t i = 0; i < bones; ++i) {
        if (s->bone[i].parent != ZANIREG_PARENT_NONE && s->bone[i].parent >= bones)
            return ZANIREG_ERR_RANGE;
        s->bone[i].depth = ZANIR_DEPTH_UNKNOWN;
    }
    uint32_t deepest = 0;
    for (uint32_t i = 0; i < bones; ++i) {
        if (s->bone[i].depth != ZANIR_DEPTH_UNKNOWN)
            continue;
        uint32_t j = i, steps = 0;
        while (j != ZANIREG_PARENT_NONE && s->bone[j].depth == ZANIR_DEPTH_UNKNOWN) {
            j = s->bone[j].parent;
            if (++steps > bones)
                return ZANIREG_ERR_CYCLE;
        }
        /* The bone just below j sits one deeper than j; x = i is steps - 1
         * deeper still. */
        uint32_t depth = (j == ZANIREG_PARENT_NONE ? 0 : s->bone[j].depth + 1) + steps - 1;
        for (uint32_t x = i; x != j; x = s->bone[x].parent) {
            s->bone[x].depth = depth--;
            if (s->bone[x].depth > deepest)
                deepest = s->bone[x].depth;
        }
    }
    s->bones = bones;
    s->depth = deepest;
    return ZANIREG_OK;
}

int zanireg_skeleton_add(struct zanireg *reg, const struct zanireg_skeleton *desc,
                         const uint32_t *parents, zanireg_handle *out)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!desc || !parents || !out)
        return ZANIREG_ERR_ARG;
    uint32_t bones = desc->bones;
    if (bones == 0 || bones > reg->limits.bones)
        return ZANIREG_ERR_RANGE;
    if (zanir_aliases(reg, desc, sizeof *desc) || zanir_aliases(reg, out, sizeof *out)
        || zanir_aliases(reg, parents, (size_t)bones * sizeof *parents))
        return ZANIREG_ERR_ARG;
    if (!zanir_content_ok(&desc->bind_pose, false))
        return ZANIREG_ERR_RANGE;
    uint32_t index = reg->free_head[0];
    if (index == reg->cap[0])
        return ZANIREG_ERR_FULL;
    /* The head free slot is laid out before it is taken: a rejected skeleton
     * leaves the registry exactly as it was. */
    struct zanir_skeleton *slot = (struct zanir_skeleton *)zanir_slot(reg, 0, index);
    for (uint32_t i = 0; i < bones; ++i)
        slot->bone[i].parent = parents[i];
    rc = zanir_layout_bones(slot, bones);
    if (rc)
        return rc;
    zanir_acquire(reg, 0);
    slot->bind_pose = desc->bind_pose;
    zanir_hash_normalize(&slot->bind_pose);
    *out = zanir_handle(ZANIREG_KIND_SKELETON, slot->slot.generation, index);
    return ZANIREG_OK;
}

int zanireg_skeleton_get(const struct zanireg *reg, zanireg_handle handle,
                         struct zanireg_skeleton *out)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!out || zanir_aliases(reg, out, sizeof *out))
        return ZANIREG_ERR_ARG;
    const struct zanir_skeleton *slot =
        (const struct zanir_skeleton *)zanir_find(reg, handle, ZANIREG_KIND_SKELETON);
    if (!slot)
        return ZANIREG_ERR_HANDLE;
    out->bones = slot->bones;
    out->depth = slot->depth;
    out->bind_pose = slot->bind_pose;
    return ZANIREG_OK;
}

int zanireg_skeleton_bones(const struct zanireg *reg, zanireg_handle handle, uint32_t *parents,
                           uint32_t *depths, size_t cap)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (cap > SIZE_MAX / sizeof(uint32_t))
        return ZANIREG_ERR_ARG;
    size_t bytes = cap * sizeof(uint32_t);
    if (!parents && !depths)
        return ZANIREG_ERR_ARG;
    if (zanir_aliases(reg, parents, bytes) || zanir_aliases(reg, depths, bytes)
        || zanir_overlaps(parents, bytes, depths, bytes))
        return ZANIREG_ERR_ARG;
    const struct zanir_skeleton *slot =
        (const struct zanir_skeleton *)zanir_find(reg, handle, ZANIREG_KIND_SKELETON);
    if (!slot)
        return ZANIREG_ERR_HANDLE;
    if (cap < slot->bones)
        return ZANIREG_ERR_NOSPACE;
    for (uint32_t i = 0; i < slot->bones; ++i) {
        if (parents)
            parents[i] = slot->bone[i].parent;
        if (depths)
            depths[i] = slot->bone[i].depth;
    }
    return ZANIREG_OK;
}
