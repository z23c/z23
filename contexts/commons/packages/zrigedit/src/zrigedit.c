/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "rig_internal.h"

#include <string.h>

const char *zrg_status_string(zrg_status status)
{
    static const char *const names[] = {
        "ok", "invalid argument", "history capacity", "bone index out of range",
        "invalid rest transform", "invalid joint limits", "invalid hierarchy",
        "cycle", "invalid mirror pairing", "invalid skin weights", "invalid rig",
        "history empty"
    };
    return (unsigned)status < sizeof names / sizeof names[0]
        ? names[status] : "unknown status";
}

size_t zrg_snapshot_size(const zrg_rig *rig)
{
    if (!rig || !rig->bones || !rig->bone_count || rig->bone_count > INT32_MAX)
        return 0;
    if (rig->vertex_count && !rig->vertices)
        return 0;
    if (rig->bone_count > SIZE_MAX / sizeof *rig->bones)
        return 0;
    size_t bones = rig->bone_count * sizeof *rig->bones;
    if (rig->vertex_count > (SIZE_MAX - bones) / sizeof *rig->vertices)
        return 0;
    return bones + rig->vertex_count * sizeof *rig->vertices;
}

zrg_status zrg_history_init(zrg_history *history, const zrg_rig *rig,
                            unsigned char *storage, size_t storage_size)
{
    if (!history || !rig || !storage || !rig->bones ||
        (rig->vertex_count && !rig->vertices))
        return ZRG_E_ARG;
    if (!rig->bone_count)
        return ZRG_E_ARG;
    size_t size = zrg_snapshot_size(rig);
    if (!size || storage_size < size)
        return ZRG_E_CAPACITY;
    *history = (zrg_history){
        .rig = *rig, .storage = storage,
        .snapshot_size = size, .capacity = storage_size / size
    };
    return ZRG_OK;
}

bool zrg_history_ready(const zrg_history *history)
{
    return history && history->storage && history->snapshot_size;
}

zrg_status zrg_record_edit(zrg_history *history)
{
    if (history->cursor == history->capacity)
        return ZRG_E_CAPACITY;
    const zrg_rig *rig = &history->rig;
    size_t bones = rig->bone_count * sizeof *rig->bones;
    unsigned char *slot = history->storage + history->cursor * history->snapshot_size;
    memcpy(slot, rig->bones, bones);
    if (rig->vertex_count)
        memcpy(slot + bones, rig->vertices, history->snapshot_size - bones);
    history->count = ++history->cursor;
    return ZRG_OK;
}

static void swap_bytes(unsigned char *saved, void *live, size_t count)
{
    unsigned char *bytes = live;
    for (size_t i = 0; i < count; ++i) {
        unsigned char previous = bytes[i];
        bytes[i] = saved[i];
        saved[i] = previous;
    }
}

static void swap_snapshot(zrg_history *history, size_t index)
{
    const zrg_rig *rig = &history->rig;
    size_t bones = rig->bone_count * sizeof *rig->bones;
    unsigned char *slot = history->storage + index * history->snapshot_size;
    swap_bytes(slot, rig->bones, bones);
    if (rig->vertex_count)
        swap_bytes(slot + bones, rig->vertices, history->snapshot_size - bones);
}

zrg_status zrg_undo(zrg_history *history)
{
    if (!zrg_history_ready(history))
        return ZRG_E_ARG;
    if (!history->cursor)
        return ZRG_E_EMPTY;
    swap_snapshot(history, --history->cursor);
    return ZRG_OK;
}

zrg_status zrg_redo(zrg_history *history)
{
    if (!zrg_history_ready(history))
        return ZRG_E_ARG;
    if (history->cursor == history->count)
        return ZRG_E_EMPTY;
    swap_snapshot(history, history->cursor++);
    return ZRG_OK;
}

zrg_status zrg_set_bone_rest(zrg_history *history, uint32_t index,
                             const float pos[3], const float quat[4])
{
    if (!zrg_history_ready(history) || !pos || !quat)
        return ZRG_E_ARG;
    if (index >= history->rig.bone_count)
        return ZRG_E_INDEX;
    if (!zrg_rest_valid(pos, quat))
        return ZRG_E_REST;

    zrg_bone *bone = &history->rig.bones[index];
    /* Stage both inputs so they may refer to the live rig. */
    float next_pos[3], next_quat[4];
    memcpy(next_pos, pos, sizeof next_pos);
    memcpy(next_quat, quat, sizeof next_quat);
    zrg_status status = zrg_record_edit(history);
    if (status != ZRG_OK)
        return status;
    memcpy(bone->local_pos, next_pos, sizeof next_pos);
    memcpy(bone->local_quat_xyzw, next_quat, sizeof next_quat);
    return ZRG_OK;
}

zrg_status zrg_set_joint_limits(zrg_history *history, uint32_t index,
                               const float swing[2], float twist_min, float twist_max)
{
    if (!zrg_history_ready(history) || !swing)
        return ZRG_E_ARG;
    if (index >= history->rig.bone_count)
        return ZRG_E_INDEX;
    if (!zrg_limits_valid(swing, twist_min, twist_max))
        return ZRG_E_LIMITS;

    zrg_bone *bone = &history->rig.bones[index];
    float next_swing[2] = {swing[0], swing[1]};
    zrg_status status = zrg_record_edit(history);
    if (status != ZRG_OK)
        return status;
    memcpy(bone->swing_limit_rad, next_swing, sizeof next_swing);
    bone->twist_min_rad = twist_min;
    bone->twist_max_rad = twist_max;
    return ZRG_OK;
}

zrg_status zrg_reparent_bone(zrg_history *history, uint32_t index, uint32_t new_parent)
{
    if (!zrg_history_ready(history))
        return ZRG_E_ARG;
    const zrg_rig *rig = &history->rig;
    if (index >= rig->bone_count || new_parent >= rig->bone_count)
        return ZRG_E_INDEX;

    if (!zrg_tree_valid(rig, nullptr))
        return ZRG_E_HIERARCHY;
    for (int32_t ancestor = (int32_t)new_parent; ancestor != ZRG_NO_BONE;
         ancestor = rig->bones[ancestor].parent_index) {
        if ((uint32_t)ancestor == index)
            return ZRG_E_CYCLE;
    }

    zrg_bone *bone = &rig->bones[index];
    if (bone->parent_index == (int32_t)new_parent)
        return ZRG_OK;
    zrg_status status = zrg_record_edit(history);
    if (status != ZRG_OK)
        return status;
    bone->parent_index = (int32_t)new_parent;
    return ZRG_OK;
}

static zrg_status check_mirror_source(const zrg_rig *rig, uint32_t source,
                                      const uint32_t *earlier, size_t count)
{
    if (source >= rig->bone_count)
        return ZRG_E_INDEX;
    if (!zrg_pair_valid(rig, source))
        return ZRG_E_MIRROR;

    const zrg_bone *bone = &rig->bones[source];
    uint32_t partner = (uint32_t)bone->mirror_partner_index;
    for (size_t i = 0; i < count; ++i) {
        if (earlier[i] == source || earlier[i] == partner)
            return ZRG_E_MIRROR;
    }
    if (!zrg_rest_valid(bone->local_pos, bone->local_quat_xyzw))
        return ZRG_E_REST;
    if (!zrg_limits_valid(bone->swing_limit_rad, bone->twist_min_rad, bone->twist_max_rad))
        return ZRG_E_LIMITS;
    return ZRG_OK;
}

zrg_status zrg_mirror_side(zrg_history *history, const uint32_t *sources,
                          size_t source_count)
{
    if (!zrg_history_ready(history) || !sources || !source_count)
        return ZRG_E_ARG;
    const zrg_rig *rig = &history->rig;
    if (source_count > rig->bone_count / 2)
        return ZRG_E_MIRROR;
    for (size_t i = 0; i < source_count; ++i) {
        zrg_status status = check_mirror_source(rig, sources[i], sources, i);
        if (status != ZRG_OK)
            return status;
    }

    zrg_status status = zrg_record_edit(history);
    if (status != ZRG_OK)
        return status;
    for (size_t i = 0; i < source_count; ++i) {
        const zrg_bone *source = &rig->bones[sources[i]];
        zrg_bone *target = &rig->bones[source->mirror_partner_index];
        zrg_reflect_rest(source, target->local_pos, target->local_quat_xyzw);
        memcpy(target->swing_limit_rad, source->swing_limit_rad, sizeof target->swing_limit_rad);
        target->twist_min_rad = source->twist_min_rad;
        target->twist_max_rad = source->twist_max_rad;
    }
    return ZRG_OK;
}
