/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "rig_internal.h"

#include <math.h>

bool zrg_index_valid(const zrg_rig *rig, int32_t index)
{
    return index >= 0 && (uint32_t)index < rig->bone_count;
}

bool zrg_rest_valid(const float pos[3], const float quat[4])
{
    for (size_t i = 0; i < 3; ++i) {
        if (!isfinite(pos[i]))
            return false;
    }
    double squared = 0;
    for (size_t i = 0; i < 4; ++i) {
        double component = quat[i];
        if (!(fabs(component) <= 1.0001))
            return false;
        squared += component * component;
    }
    return squared >= 0.9999 * 0.9999 && squared <= 1.0001 * 1.0001;
}

bool zrg_limits_valid(const float swing[2], float twist_min, float twist_max)
{
    return isfinite(swing[0]) && isfinite(swing[1]) && swing[0] >= 0 &&
           swing[1] >= 0 && isfinite(twist_min) && isfinite(twist_max) &&
           twist_min <= twist_max;
}

static bool reaches_root(const zrg_rig *rig, int32_t index, int32_t root)
{
    for (size_t hops = 0; hops < rig->bone_count; ++hops) {
        if (index == root)
            return true;
        index = rig->bones[index].parent_index;
    }
    return false;
}

bool zrg_tree_valid(const zrg_rig *rig, uint32_t *root_out)
{
    int32_t root = ZRG_NO_BONE;
    for (size_t i = 0; i < rig->bone_count; ++i) {
        int32_t parent = rig->bones[i].parent_index;
        if (parent == ZRG_NO_BONE) {
            if (root != ZRG_NO_BONE)
                return false;
            root = (int32_t)i;
        } else if (!zrg_index_valid(rig, parent)) {
            return false;
        }
    }
    if (root == ZRG_NO_BONE)
        return false;
    for (size_t i = 0; i < rig->bone_count; ++i) {
        if (!reaches_root(rig, (int32_t)i, root))
            return false;
    }
    if (root_out)
        *root_out = (uint32_t)root;
    return true;
}

bool zrg_pair_valid(const zrg_rig *rig, uint32_t source)
{
    int32_t partner = rig->bones[source].mirror_partner_index;
    return zrg_index_valid(rig, partner) && (uint32_t)partner != source &&
           rig->bones[partner].mirror_partner_index == (int32_t)source;
}

void zrg_reflect_rest(const zrg_bone *source, float pos[3], float quat[4])
{
    pos[0] = -source->local_pos[0];
    pos[1] = source->local_pos[1];
    pos[2] = source->local_pos[2];
    quat[0] = source->local_quat_xyzw[0];
    quat[1] = -source->local_quat_xyzw[1];
    quat[2] = -source->local_quat_xyzw[2];
    quat[3] = source->local_quat_xyzw[3];
}

static bool rotation_matches(const float a[4], const float b[4])
{
    double direct = 0, opposite = 0;
    for (size_t i = 0; i < 4; ++i) {
        direct = fmax(direct, fabs((double)a[i] - b[i]));
        opposite = fmax(opposite, fabs((double)a[i] + b[i]));
    }
    return fmin(direct, opposite) <= 1e-4;
}

static bool limits_match(const zrg_bone *a, const zrg_bone *b)
{
    return fabs((double)a->swing_limit_rad[0] - b->swing_limit_rad[0]) <= 1e-4 &&
           fabs((double)a->swing_limit_rad[1] - b->swing_limit_rad[1]) <= 1e-4 &&
           fabs((double)a->twist_min_rad - b->twist_min_rad) <= 1e-4 &&
           fabs((double)a->twist_max_rad - b->twist_max_rad) <= 1e-4;
}

static void inspect_pair(const zrg_rig *rig, uint32_t index, zrg_validation_report *report)
{
    const zrg_bone *source = &rig->bones[index];
    int32_t partner = source->mirror_partner_index;
    if (partner == ZRG_NO_BONE)
        return;
    if (!zrg_pair_valid(rig, index)) {
        ++report->symmetry_errors;
        return;
    }
    if (index > (uint32_t)partner)
        return;

    const zrg_bone *target = &rig->bones[partner];
    float pos[3], quat[4];
    zrg_reflect_rest(source, pos, quat);
    double x = (double)pos[0] - target->local_pos[0];
    double y = (double)pos[1] - target->local_pos[1];
    double z = (double)pos[2] - target->local_pos[2];
    double distance = hypot(hypot(x, y), z);
    if (isfinite(distance))
        report->max_symmetry_err_m = fmax(report->max_symmetry_err_m, distance);
    if (!(distance <= 1e-6) || !rotation_matches(quat, target->local_quat_xyzw) ||
        !limits_match(source, target))
        ++report->symmetry_errors;
}

static bool weights_valid(const zrg_rig *rig, const zrg_vert_weights *vertex)
{
    double sum = 0;
    for (size_t i = 0; i < ZRG_INFLUENCES; ++i) {
        float weight = vertex->weight[i];
        if (vertex->bone_idx[i] >= rig->bone_count || !isfinite(weight) || weight < 0)
            return false;
        sum += weight;
    }
    return fabs(sum - 1) <= 1e-4;
}

zrg_status zrg_validate(const zrg_rig *rig, zrg_validation_report *report)
{
    if (!report || !zrg_snapshot_size(rig))
        return ZRG_E_ARG;

    zrg_validation_report result = {0};
    result.hierarchy_errors = !zrg_tree_valid(rig, nullptr);
    for (size_t i = 0; i < rig->bone_count; ++i) {
        const zrg_bone *bone = &rig->bones[i];
        result.rest_errors += !zrg_rest_valid(bone->local_pos, bone->local_quat_xyzw);
        result.limit_errors += !zrg_limits_valid(bone->swing_limit_rad, bone->twist_min_rad,
                                                 bone->twist_max_rad);
        inspect_pair(rig, (uint32_t)i, &result);
    }
    for (size_t i = 0; i < rig->vertex_count; ++i)
        result.weight_errors += !weights_valid(rig, &rig->vertices[i]);

    *report = result;
    return result.hierarchy_errors || result.rest_errors || result.limit_errors ||
           result.weight_errors || result.symmetry_errors ? ZRG_E_INVALID_RIG : ZRG_OK;
}
