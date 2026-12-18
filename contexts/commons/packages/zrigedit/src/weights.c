/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "rig_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

static zrg_status weight_drift(const zrg_rig *rig, const zrg_vert_weights *vertex,
                               double *drift)
{
    double sum = 0;
    for (size_t i = 0; i < ZRG_INFLUENCES; ++i) {
        if (vertex->bone_idx[i] >= rig->bone_count)
            return ZRG_E_INDEX;
        if (!isfinite(vertex->weight[i]))
            return ZRG_E_WEIGHT;
        sum += vertex->weight[i];
    }
    *drift = fmax(*drift, fabs(sum - 1));
    return ZRG_OK;
}

static void sort_weights(zrg_vert_weights *vertex)
{
    for (size_t i = 1; i < ZRG_INFLUENCES; ++i) {
        float weight = vertex->weight[i];
        uint32_t bone = vertex->bone_idx[i];
        size_t j = i;
        while (j && vertex->weight[j - 1] < weight) {
            vertex->weight[j] = vertex->weight[j - 1];
            vertex->bone_idx[j] = vertex->bone_idx[j - 1];
            --j;
        }
        vertex->weight[j] = weight;
        vertex->bone_idx[j] = bone;
    }
}

static void normalize_vertex(zrg_vert_weights *vertex, uint32_t root)
{
    double sum = 0;
    for (size_t i = 0; i < ZRG_INFLUENCES; ++i) {
        if (vertex->weight[i] < ZRG_WEIGHT_EPSILON)
            vertex->weight[i] = 0;
        sum += vertex->weight[i];
    }
    /* Remove influences that would also be below the floor after rescaling. */
    double floor = fabs(sum - 1) > FLT_EPSILON / 2.0 ? sum * ZRG_WEIGHT_EPSILON : 0;
    sum = 0;
    for (size_t i = 0; i < ZRG_INFLUENCES; ++i) {
        if (vertex->weight[i] < floor)
            vertex->weight[i] = 0;
        sum += vertex->weight[i];
    }

    sort_weights(vertex);
    if (sum == 0) {
        vertex->bone_idx[0] = root;
        vertex->weight[0] = 1;
    } else if (fabs(sum - 1) > FLT_EPSILON / 2.0) {
        for (size_t i = 0; i < ZRG_INFLUENCES; ++i)
            vertex->weight[i] = (float)(vertex->weight[i] / sum);
    }
}

static bool vertex_changed(const zrg_vert_weights *a, const zrg_vert_weights *b)
{
    return memcmp(a->bone_idx, b->bone_idx, sizeof a->bone_idx) != 0 ||
           memcmp(a->weight, b->weight, sizeof a->weight) != 0;
}

zrg_status zrg_normalize_weights(zrg_history *history, zrg_weight_report *report)
{
    if (!zrg_history_ready(history) || !report)
        return ZRG_E_ARG;
    const zrg_rig *rig = &history->rig;
    uint32_t root;
    if (!zrg_tree_valid(rig, &root))
        return ZRG_E_HIERARCHY;

    zrg_weight_report result = {0};
    for (size_t i = 0; i < rig->vertex_count; ++i) {
        const zrg_vert_weights *vertex = &rig->vertices[i];
        zrg_status status = weight_drift(rig, vertex, &result.max_before_drift);
        if (status != ZRG_OK)
            return status;
        zrg_vert_weights candidate;
        memcpy(&candidate, vertex, sizeof candidate);
        normalize_vertex(&candidate, root);
        result.repaired_vertices += vertex_changed(&candidate, vertex);
    }
    if (result.repaired_vertices) {
        zrg_status status = zrg_record_edit(history);
        if (status != ZRG_OK)
            return status;
        for (size_t i = 0; i < rig->vertex_count; ++i)
            normalize_vertex(&rig->vertices[i], root);
    }
    *report = result;
    return ZRG_OK;
}
