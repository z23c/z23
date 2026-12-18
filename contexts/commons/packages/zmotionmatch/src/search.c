/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"

#include <math.h>
#include <string.h>

int zmm_feature_normalize(const float raw[ZMM_FEATURE_COUNT],
    const float scales[ZMM_FEATURE_COUNT], zmm_features *out)
{
    zmm_features normalized = {{0.0f}};
    size_t i;

    if (out == NULL) return 0;
    if (raw == NULL || scales == NULL) goto invalid;
    for (i = 0; i < ZMM_FEATURE_COUNT; ++i) {
        if (!isfinite(raw[i]) || !isfinite(scales[i]) || scales[i] <= 0.0f)
            goto invalid;
        normalized.v[i] = raw[i] / scales[i];
        if (!isfinite(normalized.v[i])) goto invalid;
    }
    *out = normalized;
    return 1;
invalid:
    memset(out, 0, sizeof(*out));
    return 0;
}

static int zmm_query_valid(const zmm_features *poses, size_t pose_count,
    const zmm_features *query, const float *weights, size_t continuing_pose,
    float hysteresis)
{
    size_t k;
    int nonzero_weight = 0;

    if (poses == NULL || query == NULL || weights == NULL || pose_count == 0)
        return 0;
    if (!isfinite(hysteresis) || hysteresis < 0.0f) return 0;
    if (continuing_pose != ZMM_NO_POSE && continuing_pose >= pose_count)
        return 0;
    for (k = 0; k < ZMM_FEATURE_COUNT; ++k) {
        if (!isfinite(query->v[k]) || !isfinite(weights[k]) || weights[k] < 0.0f)
            return 0;
        nonzero_weight |= weights[k] > 0.0f;
    }
    return nonzero_weight;
}

int zmm_search_pose(const zmm_features *poses, size_t pose_count,
    const zmm_features *query, const float weights[ZMM_FEATURE_COUNT],
    size_t continuing_pose, float hysteresis, size_t *best_pose,
    double *best_cost)
{
    size_t p;
    size_t k;
    size_t best = 0;
    double best_adjusted = INFINITY;

    if (best_pose) *best_pose = 0;
    if (best_cost) *best_cost = 0.0;
    if (!best_pose || !best_cost || !zmm_query_valid(poses, pose_count,
        query, weights, continuing_pose, hysteresis)) return 0;
    for (p = 0; p < pose_count; ++p) {
        double cost = 0.0;
        double adjusted;
        for (k = 0; k < ZMM_FEATURE_COUNT; ++k) {
            double delta;
            if (!isfinite(poses[p].v[k])) return 0;
            delta = (double)query->v[k] - (double)poses[p].v[k];
            cost += (double)weights[k] * delta * delta;
        }
        adjusted = cost - (p == continuing_pose ? (double)hysteresis : 0.0);
        if (adjusted < best_adjusted) {
            best_adjusted = adjusted;
            best = p;
        }
    }
    *best_cost = best_adjusted;
    *best_pose = best;
    return 1;
}
