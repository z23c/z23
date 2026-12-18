/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaff_internal.h"

static bool zaff_normalize(const double input[3], double output[3])
{
    if (!zaff_vector_ok(input))
        return false;
    double squared = input[0] * input[0] + input[1] * input[1] + input[2] * input[2];
    if (!isfinite(squared) || squared <= 0.0)
        return false;
    double inverse = 1.0 / sqrt(squared);
    double result[3] = {input[0] * inverse, input[1] * inverse, input[2] * inverse};
    if (!zaff_vector_ok(result))
        return false;
    memcpy(output, result, sizeof result);
    return true;
}

static bool zaff_rotate(const float quat[4], const double input[3], double output[3])
{
    double squared = 0.0;
    for (unsigned i = 0; i < 4; ++i) {
        if (!isfinite(quat[i]))
            return false;
        squared += (double)quat[i] * quat[i];
    }
    if (!isfinite(squared) || squared <= 0.0)
        return false;
    double inverse = 1.0 / sqrt(squared);
    double x = quat[0] * inverse, y = quat[1] * inverse, z = quat[2] * inverse;
    double w = quat[3] * inverse;
    double tx = 2.0 * (y * input[2] - z * input[1]);
    double ty = 2.0 * (z * input[0] - x * input[2]);
    double tz = 2.0 * (x * input[1] - y * input[0]);
    double result[3] = {
        input[0] + w * tx + y * tz - z * ty,
        input[1] + w * ty + z * tx - x * tz,
        input[2] + w * tz + x * ty - y * tx
    };
    if (!zaff_vector_ok(result))
        return false;
    memcpy(output, result, sizeof result);
    return true;
}

static bool zaff_world_pose(const zaff_registry *reg, const zaff_slot *slot,
                            double position[3], double direction[3])
{
    if (slot->node == ZSCENE_NODE_NULL) {
        double normalized[3];
        if (!zaff_normalize(slot->approach_dir, normalized))
            return false;
        memcpy(position, slot->approach_pos, sizeof normalized);
        memcpy(direction, normalized, sizeof normalized);
        return true;
    }
    float origin[3], quat[4], scale[3];
    if (!reg->scene || !zscene_node_get_world_trs(reg->scene, slot->node,
                                                  origin, quat, scale))
        return false;
    double local[3];
    for (unsigned i = 0; i < 3; ++i) {
        if (!isfinite(origin[i]) || !isfinite(scale[i]))
            return false;
        local[i] = slot->approach_pos[i] * scale[i];
    }
    double rotated[3], oriented[3], normalized[3];
    if (!zaff_vector_ok(local) || !zaff_rotate(quat, local, rotated) ||
        !zaff_rotate(quat, slot->approach_dir, oriented) ||
        !zaff_normalize(oriented, normalized))
        return false;
    double result[3];
    for (unsigned i = 0; i < 3; ++i)
        result[i] = rotated[i] + origin[i];
    if (!zaff_vector_ok(result))
        return false;
    memcpy(position, result, sizeof result);
    memcpy(direction, normalized, sizeof normalized);
    return true;
}

static bool zaff_query_ok(const zaff_query_desc *query, double forward[3])
{
    return query && zaff_vector_ok(query->actor.pos) &&
           zaff_capabilities_ok(query->actor.capabilities) && query->verbs &&
           !(query->verbs & ~(uint32_t)ZAFF_VERB_ANY) &&
           isfinite(query->max_range) && query->max_range >= 0.0 &&
           zaff_normalize(query->actor.forward, forward);
}

static bool zaff_visible(const zaff_slot *slot, const zaff_query_desc *query)
{
    return ((uint32_t)slot->verb & query->verbs) && slot->enabled &&
           slot->cooldown_remaining <= 0.0 &&
           slot->occupant_count < slot->max_occupants &&
           zaff_requirements_met(slot->requirements, query->actor.capabilities) &&
           zaff_lock_open(slot, query->actor.capabilities);
}

static bool zaff_geometry(const zaff_query_desc *query, const double forward[3],
                          const zaff_slot *slot, const double position[3],
                          double *distance_squared, double *facing)
{
    double delta[3];
    for (unsigned i = 0; i < 3; ++i)
        delta[i] = position[i] - query->actor.pos[i];
    if (!zaff_vector_ok(delta))
        return false;
    double height = delta[1];
    if (height < slot->min_y || height > slot->max_y)
        return false;
    double squared = delta[0] * delta[0] + delta[1] * delta[1] + delta[2] * delta[2];
    double limit = slot->radius < query->max_range ? slot->radius : query->max_range;
    if (!isfinite(squared) || squared > limit * limit)
        return false;
    double alignment = 1.0;
    if (squared > 0.0) {
        double inverse = 1.0 / sqrt(squared);
        alignment = (delta[0] * forward[0] + delta[1] * forward[1] +
                     delta[2] * forward[2]) * inverse;
        if (!isfinite(alignment) || alignment < slot->cos_half_angle)
            return false;
    }
    *distance_squared = squared;
    *facing = alignment;
    return true;
}

static enum zcontract_err zaff_candidate_build(const zaff_registry *reg, uint32_t index,
                                               const zaff_query_desc *query,
                                               const double forward[3],
                                               zaff_candidate *out)
{
    const zaff_slot *slot = &reg->records[index].slot;
    zaff_candidate candidate;
    memset(&candidate, 0, sizeof candidate);
    double position[3], direction[3];
    if (!zaff_world_pose(reg, slot, position, direction))
        return ZCONTRACT_STALE_HANDLE;
    if (!zaff_geometry(query, forward, slot, position,
                       &candidate.distance_squared, &candidate.facing))
        return ZCONTRACT_NOT_FOUND;
    candidate.id = zaff_record_handle(reg, index);
    candidate.slot = *slot;
    memcpy(candidate.approach_pos, position, sizeof position);
    memcpy(candidate.approach_dir, direction, sizeof direction);
    *out = candidate;
    return ZCONTRACT_OK;
}

static bool zaff_better(const zaff_candidate *a, const zaff_candidate *b)
{
    if (a->slot.priority_weight != b->slot.priority_weight)
        return a->slot.priority_weight > b->slot.priority_weight;
    if (a->distance_squared != b->distance_squared)
        return a->distance_squared < b->distance_squared;
    if (a->facing != b->facing)
        return a->facing > b->facing;
    return a->id < b->id;
}

static void zaff_insert(zaff_candidate *out, size_t *count, size_t capacity,
                        const zaff_candidate *candidate)
{
    if (*count == capacity && !zaff_better(candidate, &out[capacity - 1]))
        return;
    size_t at = *count < capacity ? (*count)++ : capacity - 1;
    out[at] = *candidate;
    while (at && zaff_better(&out[at], &out[at - 1])) {
        zaff_candidate swap = out[at - 1];
        out[at - 1] = out[at];
        out[at] = swap;
        --at;
    }
}

enum zcontract_err zaff_query(const zaff_registry *reg, const zaff_query_desc *query,
                              zaff_candidate *out, size_t out_capacity,
                              size_t *out_count)
{
    double forward[3];
    if (!zaff_registry_ok(reg) || !out_count || !zaff_query_ok(query, forward) ||
        (out_capacity && !out))
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t i = 0; i < reg->slot_capacity; ++i) {
        if (!reg->records[i].alive || !zaff_visible(&reg->records[i].slot, query))
            continue;
        zaff_candidate candidate;
        enum zcontract_err error = zaff_candidate_build(reg, i, query, forward, &candidate);
        if (error == ZCONTRACT_STALE_HANDLE)
            return error;
    }
    size_t count = 0;
    if (out_capacity) {
        for (uint32_t i = 0; i < reg->slot_capacity; ++i) {
            if (!reg->records[i].alive || !zaff_visible(&reg->records[i].slot, query))
                continue;
            zaff_candidate candidate;
            if (zaff_candidate_build(reg, i, query, forward, &candidate) == ZCONTRACT_OK)
                zaff_insert(out, &count, out_capacity, &candidate);
        }
    }
    *out_count = count;
    return ZCONTRACT_OK;
}
