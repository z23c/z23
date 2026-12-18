/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

static bool scope_matches(const struct zbakeorch_scope *scope,
                          const struct zbakeorch_work_key *key)
{
    return scope->world_root_hash == key->world_root_hash &&
           scope->lighting_cfg_hash == key->lighting_cfg_hash &&
           scope->integrator_version == key->integrator_version;
}

static bool ranges_overlap(const struct zbakeorch_work_key *a,
                           const struct zbakeorch_work_key *b)
{
    return a->sample_start < b->sample_start + b->sample_count &&
           b->sample_start < a->sample_start + a->sample_count;
}

static bool same_range(const struct zbakeorch_work_key *a,
                       const struct zbakeorch_work_key *b)
{
    return a->sample_start == b->sample_start &&
           a->sample_count == b->sample_count;
}

bool zbakeorch_admission_init(struct zbakeorch_admission *admission,
                              struct zbakeorch_work_unit *storage, size_t cap,
                              const struct zbakeorch_scope *scope)
{
    if (!admission || !storage || !scope || cap == 0u)
        return false;
    admission->scope = *scope;
    admission->units = storage;
    admission->count = 0u;
    admission->cap = cap;
    return true;
}

static bool admission_is_valid(const struct zbakeorch_admission *admission)
{
    return admission && admission->units && admission->cap != 0u &&
           admission->count <= admission->cap;
}

static enum zbakeorch_admit_result check_scope(
    const struct zbakeorch_admission *admission,
    const struct zbakeorch_work_key *key)
{
    if (admission->scope.world_root_hash != key->world_root_hash)
        return ZBAKEORCH_ADMIT_WORLD_MISMATCH;
    if (admission->scope.lighting_cfg_hash != key->lighting_cfg_hash)
        return ZBAKEORCH_ADMIT_CONFIG_MISMATCH;
    if (admission->scope.integrator_version != key->integrator_version)
        return ZBAKEORCH_ADMIT_INTEGRATOR_MISMATCH;
    return ZBAKEORCH_ADMIT_OK;
}

static enum zbakeorch_admit_result check_collision(
    const struct zbakeorch_admission *admission,
    const struct zbakeorch_work_unit *unit)
{
    for (size_t i = 0u; i < admission->count; ++i) {
        const struct zbakeorch_work_unit *old = &admission->units[i];
        if (!zbakeorch_same_target(&old->key, &unit->key))
            continue;
        if (same_range(&old->key, &unit->key))
            return ZBAKEORCH_ADMIT_DUPLICATE;
        if (ranges_overlap(&old->key, &unit->key))
            return ZBAKEORCH_ADMIT_OVERLAP;
    }
    return ZBAKEORCH_ADMIT_OK;
}

enum zbakeorch_admit_result zbakeorch_admit(
    struct zbakeorch_admission *admission,
    const struct zbakeorch_work_unit *unit)
{
    if (!admission_is_valid(admission) || !zbakeorch_unit_is_valid(unit))
        return ZBAKEORCH_ADMIT_INVALID;
    struct zbakeorch_work_unit copy = *unit;
    if (!scope_matches(&admission->scope, &copy.key))
        return check_scope(admission, &copy.key);
    enum zbakeorch_admit_result collision = check_collision(admission, &copy);
    if (collision != ZBAKEORCH_ADMIT_OK)
        return collision;
    if (admission->count == admission->cap)
        return ZBAKEORCH_ADMIT_FULL;
    admission->units[admission->count++] = copy;
    return ZBAKEORCH_ADMIT_OK;
}
