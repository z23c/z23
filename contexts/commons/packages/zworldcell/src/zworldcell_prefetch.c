/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldcell_internal.h"

typedef struct {
    double predicted2, current2;
    bool in_cone;
} prefetch_key;

static double square(double value)
{
    return value * value;
}

static double length2(zwc_vec3 value)
{
    return square(value.x) + square(value.y) + square(value.z);
}

static zwc_vec3 cell_center(const zwc_manager *manager, zwc_coord coord)
{
    return (zwc_vec3){
        ((double)coord.x + 0.5) * manager->config.cell_size,
        ((double)coord.y + 0.5) * manager->config.cell_size,
        ((double)coord.z + 0.5) * manager->config.cell_size
    };
}

static zwc_vec3 subtract(zwc_vec3 a, zwc_vec3 b)
{
    return (zwc_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static double dot(zwc_vec3 a, zwc_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static prefetch_key make_key(const zwc_manager *manager, zwc_coord coord)
{
    zwc_vec3 center = cell_center(manager, coord);
    zwc_vec3 delta = subtract(center, manager->position);
    zwc_vec3 predicted = {
        manager->position.x + manager->velocity.x * manager->config.lookahead,
        manager->position.y + manager->velocity.y * manager->config.lookahead,
        manager->position.z + manager->velocity.z * manager->config.lookahead
    };
    double speed2 = length2(manager->velocity);
    double current2 = length2(delta);
    double along = dot(delta, manager->velocity);
    prefetch_key key = {
        .predicted2 = length2(subtract(center, predicted)),
        .current2 = current2
    };
    key.in_cone = along > 0.0 && speed2 > 0.0 && current2 > 0.0 &&
                  square(along) >= 0.25 * current2 * speed2;
    return key;
}

static int compare_double(double a, double b)
{
    return (a > b) - (a < b);
}

static int compare_candidate(const zwc_manager *manager,
                             const zwc_coord *candidates, size_t a, size_t b)
{
    prefetch_key left = make_key(manager, candidates[a]);
    prefetch_key right = make_key(manager, candidates[b]);
    int result;
    if (left.in_cone != right.in_cone) return left.in_cone ? -1 : 1;
    result = compare_double(left.predicted2, right.predicted2);
    if (result) return result;
    result = compare_double(left.current2, right.current2);
    if (result) return result;
    result = zwc_coord_compare(candidates[a], candidates[b]);
    if (result) return result;
    return (a > b) - (a < b);
}

static zwc_status check_arguments(const zwc_manager *manager,
                                  const zwc_coord *candidates, size_t count,
                                  const size_t *order, size_t order_capacity)
{
    if (!zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (!count) return ZWC_OK;
    if (!candidates || !order) return ZWC_ERR_INVALID;
    if (order_capacity < count) return ZWC_ERR_CAPACITY;
    if (count > SIZE_MAX / sizeof *candidates ||
        count > SIZE_MAX / sizeof *order)
        return ZWC_ERR_OVERFLOW;
    if (zwc_output_alias(manager, order, count * sizeof *order) ||
        zwc_overlap(candidates, count * sizeof *candidates,
                    order, count * sizeof *order))
        return ZWC_ERR_INVALID;
    return ZWC_OK;
}

zwc_status zwc_prefetch_order(const zwc_manager *manager,
                              const zwc_coord *candidates, size_t count,
                              size_t *order, size_t order_capacity)
{
    zwc_status status = check_arguments(manager, candidates, count,
                                        order, order_capacity);
    if (status != ZWC_OK || !count) return status;
    for (size_t i = 0; i < count; ++i) order[i] = i;
    for (size_t i = 1; i < count; ++i) {
        size_t selected = order[i];
        size_t position = i;
        while (position &&
               compare_candidate(manager, candidates, order[position - 1],
                                 selected) > 0) {
            order[position] = order[position - 1];
            --position;
        }
        order[position] = selected;
    }
    return ZWC_OK;
}
