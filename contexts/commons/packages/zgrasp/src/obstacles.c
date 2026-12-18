/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Bound the entire translated capsule during the final approach. */
static bool sweep_hits(zg_vec3 a, zg_vec3 b, zg_vec3 travel, double radius,
                       const zg_aabb *box)
{
    const double start[] = {a.x, a.y, a.z}, end[] = {b.x, b.y, b.z};
    const double delta[] = {travel.x, travel.y, travel.z};
    const double lo[] = {box->min.x, box->min.y, box->min.z};
    const double hi[] = {box->max.x, box->max.y, box->max.z};
    for (unsigned i = 0; i < 3; ++i) {
        double low = fmin(start[i], end[i]) + fmin(delta[i], 0) - radius;
        double high = fmax(start[i], end[i]) + fmax(delta[i], 0) + radius;
        if (nextafter(low, -INFINITY) > hi[i] || nextafter(high, INFINITY) < lo[i])
            return false;
    }
    return true;
}

static bool digit_blocked(const zg_digit *digit, zg_vec3 palm, zg_vec3 travel,
                          double radius, const zg_aabb *box)
{
    return sweep_hits(palm, digit->centers[0], travel, radius, box) ||
           sweep_hits(digit->centers[0], digit->centers[1], travel, radius, box);
}

static bool hand_blocked(const zg_request *r, const zg_hand *h, zg_vec3 travel,
                         const zg_aabb *box)
{
    return sweep_hits(h->palm_center, h->wrist.pos, travel, r->palm_thickness_m, box) ||
           digit_blocked(&h->fingers, h->palm_center, travel, h->pad_radius_m, box) ||
           digit_blocked(&h->thumb, h->palm_center, travel, h->pad_radius_m, box);
}

bool zg_blocked(const zg_request *r, const zg_hand *h, zg_vec3 travel)
{
    for (size_t i = 0; i < r->obstacle_count; ++i)
        if (hand_blocked(r, h, travel, &r->obstacles[i])) return true;
    return false;
}
