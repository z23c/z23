/* SPDX-License-Identifier: Apache-2.0 */
#include "zrr_internal.h"

static double smooth(double t) { return t * t * (3 - 2 * t); }

bool zrr_foot_lock(zrr_vec sample, zrr_vec contact, double weight, zrr_vec *out) {
    if (!out || !valid(sample) || !valid(contact) || !(weight >= 0 && weight <= 1))
        return false;
    double s = smooth(weight);
    zrr_vec result = add(scale(sample, 1 - s), scale(contact, s));
    if (!valid(result))
        return false;
    *out = result;
    return true;
}

bool zrr_warp(zrr_vec sample, zrr_vec endpoint, zrr_vec target, double time, double start,
              double end, zrr_vec *out) {
    if (!out || !valid(sample) || !valid(endpoint) || !valid(target))
        return false;
    if (!isfinite(time) || !isfinite(start) || !isfinite(end) || end <= start ||
        !isfinite(end - start))
        return false;
    zrr_vec result = sample;
    if (time >= end)
        result = add(target, sub(sample, endpoint));
    else if (time > start)
        result = add(sample, scale(sub(target, endpoint), smooth((time - start) / (end - start))));
    if (!valid(result))
        return false;
    *out = result;
    return true;
}
