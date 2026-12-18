/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool nonnegative(double v)
{
    return isfinite(v) && v >= 0;
}

zg_status zg_check_hold(const zg_hold_request *r, zg_hold *out)
{
    if (!r || !out || r->hand_count < 1 || r->hand_count > 2 ||
        !zcontract_si_finite_mass(r->mass_kg) || !nonnegative(r->mu) || !zg_finite(r->a_world))
        return ZG_INVALID;

    double available = 0;
    for (unsigned i = 0; i < r->hand_count; ++i) {
        if (!nonnegative(r->grip_normal_force_n[i])) return ZG_INVALID;
        available += r->mu * r->grip_normal_force_n[i];
    }
    const double g = 9.80665;
    double required = hypot(hypot(r->a_world.x, r->a_world.y + g), r->a_world.z) *
                      r->mass_kg;
    if (!isfinite(available) || !isfinite(required)) return ZG_INVALID;

    zg_hold result = {required, available, available - required,
                      available >= required, available < required};
    *out = result;
    return ZG_OK;
}
