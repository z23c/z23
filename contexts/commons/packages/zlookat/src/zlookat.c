/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat_internal.h"
#include <math.h>

bool zlookat_finite_vec(zdq_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool zlookat_unit_vector(zdq_vec *v, double *inverse_range)
{
    double scale = fmax(fmax(fabs(v->x), fabs(v->y)), fabs(v->z));
    if (!zlookat_finite_vec(*v) || scale == 0) return false;
    zdq_vec scaled = {v->x / scale, v->y / scale, v->z / scale};
    double length = hypot(hypot(scaled.x, scaled.y), scaled.z);
    *v = (zdq_vec){scaled.x / length, scaled.y / length, scaled.z / length};
    /* Only ranges below one metre can exceed this bounded reciprocal. */
    *inverse_range = (1 / length) / fmax(scale, 0.125);
    return true;
}

zlookat_angles zlookat_aim(zdq_vec v)
{
    double horizontal = hypot(v.x, v.z);
    double yaw = horizontal > 1e-12 ? atan2(v.x, -v.z) : 0;
    return (zlookat_angles){yaw, atan2(v.y, horizontal)};
}

enum zcontract_err zlookat_step(zlookat_state *s, const zdq_pose *world_from_root,
                               double dt, zlookat_output *out)
{
    if (!s || !world_from_root || !out || !isfinite(dt) || dt <= 0)
        return ZCONTRACT_INVALID_ARG;
    if (!zlookat_state_valid(s)) return ZCONTRACT_INVALID_ARG;

    zdq_pose root_from_world;
    if (!zdq_inverse(*world_from_root, &root_from_world))
        return ZCONTRACT_INVALID_ARG;

    zlookat_state next = *s;
    zlookat_focus focus;
    zlookat_output result;
    if (!zlookat_select(&next, root_from_world, dt, &focus) ||
        !zlookat_solve(&next, focus, dt, &result)) return ZCONTRACT_INVALID_ARG;
    *out = result;
    *s = next;
    return ZCONTRACT_OK;
}
