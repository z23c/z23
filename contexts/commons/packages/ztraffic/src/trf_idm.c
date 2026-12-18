/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * IDM longitudinal car following:
 *   a = a_max * [1 - (v/v0)^4 - (s_star / s)^2]
 *   s_star = s0 + max(0, v*T + v*dv / (2*sqrt(a_max*b_comf)))
 */
#include "ztrf_internal.h"

#include <math.h>

bool ztrf_within(double x, double lo, double hi)
{
    /* NaN fails both comparisons. */
    return x >= lo && x <= hi;
}

bool ztrf_params_ok(const struct ztrf_idm_params *p)
{
    return ztrf_within(p->v0, 0.1, ZTRF_MAX_SPEED) &&
           ztrf_within(p->a_max, 0.1, 20.0) &&
           ztrf_within(p->b_comf, 0.1, 20.0) &&
           ztrf_within(p->b_max, p->b_comf, 50.0) &&
           ztrf_within(p->s0, 0.1, 100.0) &&
           ztrf_within(p->headway, 0.1, 30.0);
}

double ztrf_idm_raw(const struct ztrf_idm_params *p, double speed,
                    const struct ztrf_leader *leader)
{
    double ratio = speed / p->v0;
    double sq = ratio * ratio;
    double share = 1.0 - sq * sq;

    if (leader != NULL) {
        if (leader->gap <= 0.0)
            return -p->b_max;
        double closing = speed - leader->speed;
        double dynamic = speed * p->headway +
                         speed * closing /
                             (2.0 * sqrt(p->a_max * p->b_comf));
        double wanted = p->s0 + (dynamic > 0.0 ? dynamic : 0.0);
        double crowd = wanted / leader->gap;
        share -= crowd * crowd;
    }
    double a = p->a_max * share;
    if (a < -p->b_max)
        return -p->b_max;
    return a > p->a_max ? p->a_max : a;
}

int ztrf_idm_accel(const struct ztrf_idm_params *p, double speed,
                   const struct ztrf_leader *leader, double *accel)
{
    if (p == NULL || accel == NULL)
        return ZTRF_E_NULL;
    if (!ztrf_params_ok(p) || !ztrf_within(speed, 0.0, ZTRF_MAX_SPEED))
        return ZTRF_E_RANGE;
    if (leader != NULL &&
        (!ztrf_within(leader->gap, 0.0, ZTRF_NO_GAP) ||
         !ztrf_within(leader->speed, 0.0, ZTRF_MAX_SPEED)))
        return ZTRF_E_RANGE;
    if (ztrf_overlaps(accel, sizeof *accel, p, sizeof *p) ||
        (leader != NULL &&
         ztrf_overlaps(accel, sizeof *accel, leader, sizeof *leader)))
        return ZTRF_E_ALIAS;
    *accel = ztrf_idm_raw(p, speed, leader);
    return ZTRF_OK;
}
