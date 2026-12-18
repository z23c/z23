/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * MOBIL lane change: first a safety veto, then the politeness-weighted gain
 *   d_ego + p * (d_new_follower + d_old_follower) > a_thr
 */
#include "ztrf_internal.h"

/* IDM acceleration of car behind lead; a null lead is open road. */
static double behind(const struct ztrf_idm_params *p,
                     const struct ztrf_car *car, const struct ztrf_car *lead)
{
    if (lead == NULL)
        return ztrf_idm_raw(p, car->speed, NULL);
    struct ztrf_leader l = { lead->pos - lead->length - car->pos,
                             lead->speed };
    return ztrf_idm_raw(p, car->speed, &l);
}

static bool room(const struct ztrf_idm_params *p, const struct ztrf_car *car,
                 const struct ztrf_car *lead)
{
    if (car == NULL || lead == NULL)
        return true;
    return lead->pos - lead->length - car->pos >= p->s0;
}

static int check_view(const struct ztrf_mobil_view *view,
                      const struct ztrf_lane_decision *out)
{
    const struct ztrf_car *all[] = { view->ego, view->old_leader,
                                     view->old_follower, view->new_leader,
                                     view->new_follower };

    if (view->ego == NULL)
        return ZTRF_E_NULL;
    for (size_t i = 0; i < sizeof all / sizeof all[0]; ++i) {
        if (all[i] == NULL)
            continue;
        if (ztrf_overlaps(out, sizeof *out, all[i], sizeof *all[i]))
            return ZTRF_E_ALIAS;
        if (!ztrf_car_ok(all[i]))
            return ZTRF_E_RANGE;
    }
    return ZTRF_OK;
}

static int check_call(const struct ztrf_idm_params *p,
                      const struct ztrf_mobil_params *m,
                      const struct ztrf_mobil_view *view,
                      const struct ztrf_lane_decision *out)
{
    if (p == NULL || m == NULL || view == NULL || out == NULL)
        return ZTRF_E_NULL;
    if (ztrf_overlaps(out, sizeof *out, p, sizeof *p) ||
        ztrf_overlaps(out, sizeof *out, m, sizeof *m) ||
        ztrf_overlaps(out, sizeof *out, view, sizeof *view))
        return ZTRF_E_ALIAS;
    if (!ztrf_params_ok(p) || !ztrf_within(m->politeness, 0.0, 1.0) ||
        !ztrf_within(m->b_safe, 0.1, 50.0) ||
        !ztrf_within(m->a_thr, 0.0, 20.0))
        return ZTRF_E_RANGE;
    return check_view(view, out);
}

/* Gain to the two followers from ego leaving one lane for the other. */
static double others_gain(const struct ztrf_idm_params *p,
                          const struct ztrf_mobil_view *v)
{
    double gain = 0.0;

    if (v->new_follower != NULL)
        gain += behind(p, v->new_follower, v->ego) -
                behind(p, v->new_follower, v->new_leader);
    if (v->old_follower != NULL)
        gain += behind(p, v->old_follower, v->old_leader) -
                behind(p, v->old_follower, v->ego);
    return gain;
}

static struct ztrf_lane_decision judge(const struct ztrf_idm_params *p,
                                       const struct ztrf_mobil_params *m,
                                       const struct ztrf_mobil_view *v)
{
    struct ztrf_lane_decision d = { 0.0, 0.0, ZTRF_LANE_NO_GAP };

    if (!room(p, v->ego, v->new_leader) || !room(p, v->new_follower, v->ego))
        return d;
    if (v->new_follower != NULL)
        d.new_follower_accel = behind(p, v->new_follower, v->ego);
    d.reason = ZTRF_LANE_UNSAFE_FOLLOWER;
    if (d.new_follower_accel < -m->b_safe)
        return d;
    double mine = behind(p, v->ego, v->new_leader);
    d.reason = ZTRF_LANE_UNSAFE_EGO;
    if (mine < -m->b_safe)
        return d;
    d.incentive = mine - behind(p, v->ego, v->old_leader) +
                  m->politeness * others_gain(p, v);
    d.reason = d.incentive > m->a_thr ? ZTRF_LANE_APPROVED
                                      : ZTRF_LANE_NO_GAIN;
    return d;
}

int ztrf_mobil_evaluate(const struct ztrf_idm_params *p,
                        const struct ztrf_mobil_params *m,
                        const struct ztrf_mobil_view *view,
                        struct ztrf_lane_decision *out)
{
    int rc = check_call(p, m, view, out);

    if (rc != ZTRF_OK)
        return rc;
    *out = judge(p, m, view);
    return ZTRF_OK;
}
