/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHANDIK_SCENARIOS_H
#define ZHANDIK_SCENARIOS_H

#include <zhandik/zhandik.h>

static inline struct zhandik_request scenario(enum zhandik_grasp grasp)
{
    struct zhandik_request r = {
        .grasp = grasp, .side = ZHANDIK_RIGHT, .weight = 1,
        .target = {.rotation = {1,0,0,0}},
        .shoulder = {0,.40,0}, .pole = {0,.25,.3},
        .upper_m = .29, .lower_m = .27,
        .surface_normal = {0,1,0}, .forward_hint = {0,0,-1}
    };
    zhandik_default_hand(r.fingers);
    switch (grasp) {
    case ZHANDIK_POWER_CYLINDER:
        r.target.shape = ZHANDIK_CYLINDER;
        r.target.radius_m = .022;
        r.target.half_length_m = .12;
        r.target.center = (zdq_vec){0,-.045,-.071};
        break;
    case ZHANDIK_SPHERICAL:
        r.target.shape = ZHANDIK_SPHERE;
        r.target.radius_m = .032;
        r.target.center = (zdq_vec){-.009,-.052,-.063};
        break;
    case ZHANDIK_PRECISION_PINCH:
        r.target.shape = ZHANDIK_BOX;
        r.target.half_extents_m = (zdq_vec){.0075,.0075,.0075};
        r.target.center = (zdq_vec){-.033,-.044,-.072};
        break;
    default:
        r.target.shape = ZHANDIK_PLANE;
        r.target.center = (zdq_vec){0,-.011000001,0};
        break;
    }
    return r;
}

#endif
