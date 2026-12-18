/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLOOKAT_INTERNAL_H
#define ZLOOKAT_INTERNAL_H

#include "zlookat/zlookat.h"

#define ZLOOKAT_DEG (0.01745329251994329577)

typedef struct {
    zdq_vec direction;
    zlookat_angles angles;
    double inverse_range, visibility;
    uint64_t id;
} zlookat_focus;

bool zlookat_config_valid(const zlookat_config *config);
bool zlookat_state_valid(const zlookat_state *state);
bool zlookat_finite_vec(zdq_vec v);
bool zlookat_unit_vector(zdq_vec *v, double *inverse_range);
zlookat_angles zlookat_aim(zdq_vec direction);
bool zlookat_select(zlookat_state *state, zdq_pose root_from_world, double dt,
                   zlookat_focus *focus);
zlookat_joint_pose zlookat_joint_output(zlookat_angles angles);
bool zlookat_solve(zlookat_state *state, zlookat_focus focus, double dt,
                  zlookat_output *out);

#endif
