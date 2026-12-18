/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSWIM_INTERNAL_H
#define ZSWIM_INTERNAL_H

#include "zswim/zswim.h"

bool zswim_hydro(struct zswim_state *state, const struct zswim_input *input,
                 const struct zswim_water *water, double depth, double dt);
double zswim_immersion(const struct zchar_controller *character, double depth);
double zswim_wade_scale(const struct zswim_state *state, double density,
                        double immersion, double speed);
bool zswim_ledge_near(const struct zchar_controller *character,
                      const struct zchar_world *world, double yaw);

#endif
