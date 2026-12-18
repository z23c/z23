/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPLOW_INTERNAL_H
#define ZPLOW_INTERNAL_H

#include "zplow/zplow.h"

double zplw_clamp(double v, double lo, double hi);
bool zplw_finite_in(double v, double lo, double hi);

void zplw_step_hydraulics(const struct zplw_config *cfg,
                          const struct zplw_command *cmd,
                          double dt_s,
                          struct zplw_state *st);

void zplw_step_trip_edge(const struct zplw_config *cfg,
                         double obstacle_force_n,
                         double dt_s,
                         struct zplw_state *st);

void zplw_solve_contact_and_wrench(const struct zplw_config *cfg,
                                   const struct zplw_pose *pose,
                                   const struct zplw_command *cmd,
                                   struct zplw_state *st);

#endif
