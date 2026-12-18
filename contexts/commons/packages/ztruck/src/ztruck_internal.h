/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZTRUCK_INTERNAL_H
#define ZTRUCK_INTERNAL_H

#include "ztruck/ztruck.h"

double ztrk_clamp(double v, double lo, double hi);
bool ztrk_finite_in(double v, double lo, double hi);
double ztrk_effective_wheelbase(const struct ztrk_config *cfg);

bool ztrk_compute_axle_loads(const struct ztrk_config *cfg,
                             const struct ztrk_input *in,
                             const struct ztrk_state *state,
                             double dt_s,
                             zs_state *susp_next,
                             double out_loads[ZTRK_MAX_WHEELS],
                             double *out_pitch,
                             double *out_roll,
                             double *out_heave);

void ztrk_step_wheels(const struct ztrk_config *cfg,
                      const struct ztrk_input *in,
                      double dt_s,
                      const double normal_loads[ZTRK_MAX_WHEELS],
                      double left_steer,
                      double right_steer,
                      struct ztrk_state *state,
                      double *out_fx_body,
                      double *out_fy_body,
                      double *out_mz_body,
                      struct ztrk_step_diag *diag);

#endif
