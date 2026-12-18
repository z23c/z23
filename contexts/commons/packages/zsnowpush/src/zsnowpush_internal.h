/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSNOWPUSH_INTERNAL_H
#define ZSNOWPUSH_INTERNAL_H

#include "zsnowpush/zsnowpush.h"

double zsnp_clamp(double v, double lo, double hi);
bool zsnp_finite_in(double v, double lo, double hi);
bool zsnp_field_valid(const struct zsnf_field *field);
bool zsnp_plow_valid(const struct zplw_state *plow);

void zsnp_mpm_reset(struct zsnp_solver *solver);
void zsnp_mpm_step_shear(const struct zsnp_config *cfg,
                         struct zsnp_solver *solver,
                         double speed_m_s,
                         double blade_angle_rad,
                         double swept_mass_kg,
                         double dt_s);

void zsnp_deposit_world_or_export(struct zsnf_field *field,
                                  double wx, double wy,
                                  double mass_kg,
                                  double density_kg_m3,
                                  double temp_c,
                                  double liquid,
                                  double compaction);

void zsnp_sweep_and_cast(const struct zsnp_config *cfg,
                         const struct zplw_state *plow,
                         double forward_speed_m_s,
                         double dt_s,
                         struct zsnf_field *field,
                         struct zsnp_solver *solver,
                         uint32_t out_dirty[4],
                         struct zsnp_reaction *out_reaction);

#endif
