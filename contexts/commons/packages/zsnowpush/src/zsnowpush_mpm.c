/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowpush_internal.h"

#include <math.h>
#include <string.h>

void zsnp_mpm_reset(struct zsnp_solver *solver)
{
    solver->mpm_cfg = zmp_defaults(2, ZSNP_MPM_SIDE, ZMP_SNOW);
    solver->mpm_cfg.dt = 0.002;
    solver->mpm_cfg.gravity[0] = 0.0;
    solver->mpm_cfg.gravity[1] = -9.81;
    solver->mpm_cfg.gravity[2] = 0.0;
    solver->mpm_cfg.mu = 350.0;
    solver->mpm_cfg.lambda = 520.0;
    solver->mpm_cfg.xi = 6.0;
    memset(solver->mpm_grid, 0, sizeof(solver->mpm_grid));

    /* Arrange 4x4 snow parcel stencil in interior [2.5, 4.5] of the 8x8 MPM box. */
    for (int i = 0; i < ZSNP_MPM_PARTICLES; ++i) {
        int gx = i % 4;
        int gy = i / 4;
        zmp_particle p = zmp_rest();
        p.mass = 0.4;
        p.volume = 0.002;
        p.x[0] = 2.6 + 0.55 * (double)gx;
        p.x[1] = 2.6 + 0.55 * (double)gy;
        solver->mpm_particles[i] = p;
    }
    solver->mpm_hardening = 1.0;
    solver->mpm_compaction_boost = 0.0;
}

static bool particles_inside_safe_box(const struct zsnp_solver *solver)
{
    for (int i = 0; i < ZSNP_MPM_PARTICLES; ++i) {
        double x = solver->mpm_particles[i].x[0];
        double y = solver->mpm_particles[i].x[1];
        if (!(x > 1.3 && x < (double)(ZSNP_MPM_SIDE - 2) - 0.3
              && y > 1.3 && y < (double)(ZSNP_MPM_SIDE - 2) - 0.3))
            return false;
    }
    return true;
}

void zsnp_mpm_step_shear(const struct zsnp_config *cfg,
                         struct zsnp_solver *solver,
                         double speed_m_s,
                         double blade_angle_rad,
                         double swept_mass_kg,
                         double dt_s)
{
    if (!cfg->enable_mpm_kernel) {
        solver->mpm_hardening = 1.0;
        solver->mpm_compaction_boost = 0.0;
        return;
    }
    if (swept_mass_kg <= 1.0e-6 && solver->carry_mass_kg <= 1.0) return;

    if (!particles_inside_safe_box(solver)) zsnp_mpm_reset(solver);

    /* Apply bounded compressive + shear impulse from advancing moldboard face. */
    double impulse = zsnp_clamp(fabs(speed_m_s) * 0.04 * cos(blade_angle_rad), 0.0, 0.35);
    double shear = zsnp_clamp(speed_m_s * 0.025 * sin(blade_angle_rad), -0.25, 0.25);
    for (int i = 0; i < ZSNP_MPM_PARTICLES; ++i) {
        zmp_particle *p = &solver->mpm_particles[i];
        double side_sign = (i % 4 < 2) ? 1.0 : -1.0;
        p->v[0] = zsnp_clamp(p->v[0] + side_sign * impulse, -1.5, 1.5);
        p->v[1] = zsnp_clamp(p->v[1] + shear, -1.5, 1.5);
    }

    solver->mpm_cfg.dt = zsnp_clamp(dt_s * 0.1, 0.0005, 0.003);
    if (!zmp_step(&solver->mpm_cfg, solver->mpm_particles, ZSNP_MPM_PARTICLES,
                  solver->mpm_grid, ZSNP_MPM_GRID)) {
        zsnp_mpm_reset(solver);
        return;
    }

    double jp_sum = 0.0;
    for (int i = 0; i < ZSNP_MPM_PARTICLES; ++i) {
        (void)zmp_project(&solver->mpm_cfg, &solver->mpm_particles[i]);
        jp_sum += solver->mpm_particles[i].jp;
    }
    double avg_jp = zsnp_clamp(jp_sum / (double)ZSNP_MPM_PARTICLES, 0.72, 1.15);
    double h = zmp_hardening(&solver->mpm_cfg, avg_jp);
    if (!isfinite(h)) h = 1.0;
    solver->mpm_hardening = zsnp_clamp(h, 0.85, 3.0);
    solver->mpm_compaction_boost = zsnp_clamp((1.0 - avg_jp) * 1.6, 0.0, 0.35);
}
